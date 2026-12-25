#![forbid(unsafe_code)]
//! `OADS-001` SpecTX / `DataPR` v0.1 reference in-memory engine.
//!
//! Implements speculative proposal isolation, declarative guard evaluation,
//! deterministic RFC 8785 `.dpr.json` proof emission with SHA-256 digests,
//! multi-world `RACE` tournaments, atomic guarded promotion (`SX002` on guard
//! violation, `SX003` on rebase conflict), and inverse-delta `REVERT`.

use std::collections::{BTreeMap, BTreeSet};

pub use oads_core::error::OadsError;
pub use oads_core::spectx::{
    parse_spectx_sql, DataPrManifest, GuardEvaluation, GuardRule, SpecTxStmt,
};
use oads_core::OADS_SPEC_VERSION;

pub mod proxy;
pub mod shadow;

type TableState = BTreeMap<String, BTreeMap<String, i64>>;
type InverseDelta = (String, String, Option<i64>);

/// Lifecycle state of a SpecTX proposal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProposalStatus {
    Open,
    Proved,
    Promoted,
    Reverted,
}

/// Kind of row mutation recorded inside a proposal branch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MutationKind {
    Insert,
    Update,
    Delete,
}

/// Canonical `.dpr.json` proof artifact returned by `prove_proposal`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProofArtifact {
    pub manifest: DataPrManifest,
    pub canonical_json: String,
    pub digest: String,
}

/// Evaluated candidate inside a `RACE` tournament.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RaceCandidate {
    pub proposal: String,
    pub score: i64,
    pub guards_passed: bool,
    pub proof_digest: String,
}

/// Deterministic outcome of `race_proposals`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RaceOutcome {
    pub winner: String,
    pub winning_score: i64,
    pub winning_digest: String,
    pub promoted_scn: Option<u64>,
    pub candidates: Vec<RaceCandidate>,
    pub discarded: Vec<String>,
}

#[derive(Debug, Clone)]
struct ProposalRecord {
    name: String,
    ttl_secs: u64,
    guards: Vec<String>,
    actor_role: String,
    model_id: String,
    base_scn: u64,
    status: ProposalStatus,
    branch_state: TableState,
    touched_keys: BTreeSet<(String, String)>,
    rows_inserted: u64,
    rows_updated: u64,
    rows_deleted: u64,
    last_proof: Option<ProofArtifact>,
}

#[derive(Debug, Clone)]
struct PromotedRecord {
    inverse_deltas: Vec<InverseDelta>,
    promoted_scn: u64,
}

/// Pure-Rust, zero-dependency reference engine implementing the `OADS-001`
/// SpecTX proposal lifecycle over copy-on-write in-memory relational tables.
#[derive(Debug, Clone)]
pub struct InMemorySpecTxEngine {
    base_branch: String,
    main_scn: u64,
    main_state: TableState,
    main_key_scns: BTreeMap<(String, String), u64>,
    proposals: BTreeMap<String, ProposalRecord>,
    promoted_records: BTreeMap<String, PromotedRecord>,
}

impl Default for InMemorySpecTxEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl InMemorySpecTxEngine {
    /// Creates a new engine on branch `"main"` at SCN `1`.
    pub fn new() -> Self {
        Self {
            base_branch: "main".to_string(),
            main_scn: 1,
            main_state: BTreeMap::new(),
            main_key_scns: BTreeMap::new(),
            proposals: BTreeMap::new(),
            promoted_records: BTreeMap::new(),
        }
    }

    /// Seeds initial rows on `main` and advances the SCN.
    pub fn seed_table(&mut self, table: &str, rows: &[(&str, i64)]) {
        self.main_scn += 1;
        let tbl = self.main_state.entry(table.to_string()).or_default();
        for (key, value) in rows {
            tbl.insert((*key).to_string(), *value);
            self.main_key_scns
                .insert((table.to_string(), (*key).to_string()), self.main_scn);
        }
    }

    /// Current committed SCN of `main`.
    pub fn main_scn(&self) -> u64 {
        self.main_scn
    }

    /// Reads a committed value from `main`.
    pub fn table_value(&self, table: &str, key: &str) -> Option<i64> {
        self.main_state.get(table).and_then(|t| t.get(key)).copied()
    }

    /// Sums all committed values in a table on `main`.
    pub fn table_sum(&self, table: &str) -> i64 {
        self.main_state
            .get(table)
            .map_or(0, |t| t.values().copied().sum())
    }

    /// Returns the lifecycle status of a proposal, if it exists.
    pub fn proposal_status(&self, name: &str) -> Option<ProposalStatus> {
        self.proposals.get(name).map(|p| p.status)
    }

    /// Returns the most recent `.dpr.json` proof artifact for a proposal, if proved.
    pub fn latest_proof(&self, name: &str) -> Option<&ProofArtifact> {
        self.proposals.get(name).and_then(|p| p.last_proof.as_ref())
    }

    /// Opens an isolated speculative proposal forked from the current `main` SCN.
    pub fn begin_proposal(
        &mut self,
        name: &str,
        ttl_secs: u64,
        guards: Vec<String>,
        actor_role: &str,
        model_id: &str,
    ) -> Result<u64, OadsError> {
        let trimmed = name.trim();
        if trimmed.is_empty() {
            return Err(OadsError::InvalidSyntax(
                "proposal name cannot be empty".into(),
            ));
        }
        if self.proposals.get(trimmed).is_some_and(|existing| {
            matches!(
                existing.status,
                ProposalStatus::Open | ProposalStatus::Proved
            )
        }) {
            return Err(OadsError::InvalidSyntax(format!(
                "active proposal already exists: {trimmed}"
            )));
        }

        let record = ProposalRecord {
            name: trimmed.to_string(),
            ttl_secs,
            guards,
            actor_role: actor_role.to_string(),
            model_id: model_id.to_string(),
            base_scn: self.main_scn,
            status: ProposalStatus::Open,
            branch_state: self.main_state.clone(),
            touched_keys: BTreeSet::new(),
            rows_inserted: 0,
            rows_updated: 0,
            rows_deleted: 0,
            last_proof: None,
        };
        let base_scn = record.base_scn;
        self.proposals.insert(trimmed.to_string(), record);
        Ok(base_scn)
    }

    /// Records a mutation inside an isolated proposal branch without touching `main`.
    pub fn record_mutation(
        &mut self,
        proposal: &str,
        table: &str,
        key: &str,
        kind: MutationKind,
        value: Option<i64>,
    ) -> Result<(), OadsError> {
        let rec = self
            .proposals
            .get_mut(proposal)
            .ok_or_else(|| OadsError::ProposalNotFound(proposal.to_string()))?;

        if !matches!(rec.status, ProposalStatus::Open | ProposalStatus::Proved) {
            return Err(OadsError::InvalidSyntax(format!(
                "cannot mutate proposal {proposal} in status {:?}",
                rec.status
            )));
        }

        // Any new mutation invalidates a prior proof until re-proved.
        rec.status = ProposalStatus::Open;
        rec.last_proof = None;
        rec.touched_keys
            .insert((table.to_string(), key.to_string()));

        match kind {
            MutationKind::Insert => {
                let tbl = rec.branch_state.entry(table.to_string()).or_default();
                tbl.insert(key.to_string(), value.unwrap_or(0));
                rec.rows_inserted += 1;
            }
            MutationKind::Update => {
                let tbl = rec.branch_state.entry(table.to_string()).or_default();
                tbl.insert(key.to_string(), value.unwrap_or(0));
                rec.rows_updated += 1;
            }
            MutationKind::Delete => {
                if let Some(tbl) = rec.branch_state.get_mut(table) {
                    tbl.remove(key);
                }
                rec.rows_deleted += 1;
            }
        }

        Ok(())
    }

    /// Evaluates all declared guards on the proposal branch and emits a
    /// deterministic RFC 8785 `.dpr.json` manifest with its `sha256:` digest.
    pub fn prove_proposal(&mut self, name: &str) -> Result<ProofArtifact, OadsError> {
        let base_branch = self.base_branch.clone();
        let rec = self
            .proposals
            .get_mut(name)
            .ok_or_else(|| OadsError::ProposalNotFound(name.to_string()))?;

        if matches!(rec.status, ProposalStatus::Reverted) {
            return Err(OadsError::ProposalExpired(name.to_string()));
        }

        let guards: Vec<GuardEvaluation> = rec
            .guards
            .iter()
            .map(|expr| {
                evaluate_guard(
                    expr,
                    &rec.branch_state,
                    rec.rows_inserted,
                    rec.rows_updated,
                    rec.rows_deleted,
                )
            })
            .collect();

        let manifest = DataPrManifest {
            spec_version: OADS_SPEC_VERSION.to_string(),
            proposal: rec.name.clone(),
            base_branch,
            base_scn: rec.base_scn,
            rows_inserted: rec.rows_inserted,
            rows_updated: rec.rows_updated,
            rows_deleted: rec.rows_deleted,
            guards,
            actor_role: rec.actor_role.clone(),
            model_id: rec.model_id.clone(),
        };

        let canonical_json = manifest.to_canonical_json();
        let digest = manifest.digest();
        let artifact = ProofArtifact {
            manifest,
            canonical_json,
            digest,
        };

        if rec.status == ProposalStatus::Open {
            rec.status = ProposalStatus::Proved;
        }
        rec.last_proof = Some(artifact.clone());
        Ok(artifact)
    }

    /// Races competing proposals, filters out any candidate with failing guards,
    /// selects the top scorer deterministically, discards losers, and optionally
    /// promotes the winning proposal.
    pub fn race_proposals(
        &mut self,
        candidates: &[(&str, i64)],
        promote_winner: bool,
        with_rebase: bool,
    ) -> Result<RaceOutcome, OadsError> {
        if candidates.is_empty() {
            return Err(OadsError::InvalidSyntax(
                "RACE requires at least one candidate proposal".into(),
            ));
        }

        let mut evaluated = Vec::with_capacity(candidates.len());
        for (proposal_name, score) in candidates {
            let proof = self.prove_proposal(proposal_name)?;
            evaluated.push(RaceCandidate {
                proposal: (*proposal_name).to_string(),
                score: *score,
                guards_passed: proof.manifest.all_guards_passed(),
                proof_digest: proof.digest,
            });
        }

        let winner = evaluated
            .iter()
            .filter(|c| c.guards_passed)
            .max_by(|a, b| {
                a.score
                    .cmp(&b.score)
                    .then_with(|| b.proposal.cmp(&a.proposal))
            })
            .cloned()
            .ok_or_else(|| OadsError::GuardInvariantFailed {
                guard: "RACE".to_string(),
                detail: "no candidate proposal passed all guards".to_string(),
            })?;

        let mut discarded = Vec::new();
        for cand in &evaluated {
            if cand.proposal != winner.proposal {
                self.revert_proposal(&cand.proposal)?;
                discarded.push(cand.proposal.clone());
            }
        }

        let promoted_scn = if promote_winner {
            Some(self.promote_proposal(&winner.proposal, with_rebase)?)
        } else {
            None
        };

        Ok(RaceOutcome {
            winner: winner.proposal,
            winning_score: winner.score,
            winning_digest: winner.proof_digest,
            promoted_scn,
            candidates: evaluated,
            discarded,
        })
    }

    /// Promotes a proposal onto `main` after verifying that all guards pass
    /// (failing closed with SQLSTATE `SX002` otherwise) and rebasing cleanly
    /// if `with_rebase` is requested (`SX003` on write-write conflict).
    pub fn promote_proposal(&mut self, name: &str, with_rebase: bool) -> Result<u64, OadsError> {
        let rec = self
            .proposals
            .get(name)
            .ok_or_else(|| OadsError::ProposalNotFound(name.to_string()))?
            .clone();

        if rec.ttl_secs == 0 {
            return Err(OadsError::ProposalExpired(name.to_string()));
        }

        if !matches!(rec.status, ProposalStatus::Open | ProposalStatus::Proved) {
            return Err(OadsError::InvalidSyntax(format!(
                "proposal {name} cannot be promoted from status {:?}",
                rec.status
            )));
        }

        // Check concurrent divergence and write-write conflicts.
        if rec.base_scn != self.main_scn {
            if !with_rebase {
                return Err(OadsError::RebaseConflict {
                    proposal: name.to_string(),
                    conflicts: 1,
                });
            }
            let conflicts = rec
                .touched_keys
                .iter()
                .filter(|k| self.main_key_scns.get(*k).copied().unwrap_or(0) > rec.base_scn)
                .count();
            if conflicts > 0 {
                return Err(OadsError::RebaseConflict {
                    proposal: name.to_string(),
                    conflicts,
                });
            }
        }

        // Construct post-rebase candidate state and collect inverse deltas for REVERT.
        let mut merged_state = self.main_state.clone();
        let mut inverse_deltas = Vec::with_capacity(rec.touched_keys.len());

        for (table, key) in &rec.touched_keys {
            let prev = self.main_state.get(table).and_then(|t| t.get(key)).copied();
            inverse_deltas.push((table.clone(), key.clone(), prev));

            match rec.branch_state.get(table).and_then(|t| t.get(key)) {
                Some(&val) => {
                    merged_state
                        .entry(table.clone())
                        .or_default()
                        .insert(key.clone(), val);
                }
                None => {
                    if let Some(tbl) = merged_state.get_mut(table) {
                        tbl.remove(key);
                    }
                }
            }
        }

        // Re-verify every guard against the post-rebase state (anti-TOCTOU).
        for expr in &rec.guards {
            let eval = evaluate_guard(
                expr,
                &merged_state,
                rec.rows_inserted,
                rec.rows_updated,
                rec.rows_deleted,
            );
            if !eval.passed {
                return Err(OadsError::GuardInvariantFailed {
                    guard: eval.expr,
                    detail: format!("observed {}", eval.observed_value),
                });
            }
        }

        // Atomic commit to main.
        self.main_state = merged_state;
        self.main_scn += 1;
        let new_scn = self.main_scn;

        for key in &rec.touched_keys {
            self.main_key_scns.insert(key.clone(), new_scn);
        }

        self.promoted_records.insert(
            name.to_string(),
            PromotedRecord {
                inverse_deltas,
                promoted_scn: new_scn,
            },
        );

        if let Some(stored) = self.proposals.get_mut(name) {
            stored.status = ProposalStatus::Promoted;
        }

        Ok(new_scn)
    }

    /// Reverts an open/proved proposal (discarding its isolated state) or rolls
    /// back a promoted proposal on `main` via its recorded inverse deltas.
    pub fn revert_proposal(&mut self, name: &str) -> Result<u64, OadsError> {
        let status = self
            .proposals
            .get(name)
            .ok_or_else(|| OadsError::ProposalNotFound(name.to_string()))?
            .status;

        match status {
            ProposalStatus::Open | ProposalStatus::Proved => {
                if let Some(rec) = self.proposals.get_mut(name) {
                    rec.status = ProposalStatus::Reverted;
                    rec.branch_state.clear();
                }
                Ok(self.main_scn)
            }
            ProposalStatus::Reverted => Ok(self.main_scn),
            ProposalStatus::Promoted => {
                let record = self
                    .promoted_records
                    .get(name)
                    .ok_or_else(|| OadsError::ProposalNotFound(name.to_string()))?
                    .clone();

                let conflicts = record
                    .inverse_deltas
                    .iter()
                    .filter(|(table, key, _)| {
                        self.main_key_scns
                            .get(&(table.clone(), key.clone()))
                            .copied()
                            .unwrap_or(0)
                            > record.promoted_scn
                    })
                    .count();
                if conflicts > 0 {
                    return Err(OadsError::RebaseConflict {
                        proposal: name.to_string(),
                        conflicts,
                    });
                }

                self.main_scn += 1;
                let revert_scn = self.main_scn;
                for (table, key, prev) in record.inverse_deltas {
                    match prev {
                        Some(val) => {
                            self.main_state
                                .entry(table.clone())
                                .or_default()
                                .insert(key.clone(), val);
                        }
                        None => {
                            if let Some(tbl) = self.main_state.get_mut(&table) {
                                tbl.remove(&key);
                            }
                        }
                    }
                    self.main_key_scns.insert((table, key), revert_scn);
                }

                self.promoted_records.remove(name);
                if let Some(rec) = self.proposals.get_mut(name) {
                    rec.status = ProposalStatus::Reverted;
                }
                Ok(revert_scn)
            }
        }
    }

    /// Parses and executes a single `OADS-001` SpecTX SQL statement against the engine.
    pub fn execute_sql(
        &mut self,
        sql: &str,
        actor_role: &str,
        model_id: &str,
    ) -> Result<SpecTxStmt, OadsError> {
        let stmt = parse_spectx_sql(sql)?;
        match &stmt {
            SpecTxStmt::BeginProposal {
                name,
                ttl_secs,
                guards,
            } => {
                self.begin_proposal(name, *ttl_secs, guards.clone(), actor_role, model_id)?;
            }
            SpecTxStmt::ProveProposal { name } => {
                self.prove_proposal(name)?;
            }
            SpecTxStmt::PromoteProposal { name, with_rebase } => {
                self.promote_proposal(name, *with_rebase)?;
            }
            SpecTxStmt::RevertProposal { name } => {
                self.revert_proposal(name)?;
            }
            SpecTxStmt::RaceProposals { .. }
            | SpecTxStmt::CreateGuard { .. }
            | SpecTxStmt::DropGuard { .. }
            | SpecTxStmt::ShowProposals => {}
            _ => {}
        }
        Ok(stmt)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CmpOp {
    Ge,
    Le,
    Gt,
    Lt,
    Eq,
}

impl CmpOp {
    fn eval(self, lhs: i64, rhs: i64) -> bool {
        match self {
            Self::Ge => lhs >= rhs,
            Self::Le => lhs <= rhs,
            Self::Gt => lhs > rhs,
            Self::Lt => lhs < rhs,
            Self::Eq => lhs == rhs,
        }
    }
}

fn evaluate_guard(
    expr: &str,
    state: &TableState,
    rows_inserted: u64,
    rows_updated: u64,
    rows_deleted: u64,
) -> GuardEvaluation {
    let trimmed = expr.trim();
    let upper = trimmed.to_ascii_uppercase();

    if upper == "NO_DELETES" {
        return GuardEvaluation {
            expr: trimmed.to_string(),
            passed: rows_deleted == 0,
            observed_value: rows_deleted.to_string(),
        };
    }

    if let Some(Ok(limit)) = upper
        .strip_prefix("MAX_ROWS_AFFECTED ")
        .map(|rest| rest.trim().parse::<u64>())
    {
        let total = rows_inserted + rows_updated + rows_deleted;
        return GuardEvaluation {
            expr: trimmed.to_string(),
            passed: total <= limit,
            observed_value: total.to_string(),
        };
    }

    let Some((lhs, op, rhs)) = split_comparison(trimmed) else {
        return GuardEvaluation {
            expr: trimmed.to_string(),
            passed: false,
            observed_value: "unsupported_guard".to_string(),
        };
    };

    let lhs_upper = lhs.to_ascii_uppercase();
    let observed = if lhs_upper.contains("DELETED_ROWS") || lhs_upper.contains("ROWS_DELETED") {
        rows_deleted as i64
    } else if lhs_upper.contains("SUM(") {
        let Some(table) = extract_table_name(lhs, &lhs_upper) else {
            return GuardEvaluation {
                expr: trimmed.to_string(),
                passed: false,
                observed_value: "missing_table".to_string(),
            };
        };
        state
            .get(&table)
            .map_or(0, |rows| rows.values().copied().sum())
    } else if lhs_upper.contains("MIN(") {
        let Some(table) = extract_table_name(lhs, &lhs_upper) else {
            return GuardEvaluation {
                expr: trimmed.to_string(),
                passed: false,
                observed_value: "missing_table".to_string(),
            };
        };
        state
            .get(&table)
            .and_then(|rows| rows.values().copied().min())
            .unwrap_or(0)
    } else if lhs_upper.contains("COUNT(") {
        let Some(table) = extract_table_name(lhs, &lhs_upper) else {
            return GuardEvaluation {
                expr: trimmed.to_string(),
                passed: false,
                observed_value: "missing_table".to_string(),
            };
        };
        state.get(&table).map_or(0, |rows| rows.len() as i64)
    } else {
        return GuardEvaluation {
            expr: trimmed.to_string(),
            passed: false,
            observed_value: "unsupported_guard".to_string(),
        };
    };

    GuardEvaluation {
        expr: trimmed.to_string(),
        passed: op.eval(observed, rhs),
        observed_value: observed.to_string(),
    }
}

fn split_comparison(expr: &str) -> Option<(&str, CmpOp, i64)> {
    let search_start = expr.rfind(')').map_or(0, |idx| idx + 1);
    let tail = &expr[search_start..];
    let ops = [
        (">=", CmpOp::Ge),
        ("<=", CmpOp::Le),
        ("==", CmpOp::Eq),
        (">", CmpOp::Gt),
        ("<", CmpOp::Lt),
        ("=", CmpOp::Eq),
    ];

    for (sym, op) in ops {
        if let Some(rel_idx) = tail.find(sym) {
            let lhs = expr[..search_start + rel_idx].trim();
            let rhs_str = tail[rel_idx + sym.len()..].trim();
            if let Ok(rhs) = rhs_str.parse::<i64>() {
                return Some((lhs, op, rhs));
            }
        }
    }
    None
}

fn extract_table_name(lhs: &str, lhs_upper: &str) -> Option<String> {
    if let Some(pos) = lhs_upper.find("FROM ") {
        let rest = lhs[pos + 5..].trim();
        let token = rest
            .split(|c: char| c.is_whitespace() || c == ')' || c == ';')
            .next()?;
        if !token.is_empty() {
            return Some(token.to_string());
        }
    }
    if let Some(open) = lhs.find('(') {
        let after = &lhs[open + 1..];
        let close = after.find(')')?;
        let inner = after[..close].trim();
        if !inner.is_empty() {
            return Some(inner.to_string());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proposal_lifecycle_prove_promote_and_revert() {
        let mut engine = InMemorySpecTxEngine::new();
        engine.seed_table("ledger", &[("acct-1", 1000), ("acct-2", 500)]);

        let base_scn = engine
            .begin_proposal(
                "refund-492",
                900,
                vec![
                    "(SELECT SUM(balance) FROM ledger) >= 0".into(),
                    "(SELECT COUNT(*) FROM deleted_rows) < 50".into(),
                ],
                "support_agent",
                "reference-v0.1",
            )
            .expect("begin proposal");
        assert_eq!(base_scn, engine.main_scn());

        engine
            .record_mutation(
                "refund-492",
                "ledger",
                "acct-1",
                MutationKind::Update,
                Some(850),
            )
            .expect("record update");
        engine
            .record_mutation(
                "refund-492",
                "ledger",
                "acct-3",
                MutationKind::Insert,
                Some(150),
            )
            .expect("record insert");

        // Isolation: main must remain untouched before promote.
        assert_eq!(engine.table_value("ledger", "acct-1"), Some(1000));
        assert_eq!(engine.table_value("ledger", "acct-3"), None);

        let proof1 = engine.prove_proposal("refund-492").expect("prove proposal");
        let proof2 = engine.prove_proposal("refund-492").expect("re-prove");
        assert!(proof1.manifest.all_guards_passed());
        assert!(proof1.digest.starts_with("sha256:"));
        assert_eq!(proof1.digest, proof2.digest);
        assert_eq!(proof1.canonical_json, proof2.canonical_json);

        let promoted_scn = engine
            .promote_proposal("refund-492", false)
            .expect("promote proposal");
        assert!(promoted_scn > base_scn);
        assert_eq!(engine.table_value("ledger", "acct-1"), Some(850));
        assert_eq!(engine.table_value("ledger", "acct-3"), Some(150));
        assert_eq!(
            engine.proposal_status("refund-492"),
            Some(ProposalStatus::Promoted)
        );

        // Revert cleanly restores prior main values.
        let revert_scn = engine
            .revert_proposal("refund-492")
            .expect("revert promoted proposal");
        assert!(revert_scn > promoted_scn);
        assert_eq!(engine.table_value("ledger", "acct-1"), Some(1000));
        assert_eq!(engine.table_value("ledger", "acct-3"), None);
        assert_eq!(
            engine.proposal_status("refund-492"),
            Some(ProposalStatus::Reverted)
        );
    }

    #[test]
    fn promote_blocks_with_sx002_when_guard_fails() {
        let mut engine = InMemorySpecTxEngine::new();
        engine.seed_table("ledger", &[("acct-1", 100)]);

        engine
            .begin_proposal(
                "rogue-drain",
                600,
                vec![
                    "(SELECT SUM(balance) FROM ledger) >= 0".into(),
                    "NO_DELETES".into(),
                ],
                "support_agent",
                "injected-model",
            )
            .expect("begin rogue proposal");

        engine
            .record_mutation(
                "rogue-drain",
                "ledger",
                "acct-1",
                MutationKind::Update,
                Some(-5000),
            )
            .expect("mutate");

        let proof = engine.prove_proposal("rogue-drain").expect("prove");
        assert!(!proof.manifest.all_guards_passed());

        let err = engine
            .promote_proposal("rogue-drain", false)
            .expect_err("must block failing guard");
        assert_eq!(err.sqlstate(), "SX002");
        assert_eq!(err.http_status(), 422);
        // Main remains unharmed.
        assert_eq!(engine.table_value("ledger", "acct-1"), Some(100));
    }

    #[test]
    fn race_selects_highest_scoring_valid_candidate_and_discards_losers() {
        let mut engine = InMemorySpecTxEngine::new();
        engine.seed_table("pricing", &[("sku-1", 100)]);

        let guards = vec!["(SELECT MIN(price) FROM pricing) >= 50".into()];

        engine
            .begin_proposal("plan-a", 300, guards.clone(), "optimizer", "m1")
            .expect("open plan-a");
        engine
            .record_mutation(
                "plan-a",
                "pricing",
                "sku-1",
                MutationKind::Update,
                Some(115),
            )
            .expect("mutate plan-a");

        engine
            .begin_proposal("plan-b", 300, guards.clone(), "optimizer", "m2")
            .expect("open plan-b");
        engine
            .record_mutation(
                "plan-b",
                "pricing",
                "sku-1",
                MutationKind::Update,
                Some(130),
            )
            .expect("mutate plan-b");

        // plan-c scores highest, but violates the MIN >= 50 guard and must be disqualified.
        engine
            .begin_proposal("plan-c", 300, guards, "optimizer", "m3")
            .expect("open plan-c");
        engine
            .record_mutation("plan-c", "pricing", "sku-1", MutationKind::Update, Some(10))
            .expect("mutate plan-c");

        let outcome = engine
            .race_proposals(
                &[("plan-a", 82), ("plan-b", 94), ("plan-c", 999)],
                true,
                true,
            )
            .expect("race proposals");

        assert_eq!(outcome.winner, "plan-b");
        assert_eq!(outcome.winning_score, 94);
        assert!(outcome.promoted_scn.is_some());
        assert_eq!(engine.table_value("pricing", "sku-1"), Some(130));
        assert_eq!(
            engine.proposal_status("plan-a"),
            Some(ProposalStatus::Reverted)
        );
        assert_eq!(
            engine.proposal_status("plan-c"),
            Some(ProposalStatus::Reverted)
        );
        assert_eq!(
            engine.proposal_status("plan-b"),
            Some(ProposalStatus::Promoted)
        );
    }

    #[test]
    fn rebase_promotes_disjoint_writes_and_detects_conflicts() {
        let mut engine = InMemorySpecTxEngine::new();
        engine.seed_table("ledger", &[("a", 100), ("b", 200)]);

        engine
            .begin_proposal("p1", 600, vec![], "agent", "m1")
            .expect("p1");
        engine
            .begin_proposal("p2", 600, vec![], "agent", "m1")
            .expect("p2");
        engine
            .begin_proposal("p3", 600, vec![], "agent", "m1")
            .expect("p3");

        engine
            .record_mutation("p1", "ledger", "a", MutationKind::Update, Some(120))
            .expect("p1 write a");
        engine
            .record_mutation("p2", "ledger", "b", MutationKind::Update, Some(250))
            .expect("p2 write b");
        engine
            .record_mutation("p3", "ledger", "a", MutationKind::Update, Some(999))
            .expect("p3 write a");

        engine.promote_proposal("p1", false).expect("promote p1");
        // Disjoint write on b succeeds WITH REBASE.
        engine.promote_proposal("p2", true).expect("rebase p2");
        assert_eq!(engine.table_value("ledger", "a"), Some(120));
        assert_eq!(engine.table_value("ledger", "b"), Some(250));

        // Conflicting write on a fails with SX003.
        let err = engine
            .promote_proposal("p3", true)
            .expect_err("conflict expected");
        assert_eq!(err.sqlstate(), "SX003");
        assert!(err.retryable());
    }
}
