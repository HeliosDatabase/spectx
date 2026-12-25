#![forbid(unsafe_code)]
//! Pluggable SpecTX shadow-branch backends (`PostgreSQL` shadow schemas,
//! native `HeliosDB-Nano` CoW branches, and optional embedded `heliosdb-nano`).

use std::collections::{BTreeMap, HashSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant};

use heliosdb_proxy::backend::types::TextValue;
use heliosdb_proxy::backend::{tls::default_client_config, BackendClient, BackendConfig, TlsMode};
use heliosdb_proxy::oads::extract_referenced_tables;
use heliosdb_proxy::oads::wire::{OadsColumnDef, OadsRefusal, OadsSyntheticResult};
use oads_core::error::OadsError;
use oads_core::spectx::{DataPrManifest, GuardEvaluation, GuardRule};
use oads_core::OADS_SPEC_VERSION;
use tokio::sync::Mutex;

/// Boxed `Send` future returned by [`ShadowBackend`].
pub type ShadowFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Selected execution backend for isolated proposal sandboxes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShadowBackendKind {
    Auto,
    Postgres,
    NanoNative,
    EmbeddedNano,
}

impl ShadowBackendKind {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "auto" => Ok(Self::Auto),
            "postgres" | "pg" => Ok(Self::Postgres),
            "nano" | "nano-native" => Ok(Self::NanoNative),
            "embedded-nano" | "embedded" => Ok(Self::EmbeddedNano),
            other => Err(format!(
                "unknown shadow backend '{other}' (expected auto|postgres|nano|embedded-nano)"
            )),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Postgres => "postgres",
            Self::NanoNative => "nano-native",
            Self::EmbeddedNano => "embedded-nano",
        }
    }
}

/// Summary of an active proposal returned by `SHOW PROPOSALS` / `spectx_list_proposals`.
#[derive(Debug, Clone)]
pub struct ProposalInfo {
    pub name: String,
    pub sandbox: String,
    pub backend: String,
    pub ttl_secs: u64,
    pub age_secs: u64,
    pub guard_count: usize,
    pub hydrated_tables: usize,
    pub dml_count: usize,
    pub rows_affected: u64,
}

/// Proof result returned by `PROVE PROPOSAL` / `spectx_prove`.
#[derive(Debug, Clone)]
pub struct LiveProof {
    pub proposal: String,
    pub digest: String,
    pub canonical_json: String,
    pub all_guards_passed: bool,
    pub guards: Vec<GuardEvaluation>,
    pub rows_inserted: u64,
    pub rows_updated: u64,
    pub rows_deleted: u64,
}

/// Winner report returned by `RACE` / `spectx_race`.
#[derive(Debug, Clone)]
pub struct LiveRaceOutcome {
    pub winner: String,
    pub winning_score: f64,
    pub winning_digest: String,
    pub promoted: bool,
    pub discarded: Vec<String>,
}

/// Connection settings for the upstream PostgreSQL or HeliosDB-Nano backend.
#[derive(Debug, Clone)]
pub struct UpstreamConfig {
    pub host: String,
    pub port: u16,
    pub user: String,
    pub password: Option<String>,
    pub database: String,
    pub webhook_url: Option<String>,
}

impl UpstreamConfig {
    pub fn to_backend_config(&self, db_override: Option<&str>) -> BackendConfig {
        BackendConfig {
            host: self.host.clone(),
            port: self.port,
            user: self.user.clone(),
            password: self.password.clone(),
            database: Some(db_override.unwrap_or(&self.database).to_string()),
            application_name: Some("spectx-proxy".to_string()),
            tls_mode: TlsMode::Disable,
            connect_timeout: Duration::from_secs(5),
            query_timeout: Duration::from_secs(30),
            tls_config: default_client_config(),
        }
    }
}

/// Async shadow-execution interface backing `spectx-proxy`.
pub trait ShadowBackend: Send + Sync + 'static {
    fn kind_name(&self) -> &'static str;

    fn begin_proposal<'a>(
        &'a self,
        name: &'a str,
        ttl_secs: u64,
        guards: Vec<String>,
        actor_role: &'a str,
        model_id: &'a str,
    ) -> ShadowFuture<'a, Result<String, OadsError>>;

    fn exec_in_proposal<'a>(
        &'a self,
        name: &'a str,
        sql: &'a str,
        session_taint_mask: u16,
    ) -> ShadowFuture<'a, Result<OadsSyntheticResult, OadsError>>;

    fn prove_proposal<'a>(
        &'a self,
        name: &'a str,
    ) -> ShadowFuture<'a, Result<LiveProof, OadsError>>;

    fn promote_proposal<'a>(
        &'a self,
        name: &'a str,
        with_rebase: bool,
        session_taint_mask: u16,
    ) -> ShadowFuture<'a, Result<String, OadsError>>;

    fn revert_proposal<'a>(&'a self, name: &'a str) -> ShadowFuture<'a, Result<(), OadsError>>;

    fn race_proposals<'a>(
        &'a self,
        prefix: &'a str,
        score_expr: &'a str,
        promote_top: u32,
        with_rebase: bool,
        session_taint_mask: u16,
    ) -> ShadowFuture<'a, Result<LiveRaceOutcome, OadsError>>;

    fn list_proposals<'a>(&'a self) -> ShadowFuture<'a, Vec<ProposalInfo>>;

    fn add_global_guard<'a>(
        &'a self,
        name: &'a str,
        rule: GuardRule,
    ) -> ShadowFuture<'a, Result<(), OadsError>>;

    fn remove_global_guard<'a>(&'a self, name: &'a str) -> ShadowFuture<'a, Result<(), OadsError>>;
}

/// Convert an [`OadsError`] into a wire/HTTP-ready [`OadsRefusal`].
pub fn oads_error_to_refusal(err: OadsError) -> OadsRefusal {
    OadsRefusal::new(err.sqlstate(), err.to_string(), err.http_status())
}

/// Sanitize a proposal name into a safe SQL identifier segment (`[a-z0-9_]{1,40}`).
pub fn sanitize_ident(name: &str) -> Result<String, OadsError> {
    let trimmed = name.trim();
    if trimmed.is_empty() || trimmed.len() > 48 {
        return Err(OadsError::InvalidSyntax(format!(
            "proposal name must be 1..=48 characters: '{trimmed}'"
        )));
    }
    let mut out = String::with_capacity(trimmed.len());
    for ch in trimmed.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
        } else if ch == '-' || ch == '_' {
            out.push('_');
        } else {
            return Err(OadsError::InvalidSyntax(format!(
                "invalid character '{ch}' in proposal name '{trimmed}'"
            )));
        }
    }
    Ok(out)
}

fn quote_ident(ident: &str) -> String {
    format!("\"{}\"", ident.replace('"', "\"\""))
}

fn bare_table_name(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_matches('"');
    let name = trimmed.rsplit('.').next()?.trim().trim_matches('"');
    if name.is_empty()
        || name.starts_with("_spectx")
        || name.eq_ignore_ascii_case("deleted_rows")
        || name.eq_ignore_ascii_case("pg_catalog")
        || name.eq_ignore_ascii_case("information_schema")
    {
        return None;
    }
    if name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
        Some(name.to_ascii_lowercase())
    } else {
        None
    }
}

fn is_write_sql(sql: &str) -> bool {
    let upper = sql.trim_start().to_ascii_uppercase();
    [
        "INSERT", "UPDATE", "DELETE", "MERGE", "TRUNCATE", "DROP", "ALTER", "CREATE",
    ]
    .iter()
    .any(|kw| {
        upper.starts_with(kw)
            && upper
                .as_bytes()
                .get(kw.len())
                .is_none_or(|b| b.is_ascii_whitespace() || *b == b';' || *b == b'(')
    })
}

fn is_ddl_drop_or_truncate(sql: &str) -> bool {
    let upper = sql.to_ascii_uppercase();
    upper.contains("DROP TABLE")
        || upper.contains("DROP DATABASE")
        || upper.contains("TRUNCATE ")
        || upper.starts_with("TRUNCATE;")
}

fn command_row_count(tag: &str) -> u64 {
    tag.rsplit(' ')
        .next()
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0)
}

fn text_value_opt(v: &TextValue) -> Option<String> {
    match v {
        TextValue::Null => None,
        TextValue::Text(s) => Some(s.clone()),
    }
}

fn is_truthy_scalar(val: &str) -> bool {
    let lower = val.trim().to_ascii_lowercase();
    matches!(lower.as_str(), "t" | "true" | "1" | "yes" | "y")
}

fn parse_guard_rules(guards: &[String]) -> Vec<GuardRule> {
    guards
        .iter()
        .map(|g| GuardRule::parse(g).unwrap_or_else(|_| GuardRule::SqlAssertion(g.clone())))
        .collect()
}

fn format_guard_rule(rule: &GuardRule) -> String {
    match rule {
        GuardRule::SqlAssertion(s) => s.clone(),
        GuardRule::NoDdlDrop => "NO_DDL_DROP".to_string(),
        GuardRule::MaxRowsAffected(n) => format!("MAX_ROWS_AFFECTED <= {n}"),
        GuardRule::TrustGate(m) => format!("TRUST_GATE 0x{m:04x}"),
        _ => "UNSUPPORTED_GUARD".to_string(),
    }
}

async fn post_datapr_webhook(url: &str, proof: &LiveProof) {
    let payload = serde_json::json!({
        "event": "spectx.datapr.proved",
        "proposal": proof.proposal,
        "digest": proof.digest,
        "all_guards_passed": proof.all_guards_passed,
        "rows_inserted": proof.rows_inserted,
        "rows_updated": proof.rows_updated,
        "rows_deleted": proof.rows_deleted,
        "manifest_json": proof.canonical_json,
    });
    if let Ok(client) = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
    {
        let _ = client.post(url).json(&payload).send().await;
    }
}

fn result_to_synthetic(
    columns: Vec<heliosdb_proxy::backend::client::ColumnMeta>,
    rows: Vec<Vec<TextValue>>,
    command_tag: String,
) -> OadsSyntheticResult {
    OadsSyntheticResult {
        columns: columns
            .into_iter()
            .map(|c| OadsColumnDef {
                name: c.name,
                type_oid: c.type_oid,
            })
            .collect(),
        rows: rows
            .into_iter()
            .map(|r| r.iter().map(text_value_opt).collect())
            .collect(),
        command_tag,
        extra_headers: Vec::new(),
    }
}

/// Detect whether the upstream server speaks native HeliosDB-Nano branching.
pub async fn detect_backend_kind(
    upstream: &UpstreamConfig,
    requested: ShadowBackendKind,
) -> Result<ShadowBackendKind, String> {
    if requested != ShadowBackendKind::Auto {
        return Ok(requested);
    }
    let cfg = upstream.to_backend_config(None);
    let mut client = BackendClient::connect(&cfg)
        .await
        .map_err(|e| format!("failed to probe upstream backend: {e}"))?;
    let version = client
        .query_scalar("SELECT version()")
        .await
        .ok()
        .and_then(|v| text_value_opt(&v))
        .unwrap_or_default();
    client.close().await;
    if version.to_ascii_lowercase().contains("heliosdb") {
        Ok(ShadowBackendKind::NanoNative)
    } else {
        Ok(ShadowBackendKind::Postgres)
    }
}

/// Build the configured [`ShadowBackend`] implementation.
pub async fn open_shadow_backend(
    upstream: UpstreamConfig,
    requested: ShadowBackendKind,
) -> Result<Arc<dyn ShadowBackend>, String> {
    let resolved = detect_backend_kind(&upstream, requested).await?;
    match resolved {
        ShadowBackendKind::Postgres | ShadowBackendKind::Auto => {
            Ok(Arc::new(PgShadowBackend::new(upstream)))
        }
        ShadowBackendKind::NanoNative => Ok(Arc::new(NanoNativeShadowBackend::new(upstream))),
        ShadowBackendKind::EmbeddedNano => {
            #[cfg(feature = "nano-shadow")]
            {
                let b = EmbeddedNanoShadowBackend::new(upstream)?;
                Ok(Arc::new(b))
            }
            #[cfg(not(feature = "nano-shadow"))]
            {
                Err("spectx-proxy was built without `--features nano-shadow`".to_string())
            }
        }
    }
}

// ── PostgreSQL Ephemeral Shadow-Schema Backend ───────────────────────────────

struct PgProposalState {
    name: String,
    schema: String,
    ttl_secs: u64,
    created_at: Instant,
    guards: Vec<String>,
    hydrated_tables: HashSet<String>,
    dml_log: Vec<String>,
    rows_inserted: u64,
    rows_updated: u64,
    rows_deleted: u64,
    rows_affected: u64,
    actor_role: String,
    model_id: String,
}

impl PgProposalState {
    fn is_expired(&self) -> bool {
        self.created_at.elapsed().as_secs() > self.ttl_secs
    }
}

struct PgShadowInner {
    proposals: BTreeMap<String, PgProposalState>,
    global_guards: BTreeMap<String, GuardRule>,
}

/// Live PostgreSQL shadow backend isolating each proposal inside `_spectx_<id>`.
pub struct PgShadowBackend {
    upstream: UpstreamConfig,
    inner: Mutex<PgShadowInner>,
}

impl PgShadowBackend {
    pub fn new(upstream: UpstreamConfig) -> Self {
        Self {
            upstream,
            inner: Mutex::new(PgShadowInner {
                proposals: BTreeMap::new(),
                global_guards: BTreeMap::new(),
            }),
        }
    }

    async fn connect(&self) -> Result<BackendClient, OadsError> {
        let cfg = self.upstream.to_backend_config(None);
        BackendClient::connect(&cfg)
            .await
            .map_err(|e| OadsError::FeatureNotSupported(format!("upstream PG connect failed: {e}")))
    }

    fn check_static_guards(
        guards: &[String],
        global_guards: &BTreeMap<String, GuardRule>,
        sql: Option<&str>,
        rows_affected: u64,
        session_taint_mask: u16,
    ) -> Result<(), OadsError> {
        let mut all_rules = parse_guard_rules(guards);
        all_rules.extend(global_guards.values().cloned());
        for rule in all_rules {
            match rule {
                GuardRule::NoDdlDrop => {
                    if let Some(s) = sql {
                        if is_ddl_drop_or_truncate(s) {
                            return Err(OadsError::GuardInvariantFailed {
                                guard: "NO_DDL_DROP".into(),
                                detail: format!("destructive DDL rejected in proposal: {s}"),
                            });
                        }
                    }
                }
                GuardRule::MaxRowsAffected(limit) => {
                    if rows_affected > limit {
                        return Err(OadsError::GuardInvariantFailed {
                            guard: format!("MAX_ROWS_AFFECTED <= {limit}"),
                            detail: format!(
                                "proposal affected {rows_affected} rows (limit {limit})"
                            ),
                        });
                    }
                }
                GuardRule::TrustGate(forbidden_mask) => {
                    if (session_taint_mask & forbidden_mask) != 0 {
                        return Err(OadsError::GuardInvariantFailed {
                            guard: format!("TRUST_GATE 0x{forbidden_mask:04x}"),
                            detail: format!(
                                "session taint mask 0x{session_taint_mask:04x} intersects forbidden gate"
                            ),
                        });
                    }
                }
                GuardRule::SqlAssertion(_) => {}
                _ => {
                    return Err(OadsError::FeatureNotSupported(
                        "unsupported SpecTX guard rule".into(),
                    ));
                }
            }
        }
        Ok(())
    }

    async fn eval_sql_guards_pg(
        client: &mut BackendClient,
        schema: &str,
        guards: &[String],
        global_guards: &BTreeMap<String, GuardRule>,
        rows_affected: u64,
        session_taint_mask: u16,
    ) -> Result<Vec<GuardEvaluation>, OadsError> {
        let mut evals = Vec::new();
        let mut all_rules = parse_guard_rules(guards);
        all_rules.extend(global_guards.values().cloned());
        for rule in all_rules {
            match rule {
                GuardRule::NoDdlDrop => {
                    evals.push(GuardEvaluation {
                        expr: "NO_DDL_DROP".into(),
                        passed: true,
                        observed_value: "clean".into(),
                    });
                }
                GuardRule::MaxRowsAffected(limit) => {
                    evals.push(GuardEvaluation {
                        expr: format!("MAX_ROWS_AFFECTED <= {limit}"),
                        passed: rows_affected <= limit,
                        observed_value: rows_affected.to_string(),
                    });
                }
                GuardRule::TrustGate(mask) => {
                    let hit = (session_taint_mask & mask) != 0;
                    evals.push(GuardEvaluation {
                        expr: format!("TRUST_GATE 0x{mask:04x}"),
                        passed: !hit,
                        observed_value: format!("0x{session_taint_mask:04x}"),
                    });
                }
                GuardRule::SqlAssertion(expr) => {
                    let q = format!("SELECT ({expr}) AS ok");
                    let _ = client.execute("BEGIN").await;
                    let _ = client
                        .execute(&format!(
                            "SET LOCAL search_path TO {}, public",
                            quote_ident(schema)
                        ))
                        .await;
                    let res = client.query_scalar(&q).await;
                    let _ = client.execute("ROLLBACK").await;
                    match res {
                        Ok(val) => {
                            let obs = text_value_opt(&val).unwrap_or_else(|| "null".into());
                            evals.push(GuardEvaluation {
                                expr,
                                passed: is_truthy_scalar(&obs),
                                observed_value: obs,
                            });
                        }
                        Err(e) => {
                            evals.push(GuardEvaluation {
                                expr,
                                passed: false,
                                observed_value: format!("error: {e}"),
                            });
                        }
                    }
                }
                _ => {
                    evals.push(GuardEvaluation {
                        expr: "UNSUPPORTED_GUARD".into(),
                        passed: false,
                        observed_value: "unsupported_guard".into(),
                    });
                }
            }
        }
        Ok(evals)
    }
}

impl ShadowBackend for PgShadowBackend {
    fn kind_name(&self) -> &'static str {
        "postgres-shadow-schema"
    }

    fn begin_proposal<'a>(
        &'a self,
        name: &'a str,
        ttl_secs: u64,
        guards: Vec<String>,
        actor_role: &'a str,
        model_id: &'a str,
    ) -> ShadowFuture<'a, Result<String, OadsError>> {
        Box::pin(async move {
            let safe = sanitize_ident(name)?;
            let schema = format!("_spectx_{safe}");
            let mut client = self.connect().await?;
            client
                .execute(&format!(
                    "DROP SCHEMA IF EXISTS {} CASCADE",
                    quote_ident(&schema)
                ))
                .await
                .map_err(|e| OadsError::FeatureNotSupported(format!("drop shadow schema: {e}")))?;
            client
                .execute(&format!("CREATE SCHEMA {}", quote_ident(&schema)))
                .await
                .map_err(|e| {
                    OadsError::FeatureNotSupported(format!("create shadow schema: {e}"))
                })?;
            client.close().await;

            let mut inner = self.inner.lock().await;
            inner.proposals.insert(
                name.to_string(),
                PgProposalState {
                    name: name.to_string(),
                    schema: schema.clone(),
                    ttl_secs,
                    created_at: Instant::now(),
                    guards,
                    hydrated_tables: HashSet::new(),
                    dml_log: Vec::new(),
                    rows_inserted: 0,
                    rows_updated: 0,
                    rows_deleted: 0,
                    rows_affected: 0,
                    actor_role: actor_role.to_string(),
                    model_id: model_id.to_string(),
                },
            );
            Ok(schema)
        })
    }

    fn exec_in_proposal<'a>(
        &'a self,
        name: &'a str,
        sql: &'a str,
        session_taint_mask: u16,
    ) -> ShadowFuture<'a, Result<OadsSyntheticResult, OadsError>> {
        Box::pin(async move {
            let (schema, guards, global_guards, already_hydrated, prior_affected) = {
                let inner = self.inner.lock().await;
                let prop = inner
                    .proposals
                    .get(name)
                    .ok_or_else(|| OadsError::ProposalNotFound(name.to_string()))?;
                if prop.is_expired() {
                    return Err(OadsError::ProposalExpired(name.to_string()));
                }
                (
                    prop.schema.clone(),
                    prop.guards.clone(),
                    inner.global_guards.clone(),
                    prop.hydrated_tables.clone(),
                    prop.rows_affected,
                )
            };

            Self::check_static_guards(
                &guards,
                &global_guards,
                Some(sql),
                prior_affected,
                session_taint_mask,
            )?;

            let mut client = self.connect().await?;
            let tables = extract_referenced_tables(sql);
            let mut newly_hydrated = Vec::new();
            for raw in tables {
                let Some(tbl) = bare_table_name(&raw) else {
                    continue;
                };
                if already_hydrated.contains(&tbl) {
                    continue;
                }
                let q_pub = format!("public.{}", quote_ident(&tbl));
                let q_shadow = format!("{}.{}", quote_ident(&schema), quote_ident(&tbl));
                let exists_sql = format!(
                    "SELECT COUNT(*) FROM information_schema.tables WHERE table_schema = 'public' AND table_name = '{tbl}'"
                );
                let exists = client
                    .query_scalar(&exists_sql)
                    .await
                    .ok()
                    .and_then(|v| text_value_opt(&v))
                    .and_then(|s| s.parse::<u64>().ok())
                    .unwrap_or(0);
                if exists > 0 {
                    let create_sql = format!(
                        "CREATE TABLE IF NOT EXISTS {q_shadow} (LIKE {q_pub} INCLUDING ALL)"
                    );
                    client.execute(&create_sql).await.map_err(|e| {
                        OadsError::FeatureNotSupported(format!("hydrate schema {tbl}: {e}"))
                    })?;
                    let copy_sql = format!("INSERT INTO {q_shadow} SELECT * FROM {q_pub}");
                    client.execute(&copy_sql).await.map_err(|e| {
                        OadsError::FeatureNotSupported(format!("hydrate data {tbl}: {e}"))
                    })?;
                    newly_hydrated.push(tbl);
                }
            }

            client
                .execute("BEGIN")
                .await
                .map_err(|e| OadsError::FeatureNotSupported(format!("begin shadow tx: {e}")))?;
            client
                .execute(&format!(
                    "SET LOCAL search_path TO {}, public",
                    quote_ident(&schema)
                ))
                .await
                .map_err(|e| OadsError::FeatureNotSupported(format!("set search_path: {e}")))?;
            let query_res = client.simple_query(sql).await;
            match query_res {
                Ok(qr) => {
                    let count = command_row_count(&qr.command_tag);
                    let upper = sql.trim_start().to_ascii_uppercase();
                    if upper.starts_with("INSERT")
                        || upper.starts_with("UPDATE")
                        || upper.starts_with("DELETE")
                        || upper.starts_with("MERGE")
                    {
                        if let Err(err) = Self::check_static_guards(
                            &guards,
                            &global_guards,
                            None,
                            prior_affected.saturating_add(count),
                            session_taint_mask,
                        ) {
                            let _ = client.execute("ROLLBACK").await;
                            client.close().await;
                            return Err(err);
                        }
                    }
                    client.execute("COMMIT").await.map_err(|e| {
                        OadsError::FeatureNotSupported(format!("commit shadow tx: {e}"))
                    })?;
                    client.close().await;

                    let mut inner = self.inner.lock().await;
                    if let Some(prop) = inner.proposals.get_mut(name) {
                        for t in newly_hydrated {
                            prop.hydrated_tables.insert(t);
                        }
                        if is_write_sql(sql) {
                            prop.dml_log.push(sql.to_string());
                            prop.rows_affected = prop.rows_affected.saturating_add(count);
                            if upper.starts_with("INSERT") {
                                prop.rows_inserted = prop.rows_inserted.saturating_add(count);
                            } else if upper.starts_with("UPDATE") {
                                prop.rows_updated = prop.rows_updated.saturating_add(count);
                            } else if upper.starts_with("DELETE") {
                                prop.rows_deleted = prop.rows_deleted.saturating_add(count);
                            }
                        }
                    }
                    Ok(result_to_synthetic(qr.columns, qr.rows, qr.command_tag)
                        .with_header("X-SpecTX-Proposal", name)
                        .with_header("X-SpecTX-Backend", self.kind_name()))
                }
                Err(e) => {
                    let _ = client.execute("ROLLBACK").await;
                    client.close().await;
                    Err(OadsError::InvalidSyntax(format!(
                        "shadow query failed: {e}"
                    )))
                }
            }
        })
    }

    fn prove_proposal<'a>(
        &'a self,
        name: &'a str,
    ) -> ShadowFuture<'a, Result<LiveProof, OadsError>> {
        Box::pin(async move {
            let (schema, guards, global_guards, ins, upd, del, affected, actor, model) = {
                let inner = self.inner.lock().await;
                let prop = inner
                    .proposals
                    .get(name)
                    .ok_or_else(|| OadsError::ProposalNotFound(name.to_string()))?;
                if prop.is_expired() {
                    return Err(OadsError::ProposalExpired(name.to_string()));
                }
                (
                    prop.schema.clone(),
                    prop.guards.clone(),
                    inner.global_guards.clone(),
                    prop.rows_inserted,
                    prop.rows_updated,
                    prop.rows_deleted,
                    prop.rows_affected,
                    prop.actor_role.clone(),
                    prop.model_id.clone(),
                )
            };
            let mut client = self.connect().await?;
            let guard_evals = Self::eval_sql_guards_pg(
                &mut client,
                &schema,
                &guards,
                &global_guards,
                affected,
                0,
            )
            .await?;
            client.close().await;

            let manifest = DataPrManifest {
                spec_version: OADS_SPEC_VERSION.to_string(),
                proposal: name.to_string(),
                base_branch: "public".to_string(),
                base_scn: 0,
                rows_inserted: ins,
                rows_updated: upd,
                rows_deleted: del,
                guards: guard_evals.clone(),
                actor_role: actor,
                model_id: model,
            };
            let canonical_json = manifest.to_canonical_json();
            let digest = manifest.digest();
            let proof = LiveProof {
                proposal: name.to_string(),
                digest,
                canonical_json,
                all_guards_passed: manifest.all_guards_passed(),
                guards: guard_evals,
                rows_inserted: ins,
                rows_updated: upd,
                rows_deleted: del,
            };
            if let Some(url) = self.upstream.webhook_url.as_deref() {
                post_datapr_webhook(url, &proof).await;
            }
            Ok(proof)
        })
    }

    fn promote_proposal<'a>(
        &'a self,
        name: &'a str,
        _with_rebase: bool,
        session_taint_mask: u16,
    ) -> ShadowFuture<'a, Result<String, OadsError>> {
        Box::pin(async move {
            let (schema, guards, global_guards, dml_log, affected) = {
                let inner = self.inner.lock().await;
                let prop = inner
                    .proposals
                    .get(name)
                    .ok_or_else(|| OadsError::ProposalNotFound(name.to_string()))?;
                if prop.is_expired() {
                    return Err(OadsError::ProposalExpired(name.to_string()));
                }
                (
                    prop.schema.clone(),
                    prop.guards.clone(),
                    inner.global_guards.clone(),
                    prop.dml_log.clone(),
                    prop.rows_affected,
                )
            };

            let mut client = self.connect().await?;
            let evals = Self::eval_sql_guards_pg(
                &mut client,
                &schema,
                &guards,
                &global_guards,
                affected,
                session_taint_mask,
            )
            .await?;
            for g in &evals {
                if !g.passed {
                    client.close().await;
                    return Err(OadsError::GuardInvariantFailed {
                        guard: g.expr.clone(),
                        detail: format!("observed value '{}'", g.observed_value),
                    });
                }
            }
            let proof = self.prove_proposal(name).await?;

            client
                .execute(
                    "CREATE TABLE IF NOT EXISTS public._spectx_applied_log (\
                        proposal_digest TEXT PRIMARY KEY, \
                        proposal_name TEXT NOT NULL, \
                        applied_at TIMESTAMPTZ NOT NULL DEFAULT now()\
                    )",
                )
                .await
                .map_err(|e| OadsError::FeatureNotSupported(format!("create applied log: {e}")))?;

            client
                .execute("BEGIN ISOLATION LEVEL SERIALIZABLE")
                .await
                .map_err(|e| OadsError::FeatureNotSupported(format!("begin serializable: {e}")))?;
            let escaped_digest = proof.digest.replace('\'', "''");
            let already = client
                .query_scalar(&format!(
                    "SELECT COUNT(*) FROM public._spectx_applied_log WHERE proposal_digest = '{escaped_digest}'"
                ))
                .await
                .ok()
                .and_then(|v| text_value_opt(&v))
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(0);
            if already == 0 {
                for stmt in &dml_log {
                    if let Err(e) = client.execute(stmt).await {
                        let _ = client.execute("ROLLBACK").await;
                        client.close().await;
                        let msg = e.to_string();
                        if msg.contains("40001") || msg.to_ascii_lowercase().contains("serializ") {
                            return Err(OadsError::RebaseConflict {
                                proposal: name.to_string(),
                                conflicts: 1,
                            });
                        }
                        return Err(OadsError::FeatureNotSupported(format!(
                            "promote replay failed: {msg}"
                        )));
                    }
                }
                let escaped_name = name.replace('\'', "''");
                let _ = client
                    .execute(&format!(
                        "INSERT INTO public._spectx_applied_log (proposal_digest, proposal_name) VALUES ('{escaped_digest}', '{escaped_name}')"
                    ))
                    .await;
            }
            if let Err(e) = client.execute("COMMIT").await {
                let _ = client.execute("ROLLBACK").await;
                client.close().await;
                return Err(OadsError::RebaseConflict {
                    proposal: format!("{name}: {e}"),
                    conflicts: 1,
                });
            }
            let _ = client
                .execute(&format!(
                    "DROP SCHEMA IF EXISTS {} CASCADE",
                    quote_ident(&schema)
                ))
                .await;
            client.close().await;

            self.inner.lock().await.proposals.remove(name);
            Ok(proof.digest)
        })
    }

    fn revert_proposal<'a>(&'a self, name: &'a str) -> ShadowFuture<'a, Result<(), OadsError>> {
        Box::pin(async move {
            let schema = self
                .inner
                .lock()
                .await
                .proposals
                .remove(name)
                .map(|p| p.schema)
                .ok_or_else(|| OadsError::ProposalNotFound(name.to_string()))?;
            let mut client = self.connect().await?;
            let _ = client
                .execute(&format!(
                    "DROP SCHEMA IF EXISTS {} CASCADE",
                    quote_ident(&schema)
                ))
                .await;
            client.close().await;
            Ok(())
        })
    }

    fn race_proposals<'a>(
        &'a self,
        prefix: &'a str,
        score_expr: &'a str,
        promote_top: u32,
        with_rebase: bool,
        session_taint_mask: u16,
    ) -> ShadowFuture<'a, Result<LiveRaceOutcome, OadsError>> {
        Box::pin(async move {
            let candidates: Vec<(String, String)> = {
                let inner = self.inner.lock().await;
                inner
                    .proposals
                    .iter()
                    .filter(|(k, _)| k.starts_with(prefix))
                    .map(|(k, v)| (k.clone(), v.schema.clone()))
                    .collect()
            };
            if candidates.is_empty() {
                return Err(OadsError::ProposalNotFound(format!("prefix '{prefix}'")));
            }
            let mut best: Option<(String, f64, String)> = None;
            let mut all_names = Vec::new();
            for (name, schema) in candidates {
                all_names.push(name.clone());
                let proof = match self.prove_proposal(&name).await {
                    Ok(p) if p.all_guards_passed => p,
                    _ => continue,
                };
                let mut client = self.connect().await?;
                let _ = client.execute("BEGIN").await;
                let _ = client
                    .execute(&format!(
                        "SET LOCAL search_path TO {}, public",
                        quote_ident(&schema)
                    ))
                    .await;
                let score_sql = format!("SELECT ({score_expr})::float8");
                let score = client
                    .query_scalar(&score_sql)
                    .await
                    .ok()
                    .and_then(|v| text_value_opt(&v))
                    .and_then(|s| s.parse::<f64>().ok())
                    .unwrap_or(f64::NEG_INFINITY);
                let _ = client.execute("ROLLBACK").await;
                client.close().await;
                if best.as_ref().is_none_or(|(_, s, _)| score > *s) {
                    best = Some((name, score, proof.digest));
                }
            }
            let (winner, winning_score, winning_digest) =
                best.ok_or_else(|| OadsError::GuardInvariantFailed {
                    guard: "RACE".into(),
                    detail: format!("no candidate matching '{prefix}' passed all guards"),
                })?;
            let promoted = if promote_top >= 1 {
                self.promote_proposal(&winner, with_rebase, session_taint_mask)
                    .await?;
                true
            } else {
                false
            };
            let mut discarded = Vec::new();
            for name in all_names {
                if name != winner {
                    let _ = self.revert_proposal(&name).await;
                    discarded.push(name);
                }
            }
            Ok(LiveRaceOutcome {
                winner,
                winning_score,
                winning_digest,
                promoted,
                discarded,
            })
        })
    }

    fn list_proposals<'a>(&'a self) -> ShadowFuture<'a, Vec<ProposalInfo>> {
        Box::pin(async move {
            let inner = self.inner.lock().await;
            inner
                .proposals
                .values()
                .map(|p| ProposalInfo {
                    name: p.name.clone(),
                    sandbox: p.schema.clone(),
                    backend: self.kind_name().to_string(),
                    ttl_secs: p.ttl_secs,
                    age_secs: p.created_at.elapsed().as_secs(),
                    guard_count: p.guards.len() + inner.global_guards.len(),
                    hydrated_tables: p.hydrated_tables.len(),
                    dml_count: p.dml_log.len(),
                    rows_affected: p.rows_affected,
                })
                .collect()
        })
    }

    fn add_global_guard<'a>(
        &'a self,
        name: &'a str,
        rule: GuardRule,
    ) -> ShadowFuture<'a, Result<(), OadsError>> {
        Box::pin(async move {
            self.inner
                .lock()
                .await
                .global_guards
                .insert(name.to_string(), rule);
            Ok(())
        })
    }

    fn remove_global_guard<'a>(&'a self, name: &'a str) -> ShadowFuture<'a, Result<(), OadsError>> {
        Box::pin(async move {
            if self.inner.lock().await.global_guards.remove(name).is_none() {
                return Err(OadsError::ProposalNotFound(format!("guard '{name}'")));
            }
            Ok(())
        })
    }
}

// ── Native HeliosDB-Nano Branch Backend ──────────────────────────────────────

struct NanoProposalState {
    name: String,
    branch: String,
    ttl_secs: u64,
    created_at: Instant,
    guards: Vec<String>,
    dml_count: usize,
    rows_inserted: u64,
    rows_updated: u64,
    rows_deleted: u64,
    rows_affected: u64,
    actor_role: String,
    model_id: String,
}

/// Live backend targeting HeliosDB-Nano native `CREATE DATABASE BRANCH` / `MERGE BRANCH`.
pub struct NanoNativeShadowBackend {
    upstream: UpstreamConfig,
    proposals: Mutex<BTreeMap<String, NanoProposalState>>,
    global_guards: Mutex<BTreeMap<String, GuardRule>>,
}

impl NanoNativeShadowBackend {
    pub fn new(upstream: UpstreamConfig) -> Self {
        Self {
            upstream,
            proposals: Mutex::new(BTreeMap::new()),
            global_guards: Mutex::new(BTreeMap::new()),
        }
    }

    fn branch_db(&self, branch: &str) -> String {
        format!("{}@{branch}", self.upstream.database)
    }

    async fn connect_db(&self, db_override: Option<&str>) -> Result<BackendClient, OadsError> {
        let cfg = self.upstream.to_backend_config(db_override);
        BackendClient::connect(&cfg).await.map_err(|e| {
            OadsError::FeatureNotSupported(format!("upstream Nano connect failed: {e}"))
        })
    }
}

impl ShadowBackend for NanoNativeShadowBackend {
    fn kind_name(&self) -> &'static str {
        "nano-native-branch"
    }

    fn begin_proposal<'a>(
        &'a self,
        name: &'a str,
        ttl_secs: u64,
        guards: Vec<String>,
        actor_role: &'a str,
        model_id: &'a str,
    ) -> ShadowFuture<'a, Result<String, OadsError>> {
        Box::pin(async move {
            let branch = format!("spectx_{}", sanitize_ident(name)?);
            let mut client = self.connect_db(None).await?;
            let _ = client
                .execute(&format!("DROP DATABASE BRANCH {branch}"))
                .await;
            client
                .execute(&format!("CREATE DATABASE BRANCH {branch} FROM main"))
                .await
                .map_err(|e| OadsError::FeatureNotSupported(format!("create nano branch: {e}")))?;
            client.close().await;

            self.proposals.lock().await.insert(
                name.to_string(),
                NanoProposalState {
                    name: name.to_string(),
                    branch: branch.clone(),
                    ttl_secs,
                    created_at: Instant::now(),
                    guards,
                    dml_count: 0,
                    rows_inserted: 0,
                    rows_updated: 0,
                    rows_deleted: 0,
                    rows_affected: 0,
                    actor_role: actor_role.to_string(),
                    model_id: model_id.to_string(),
                },
            );
            Ok(branch)
        })
    }

    fn exec_in_proposal<'a>(
        &'a self,
        name: &'a str,
        sql: &'a str,
        session_taint_mask: u16,
    ) -> ShadowFuture<'a, Result<OadsSyntheticResult, OadsError>> {
        Box::pin(async move {
            let (branch, guards, prior_affected) = {
                let map = self.proposals.lock().await;
                let p = map
                    .get(name)
                    .ok_or_else(|| OadsError::ProposalNotFound(name.to_string()))?;
                if p.created_at.elapsed().as_secs() > p.ttl_secs {
                    return Err(OadsError::ProposalExpired(name.to_string()));
                }
                (p.branch.clone(), p.guards.clone(), p.rows_affected)
            };
            let global_guards = self.global_guards.lock().await.clone();
            PgShadowBackend::check_static_guards(
                &guards,
                &global_guards,
                Some(sql),
                prior_affected,
                session_taint_mask,
            )?;
            let mut client = self.connect_db(Some(&self.branch_db(&branch))).await?;
            let qr = client
                .simple_query(sql)
                .await
                .map_err(|e| OadsError::InvalidSyntax(format!("nano branch query failed: {e}")))?;
            client.close().await;

            let count = command_row_count(&qr.command_tag);
            if is_write_sql(sql) {
                let upper = sql.trim_start().to_ascii_uppercase();
                let mut map = self.proposals.lock().await;
                if let Some(p) = map.get_mut(name) {
                    p.dml_count += 1;
                    p.rows_affected = p.rows_affected.saturating_add(count);
                    if upper.starts_with("INSERT") {
                        p.rows_inserted = p.rows_inserted.saturating_add(count);
                    } else if upper.starts_with("UPDATE") {
                        p.rows_updated = p.rows_updated.saturating_add(count);
                    } else if upper.starts_with("DELETE") {
                        p.rows_deleted = p.rows_deleted.saturating_add(count);
                    }
                }
            }
            Ok(result_to_synthetic(qr.columns, qr.rows, qr.command_tag)
                .with_header("X-SpecTX-Proposal", name)
                .with_header("X-SpecTX-Backend", self.kind_name()))
        })
    }

    fn prove_proposal<'a>(
        &'a self,
        name: &'a str,
    ) -> ShadowFuture<'a, Result<LiveProof, OadsError>> {
        Box::pin(async move {
            let (branch, guards, ins, upd, del, affected, actor, model) = {
                let map = self.proposals.lock().await;
                let p = map
                    .get(name)
                    .ok_or_else(|| OadsError::ProposalNotFound(name.to_string()))?;
                (
                    p.branch.clone(),
                    p.guards.clone(),
                    p.rows_inserted,
                    p.rows_updated,
                    p.rows_deleted,
                    p.rows_affected,
                    p.actor_role.clone(),
                    p.model_id.clone(),
                )
            };
            let global_guards = self.global_guards.lock().await.clone();
            let mut client = self.connect_db(Some(&self.branch_db(&branch))).await?;
            let mut evals = Vec::new();
            let mut rules = parse_guard_rules(&guards);
            rules.extend(global_guards.values().cloned());
            for rule in rules {
                match rule {
                    GuardRule::SqlAssertion(expr) => {
                        match client.query_scalar(&format!("SELECT ({expr})")).await {
                            Ok(val) => {
                                let obs = text_value_opt(&val).unwrap_or_else(|| "null".into());
                                evals.push(GuardEvaluation {
                                    expr,
                                    passed: is_truthy_scalar(&obs),
                                    observed_value: obs,
                                });
                            }
                            Err(e) => evals.push(GuardEvaluation {
                                expr,
                                passed: false,
                                observed_value: format!("error: {e}"),
                            }),
                        }
                    }
                    GuardRule::MaxRowsAffected(lim) => evals.push(GuardEvaluation {
                        expr: format_guard_rule(&rule),
                        passed: affected <= lim,
                        observed_value: affected.to_string(),
                    }),
                    GuardRule::NoDdlDrop => evals.push(GuardEvaluation {
                        expr: "NO_DDL_DROP".into(),
                        passed: true,
                        observed_value: "clean".into(),
                    }),
                    GuardRule::TrustGate(m) => evals.push(GuardEvaluation {
                        expr: format_guard_rule(&rule),
                        passed: true,
                        observed_value: format!("gate=0x{m:04x}"),
                    }),
                    _ => evals.push(GuardEvaluation {
                        expr: "UNSUPPORTED_GUARD".into(),
                        passed: false,
                        observed_value: "unsupported_guard".into(),
                    }),
                }
            }
            client.close().await;

            let manifest = DataPrManifest {
                spec_version: OADS_SPEC_VERSION.to_string(),
                proposal: name.to_string(),
                base_branch: "main".to_string(),
                base_scn: 0,
                rows_inserted: ins,
                rows_updated: upd,
                rows_deleted: del,
                guards: evals.clone(),
                actor_role: actor,
                model_id: model,
            };
            let canonical_json = manifest.to_canonical_json();
            let digest = manifest.digest();
            let proof = LiveProof {
                proposal: name.to_string(),
                digest,
                canonical_json,
                all_guards_passed: manifest.all_guards_passed(),
                guards: evals,
                rows_inserted: ins,
                rows_updated: upd,
                rows_deleted: del,
            };
            if let Some(url) = self.upstream.webhook_url.as_deref() {
                post_datapr_webhook(url, &proof).await;
            }
            Ok(proof)
        })
    }

    fn promote_proposal<'a>(
        &'a self,
        name: &'a str,
        _with_rebase: bool,
        session_taint_mask: u16,
    ) -> ShadowFuture<'a, Result<String, OadsError>> {
        Box::pin(async move {
            let (branch, guards, affected) = {
                let map = self.proposals.lock().await;
                let p = map
                    .get(name)
                    .ok_or_else(|| OadsError::ProposalNotFound(name.to_string()))?;
                (p.branch.clone(), p.guards.clone(), p.rows_affected)
            };
            let global_guards = self.global_guards.lock().await.clone();
            PgShadowBackend::check_static_guards(
                &guards,
                &global_guards,
                None,
                affected,
                session_taint_mask,
            )?;
            let proof = self.prove_proposal(name).await?;
            if let Some(failed) = proof.guards.iter().find(|g| !g.passed) {
                return Err(OadsError::GuardInvariantFailed {
                    guard: failed.expr.clone(),
                    detail: format!("observed value '{}'", failed.observed_value),
                });
            }
            let mut client = self.connect_db(None).await?;
            client
                .execute(&format!("MERGE DATABASE BRANCH {branch} INTO main"))
                .await
                .map_err(|e| OadsError::RebaseConflict {
                    proposal: format!("{name}: {e}"),
                    conflicts: 1,
                })?;
            let _ = client
                .execute(&format!("DROP DATABASE BRANCH {branch}"))
                .await;
            client.close().await;
            self.proposals.lock().await.remove(name);
            Ok(proof.digest)
        })
    }

    fn revert_proposal<'a>(&'a self, name: &'a str) -> ShadowFuture<'a, Result<(), OadsError>> {
        Box::pin(async move {
            let branch = self
                .proposals
                .lock()
                .await
                .remove(name)
                .map(|p| p.branch)
                .ok_or_else(|| OadsError::ProposalNotFound(name.to_string()))?;
            let mut client = self.connect_db(None).await?;
            let _ = client
                .execute(&format!("DROP DATABASE BRANCH {branch}"))
                .await;
            client.close().await;
            Ok(())
        })
    }

    fn race_proposals<'a>(
        &'a self,
        prefix: &'a str,
        score_expr: &'a str,
        promote_top: u32,
        with_rebase: bool,
        session_taint_mask: u16,
    ) -> ShadowFuture<'a, Result<LiveRaceOutcome, OadsError>> {
        Box::pin(async move {
            let candidates: Vec<(String, String)> = self
                .proposals
                .lock()
                .await
                .iter()
                .filter(|(k, _)| k.starts_with(prefix))
                .map(|(k, v)| (k.clone(), v.branch.clone()))
                .collect();
            if candidates.is_empty() {
                return Err(OadsError::ProposalNotFound(format!("prefix '{prefix}'")));
            }
            let mut best: Option<(String, f64, String)> = None;
            let mut all_names = Vec::new();
            for (name, branch) in candidates {
                all_names.push(name.clone());
                let proof = match self.prove_proposal(&name).await {
                    Ok(p) if p.all_guards_passed => p,
                    _ => continue,
                };
                let mut client = self.connect_db(Some(&self.branch_db(&branch))).await?;
                let score = client
                    .query_scalar(&format!("SELECT ({score_expr})"))
                    .await
                    .ok()
                    .and_then(|v| text_value_opt(&v))
                    .and_then(|s| s.parse::<f64>().ok())
                    .unwrap_or(f64::NEG_INFINITY);
                client.close().await;
                if best.as_ref().is_none_or(|(_, s, _)| score > *s) {
                    best = Some((name, score, proof.digest));
                }
            }
            let (winner, winning_score, winning_digest) =
                best.ok_or_else(|| OadsError::GuardInvariantFailed {
                    guard: "RACE".into(),
                    detail: format!("no candidate matching '{prefix}' passed all guards"),
                })?;
            let promoted = if promote_top >= 1 {
                self.promote_proposal(&winner, with_rebase, session_taint_mask)
                    .await?;
                true
            } else {
                false
            };
            let mut discarded = Vec::new();
            for name in all_names {
                if name != winner {
                    let _ = self.revert_proposal(&name).await;
                    discarded.push(name);
                }
            }
            Ok(LiveRaceOutcome {
                winner,
                winning_score,
                winning_digest,
                promoted,
                discarded,
            })
        })
    }

    fn list_proposals<'a>(&'a self) -> ShadowFuture<'a, Vec<ProposalInfo>> {
        Box::pin(async move {
            let globals = self.global_guards.lock().await.len();
            self.proposals
                .lock()
                .await
                .values()
                .map(|p| ProposalInfo {
                    name: p.name.clone(),
                    sandbox: p.branch.clone(),
                    backend: self.kind_name().to_string(),
                    ttl_secs: p.ttl_secs,
                    age_secs: p.created_at.elapsed().as_secs(),
                    guard_count: p.guards.len() + globals,
                    hydrated_tables: 0,
                    dml_count: p.dml_count,
                    rows_affected: p.rows_affected,
                })
                .collect()
        })
    }

    fn add_global_guard<'a>(
        &'a self,
        name: &'a str,
        rule: GuardRule,
    ) -> ShadowFuture<'a, Result<(), OadsError>> {
        Box::pin(async move {
            self.global_guards
                .lock()
                .await
                .insert(name.to_string(), rule);
            Ok(())
        })
    }

    fn remove_global_guard<'a>(&'a self, name: &'a str) -> ShadowFuture<'a, Result<(), OadsError>> {
        Box::pin(async move {
            if self.global_guards.lock().await.remove(name).is_none() {
                return Err(OadsError::ProposalNotFound(format!("guard '{name}'")));
            }
            Ok(())
        })
    }
}

// ── Optional Embedded HeliosDB-Nano CoW Backend (`--features nano-shadow`) ───

#[cfg(feature = "nano-shadow")]
struct EmbeddedProposalState {
    branch: String,
    ttl_secs: u64,
    created_at: Instant,
    guards: Vec<String>,
    dml_log: Vec<String>,
    rows_inserted: u64,
    rows_updated: u64,
    rows_deleted: u64,
    rows_affected: u64,
    actor_role: String,
    model_id: String,
}

/// Optional embedded `heliosdb-nano` local CoW branch engine for PostgreSQL upstreams.
#[cfg(feature = "nano-shadow")]
pub struct EmbeddedNanoShadowBackend {
    upstream: UpstreamConfig,
    db: Arc<heliosdb_nano::EmbeddedDatabase>,
    proposals: Mutex<BTreeMap<String, EmbeddedProposalState>>,
    global_guards: Mutex<BTreeMap<String, GuardRule>>,
}

#[cfg(feature = "nano-shadow")]
impl EmbeddedNanoShadowBackend {
    pub fn new(upstream: UpstreamConfig) -> Result<Self, String> {
        let db = heliosdb_nano::EmbeddedDatabase::new_in_memory()
            .map_err(|e| format!("failed to initialize embedded HeliosDB-Nano: {e}"))?;
        Ok(Self {
            upstream,
            db: Arc::new(db),
            proposals: Mutex::new(BTreeMap::new()),
            global_guards: Mutex::new(BTreeMap::new()),
        })
    }

    /// Expose direct reference to the embedded CoW engine for local tests.
    pub fn embedded_db(&self) -> &Arc<heliosdb_nano::EmbeddedDatabase> {
        &self.db
    }
}

#[cfg(feature = "nano-shadow")]
impl ShadowBackend for EmbeddedNanoShadowBackend {
    fn kind_name(&self) -> &'static str {
        "embedded-nano-cow"
    }

    fn begin_proposal<'a>(
        &'a self,
        name: &'a str,
        ttl_secs: u64,
        guards: Vec<String>,
        actor_role: &'a str,
        model_id: &'a str,
    ) -> ShadowFuture<'a, Result<String, OadsError>> {
        Box::pin(async move {
            let branch = format!("spectx_{}", sanitize_ident(name)?);
            let _ = self.db.drop_branch(&branch);
            self.db.create_branch(&branch).map_err(|e| {
                OadsError::FeatureNotSupported(format!("embedded create_branch: {e}"))
            })?;
            self.proposals.lock().await.insert(
                name.to_string(),
                EmbeddedProposalState {
                    branch: branch.clone(),
                    ttl_secs,
                    created_at: Instant::now(),
                    guards,
                    dml_log: Vec::new(),
                    rows_inserted: 0,
                    rows_updated: 0,
                    rows_deleted: 0,
                    rows_affected: 0,
                    actor_role: actor_role.to_string(),
                    model_id: model_id.to_string(),
                },
            );
            Ok(branch)
        })
    }

    fn exec_in_proposal<'a>(
        &'a self,
        name: &'a str,
        sql: &'a str,
        session_taint_mask: u16,
    ) -> ShadowFuture<'a, Result<OadsSyntheticResult, OadsError>> {
        Box::pin(async move {
            let (branch, guards, prior_affected) = {
                let map = self.proposals.lock().await;
                let p = map
                    .get(name)
                    .ok_or_else(|| OadsError::ProposalNotFound(name.to_string()))?;
                if p.created_at.elapsed().as_secs() > p.ttl_secs {
                    return Err(OadsError::ProposalExpired(name.to_string()));
                }
                (p.branch.clone(), p.guards.clone(), p.rows_affected)
            };
            let global_guards = self.global_guards.lock().await.clone();
            PgShadowBackend::check_static_guards(
                &guards,
                &global_guards,
                Some(sql),
                prior_affected,
                session_taint_mask,
            )?;
            let is_select = sql.trim_start().to_ascii_uppercase().starts_with("SELECT");
            let synth = self
                .db
                .with_request_branch_scope(&branch, || {
                    if is_select {
                        let tuples = self.db.query(sql, &[])?;
                        let cols = tuples
                            .first()
                            .map(|t| {
                                (0..t.values.len())
                                    .map(|i| OadsColumnDef::text(format!("col_{i}")))
                                    .collect()
                            })
                            .unwrap_or_default();
                        let rows = tuples
                            .into_iter()
                            .map(|t| t.values.into_iter().map(|v| Some(v.to_string())).collect())
                            .collect::<Vec<Vec<Option<String>>>>();
                        let tag = format!("SELECT {}", rows.len());
                        Ok(OadsSyntheticResult {
                            columns: cols,
                            rows,
                            command_tag: tag,
                            extra_headers: Vec::new(),
                        })
                    } else {
                        let affected = self.db.execute(sql)?;
                        Ok(OadsSyntheticResult::command(format!("OK {affected}")))
                    }
                })
                .map_err(|e| OadsError::InvalidSyntax(format!("embedded nano sql error: {e}")))?;
            if is_write_sql(sql) {
                let affected = command_row_count(&synth.command_tag);
                let upper = sql.trim_start().to_ascii_uppercase();
                let mut map = self.proposals.lock().await;
                if let Some(p) = map.get_mut(name) {
                    p.dml_log.push(sql.to_string());
                    p.rows_affected = p.rows_affected.saturating_add(affected);
                    if upper.starts_with("INSERT") {
                        p.rows_inserted = p.rows_inserted.saturating_add(affected);
                    } else if upper.starts_with("UPDATE") {
                        p.rows_updated = p.rows_updated.saturating_add(affected);
                    } else if upper.starts_with("DELETE") {
                        p.rows_deleted = p.rows_deleted.saturating_add(affected);
                    }
                }
            }
            Ok(synth
                .with_header("X-SpecTX-Proposal", name)
                .with_header("X-SpecTX-Backend", self.kind_name()))
        })
    }

    fn prove_proposal<'a>(
        &'a self,
        name: &'a str,
    ) -> ShadowFuture<'a, Result<LiveProof, OadsError>> {
        Box::pin(async move {
            let (branch, guards, ins, upd, del, affected, actor, model) = {
                let map = self.proposals.lock().await;
                let p = map
                    .get(name)
                    .ok_or_else(|| OadsError::ProposalNotFound(name.to_string()))?;
                (
                    p.branch.clone(),
                    p.guards.clone(),
                    p.rows_inserted,
                    p.rows_updated,
                    p.rows_deleted,
                    p.rows_affected,
                    p.actor_role.clone(),
                    p.model_id.clone(),
                )
            };
            let global_guards = self.global_guards.lock().await.clone();
            let mut rules = parse_guard_rules(&guards);
            rules.extend(global_guards.values().cloned());
            let mut evals = Vec::new();
            for rule in rules {
                match rule {
                    GuardRule::SqlAssertion(expr) => {
                        let res = self.db.with_request_branch_scope(&branch, || {
                            self.db.query(&format!("SELECT ({expr})"), &[])
                        });
                        match res {
                            Ok(rows) => {
                                let obs = rows
                                    .first()
                                    .and_then(|t| t.values.first())
                                    .map(ToString::to_string)
                                    .unwrap_or_else(|| "null".into());
                                evals.push(GuardEvaluation {
                                    expr,
                                    passed: is_truthy_scalar(&obs),
                                    observed_value: obs,
                                });
                            }
                            Err(e) => evals.push(GuardEvaluation {
                                expr,
                                passed: false,
                                observed_value: format!("error: {e}"),
                            }),
                        }
                    }
                    GuardRule::MaxRowsAffected(lim) => evals.push(GuardEvaluation {
                        expr: format_guard_rule(&rule),
                        passed: affected <= lim,
                        observed_value: affected.to_string(),
                    }),
                    GuardRule::NoDdlDrop => evals.push(GuardEvaluation {
                        expr: "NO_DDL_DROP".into(),
                        passed: true,
                        observed_value: "clean".into(),
                    }),
                    GuardRule::TrustGate(m) => evals.push(GuardEvaluation {
                        expr: format_guard_rule(&rule),
                        passed: true,
                        observed_value: format!("gate=0x{m:04x}"),
                    }),
                    _ => evals.push(GuardEvaluation {
                        expr: "UNSUPPORTED_GUARD".into(),
                        passed: false,
                        observed_value: "unsupported_guard".into(),
                    }),
                }
            }
            let manifest = DataPrManifest {
                spec_version: OADS_SPEC_VERSION.to_string(),
                proposal: name.to_string(),
                base_branch: "main".to_string(),
                base_scn: 0,
                rows_inserted: ins,
                rows_updated: upd,
                rows_deleted: del,
                guards: evals.clone(),
                actor_role: actor,
                model_id: model,
            };
            let canonical_json = manifest.to_canonical_json();
            let digest = manifest.digest();
            let proof = LiveProof {
                proposal: name.to_string(),
                digest,
                canonical_json,
                all_guards_passed: manifest.all_guards_passed(),
                guards: evals,
                rows_inserted: ins,
                rows_updated: upd,
                rows_deleted: del,
            };
            if let Some(url) = self.upstream.webhook_url.as_deref() {
                post_datapr_webhook(url, &proof).await;
            }
            Ok(proof)
        })
    }

    fn promote_proposal<'a>(
        &'a self,
        name: &'a str,
        _with_rebase: bool,
        session_taint_mask: u16,
    ) -> ShadowFuture<'a, Result<String, OadsError>> {
        Box::pin(async move {
            let (branch, guards, dml_log, affected) = {
                let map = self.proposals.lock().await;
                let p = map
                    .get(name)
                    .ok_or_else(|| OadsError::ProposalNotFound(name.to_string()))?;
                (
                    p.branch.clone(),
                    p.guards.clone(),
                    p.dml_log.clone(),
                    p.rows_affected,
                )
            };
            let global_guards = self.global_guards.lock().await.clone();
            PgShadowBackend::check_static_guards(
                &guards,
                &global_guards,
                None,
                affected,
                session_taint_mask,
            )?;
            let proof = self.prove_proposal(name).await?;
            if let Some(failed) = proof.guards.iter().find(|g| !g.passed) {
                return Err(OadsError::GuardInvariantFailed {
                    guard: failed.expr.clone(),
                    detail: format!("observed value '{}'", failed.observed_value),
                });
            }
            self.db
                .merge_branch(&branch)
                .map_err(|e| OadsError::RebaseConflict {
                    proposal: format!("{name}: {e}"),
                    conflicts: 1,
                })?;
            let _ = self.db.drop_branch(&branch);
            if !self.upstream.host.is_empty() && self.upstream.port > 0 {
                let cfg = self.upstream.to_backend_config(None);
                if let Ok(mut client) = BackendClient::connect(&cfg).await {
                    let _ = client.execute("BEGIN ISOLATION LEVEL SERIALIZABLE").await;
                    for stmt in &dml_log {
                        if client.execute(stmt).await.is_err() {
                            let _ = client.execute("ROLLBACK").await;
                            client.close().await;
                            return Err(OadsError::RebaseConflict {
                                proposal: name.to_string(),
                                conflicts: 1,
                            });
                        }
                    }
                    let _ = client.execute("COMMIT").await;
                    client.close().await;
                }
            }
            self.proposals.lock().await.remove(name);
            Ok(proof.digest)
        })
    }

    fn revert_proposal<'a>(&'a self, name: &'a str) -> ShadowFuture<'a, Result<(), OadsError>> {
        Box::pin(async move {
            let branch = self
                .proposals
                .lock()
                .await
                .remove(name)
                .map(|p| p.branch)
                .ok_or_else(|| OadsError::ProposalNotFound(name.to_string()))?;
            let _ = self.db.drop_branch(&branch);
            Ok(())
        })
    }

    fn race_proposals<'a>(
        &'a self,
        prefix: &'a str,
        score_expr: &'a str,
        promote_top: u32,
        with_rebase: bool,
        session_taint_mask: u16,
    ) -> ShadowFuture<'a, Result<LiveRaceOutcome, OadsError>> {
        Box::pin(async move {
            let candidates: Vec<(String, String)> = self
                .proposals
                .lock()
                .await
                .iter()
                .filter(|(k, _)| k.starts_with(prefix))
                .map(|(k, v)| (k.clone(), v.branch.clone()))
                .collect();
            if candidates.is_empty() {
                return Err(OadsError::ProposalNotFound(format!("prefix '{prefix}'")));
            }
            let mut best: Option<(String, f64, String)> = None;
            let mut all_names = Vec::new();
            for (name, branch) in candidates {
                all_names.push(name.clone());
                let proof = match self.prove_proposal(&name).await {
                    Ok(p) if p.all_guards_passed => p,
                    _ => continue,
                };
                let score = self
                    .db
                    .with_request_branch_scope(&branch, || {
                        self.db.query(&format!("SELECT ({score_expr})"), &[])
                    })
                    .ok()
                    .and_then(|rows| rows.first().and_then(|t| t.values.first()).cloned())
                    .and_then(|v| v.to_string().parse::<f64>().ok())
                    .unwrap_or(f64::NEG_INFINITY);
                if best.as_ref().is_none_or(|(_, s, _)| score > *s) {
                    best = Some((name, score, proof.digest));
                }
            }
            let (winner, winning_score, winning_digest) =
                best.ok_or_else(|| OadsError::GuardInvariantFailed {
                    guard: "RACE".into(),
                    detail: format!("no candidate matching '{prefix}' passed all guards"),
                })?;
            let promoted = if promote_top >= 1 {
                self.promote_proposal(&winner, with_rebase, session_taint_mask)
                    .await?;
                true
            } else {
                false
            };
            let mut discarded = Vec::new();
            for name in all_names {
                if name != winner {
                    let _ = self.revert_proposal(&name).await;
                    discarded.push(name);
                }
            }
            Ok(LiveRaceOutcome {
                winner,
                winning_score,
                winning_digest,
                promoted,
                discarded,
            })
        })
    }

    fn list_proposals<'a>(&'a self) -> ShadowFuture<'a, Vec<ProposalInfo>> {
        Box::pin(async move {
            let globals = self.global_guards.lock().await.len();
            self.proposals
                .lock()
                .await
                .values()
                .map(|p| ProposalInfo {
                    name: p.branch.clone(),
                    sandbox: p.branch.clone(),
                    backend: self.kind_name().to_string(),
                    ttl_secs: p.ttl_secs,
                    age_secs: p.created_at.elapsed().as_secs(),
                    guard_count: p.guards.len() + globals,
                    hydrated_tables: 0,
                    dml_count: p.dml_log.len(),
                    rows_affected: p.rows_affected,
                })
                .collect()
        })
    }

    fn add_global_guard<'a>(
        &'a self,
        name: &'a str,
        rule: GuardRule,
    ) -> ShadowFuture<'a, Result<(), OadsError>> {
        Box::pin(async move {
            self.global_guards
                .lock()
                .await
                .insert(name.to_string(), rule);
            Ok(())
        })
    }

    fn remove_global_guard<'a>(&'a self, name: &'a str) -> ShadowFuture<'a, Result<(), OadsError>> {
        Box::pin(async move {
            if self.global_guards.lock().await.remove(name).is_none() {
                return Err(OadsError::ProposalNotFound(format!("guard '{name}'")));
            }
            Ok(())
        })
    }
}

#[cfg(all(test, feature = "nano-shadow"))]
mod embedded_tests {
    use super::*;

    #[tokio::test]
    async fn embedded_nano_cow_lifecycle() {
        let upstream = UpstreamConfig {
            host: "127.0.0.1".into(),
            port: 5432,
            user: "postgres".into(),
            password: None,
            database: "postgres".into(),
            webhook_url: None,
        };
        let backend = EmbeddedNanoShadowBackend::new(upstream).expect("embedded nano init");
        assert_eq!(backend.kind_name(), "embedded-nano-cow");
        backend
            .embedded_db()
            .execute("CREATE TABLE accounts (id INT, balance INT)")
            .expect("create table");
        backend
            .embedded_db()
            .execute("INSERT INTO accounts VALUES (1, 100)")
            .expect("seed row");

        let branch = backend
            .begin_proposal("p1", 300, vec![], "agent", "test")
            .await
            .expect("begin proposal");
        assert!(branch.contains("spectx_p1"));

        backend
            .exec_in_proposal("p1", "UPDATE accounts SET balance = 250 WHERE id = 1", 0)
            .await
            .expect("update in branch");

        // Isolated from main.
        let main_rows = backend
            .embedded_db()
            .query("SELECT balance FROM accounts WHERE id = 1", &[])
            .expect("query main");
        assert!(format!("{:?}", main_rows[0].values[0]).contains("100"));

        let proof = backend.prove_proposal("p1").await.expect("prove");
        assert!(proof.all_guards_passed);
        assert!(proof.digest.starts_with("sha256:"));
        assert_eq!(proof.digest.len(), 71);

        let digest = backend
            .promote_proposal("p1", false, 0)
            .await
            .expect("promote");
        assert_eq!(digest, proof.digest);

        let after_rows = backend
            .embedded_db()
            .query("SELECT balance FROM accounts WHERE id = 1", &[])
            .expect("query main after promote");
        assert!(format!("{:?}", after_rows[0].values[0]).contains("250"));

        backend
            .begin_proposal("p2", 300, vec![], "agent", "test")
            .await
            .expect("begin p2");
        backend.revert_proposal("p2").await.expect("revert p2");
    }
}
