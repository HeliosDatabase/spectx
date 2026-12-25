#![forbid(unsafe_code)]
//! `HeliosProxy` OADS hook adapter wiring `SpecTX` / `DataPR` across PostgreSQL
//! wire (`Simple` + `Extended`), HTTP `/sql`, and MCP tools.

use std::sync::Arc;

use heliosdb_proxy::config::{NodeConfig, NodeRole, ProxyConfig};
use heliosdb_proxy::oads::{
    OadsFuture, OadsHttpHook, OadsHttpRouteResponse, OadsMcpHook, OadsMcpToolDef,
    OadsMcpToolResult, OadsPreQueryAction, OadsQueryHook, OadsRefusal, OadsRegistry,
    OadsRegistryBuilder, OadsRequestContext, OadsSyntheticResult,
};
use heliosdb_proxy::server::ProxyServer;
use serde_json::{json, Value};

use crate::shadow::{
    oads_error_to_refusal, open_shadow_backend, ShadowBackend, ShadowBackendKind, UpstreamConfig,
};
use oads_core::spectx::{parse_spectx_sql, SpecTxStmt};

/// Runtime options for `spectx-proxy serve`.
#[derive(Debug, Clone)]
pub struct SpecTxServeOptions {
    pub listen_address: String,
    pub upstream: UpstreamConfig,
    pub http_listen: Option<String>,
    pub mcp_listen: Option<String>,
    pub backend_kind: ShadowBackendKind,
}

/// OADS hook implementation routing SpecTX SQL and active-proposal DML into a [`ShadowBackend`].
pub struct SpecTxProxyHook {
    backend: Arc<dyn ShadowBackend>,
}

impl SpecTxProxyHook {
    /// Wrap a [`ShadowBackend`] in a reusable [`SpecTxProxyHook`].
    pub fn new(backend: Arc<dyn ShadowBackend>) -> Self {
        Self { backend }
    }

    /// Access the underlying [`ShadowBackend`].
    pub fn backend(&self) -> &Arc<dyn ShadowBackend> {
        &self.backend
    }

    fn is_spectx_statement(sql: &str) -> bool {
        let upper = sql.trim_start().to_ascii_uppercase();
        upper.starts_with("BEGIN PROPOSAL")
            || upper.starts_with("PROVE PROPOSAL")
            || upper.starts_with("PROMOTE PROPOSAL")
            || upper.starts_with("REVERT PROPOSAL")
            || upper.starts_with("RACE ")
            || upper.starts_with("CREATE GUARD")
            || upper.starts_with("DROP GUARD")
            || upper == "SHOW PROPOSALS"
            || upper == "SHOW PROPOSALS;"
    }
}

impl OadsQueryHook for SpecTxProxyHook {
    fn pre_query<'a>(
        &'a self,
        ctx: &'a OadsRequestContext,
        sql: &'a str,
    ) -> OadsFuture<'a, OadsPreQueryAction> {
        Box::pin(async move {
            let trimmed = sql.trim();
            let taint_mask = ctx
                .session
                .taint_mask
                .load(std::sync::atomic::Ordering::Acquire);
            if Self::is_spectx_statement(trimmed) {
                let stmt = match parse_spectx_sql(trimmed) {
                    Ok(s) => s,
                    Err(e) => return OadsPreQueryAction::Refuse(oads_error_to_refusal(e)),
                };
                match stmt {
                    SpecTxStmt::BeginProposal {
                        name,
                        ttl_secs,
                        guards,
                    } => {
                        let actor = ctx
                            .session
                            .actor_role
                            .read()
                            .clone()
                            .unwrap_or_else(|| ctx.user.clone());
                        let model = ctx
                            .session
                            .model_id
                            .read()
                            .clone()
                            .unwrap_or_else(|| "unknown".into());
                        match self
                            .backend
                            .begin_proposal(&name, ttl_secs, guards, &actor, &model)
                            .await
                        {
                            Ok(sandbox) => {
                                *ctx.session.active_proposal.write() = Some(name.clone());
                                let synth = OadsSyntheticResult::single_text(
                                    "sandbox",
                                    sandbox,
                                    "BEGIN PROPOSAL",
                                )
                                .with_header("X-SpecTX-Proposal", name)
                                .with_header("X-SpecTX-Backend", self.backend.kind_name());
                                OadsPreQueryAction::Reply(synth)
                            }
                            Err(e) => OadsPreQueryAction::Refuse(oads_error_to_refusal(e)),
                        }
                    }
                    SpecTxStmt::ProveProposal { name } => {
                        match self.backend.prove_proposal(&name).await {
                            Ok(proof) => {
                                let synth = OadsSyntheticResult::single_text(
                                    "datapr_json",
                                    proof.canonical_json,
                                    "PROVE PROPOSAL",
                                )
                                .with_header("X-SpecTX-Proposal", name)
                                .with_header("X-SpecTX-Digest", proof.digest);
                                OadsPreQueryAction::Reply(synth)
                            }
                            Err(e) => OadsPreQueryAction::Refuse(oads_error_to_refusal(e)),
                        }
                    }
                    SpecTxStmt::PromoteProposal { name, with_rebase } => {
                        match self
                            .backend
                            .promote_proposal(&name, with_rebase, taint_mask)
                            .await
                        {
                            Ok(digest) => {
                                let mut active = ctx.session.active_proposal.write();
                                if active.as_deref() == Some(name.as_str()) {
                                    *active = None;
                                }
                                let synth = OadsSyntheticResult::single_text(
                                    "digest",
                                    digest.clone(),
                                    "PROMOTE PROPOSAL",
                                )
                                .with_header("X-SpecTX-Proposal", name)
                                .with_header("X-SpecTX-Digest", digest);
                                OadsPreQueryAction::Reply(synth)
                            }
                            Err(e) => OadsPreQueryAction::Refuse(oads_error_to_refusal(e)),
                        }
                    }
                    SpecTxStmt::RevertProposal { name } => {
                        match self.backend.revert_proposal(&name).await {
                            Ok(()) => {
                                let mut active = ctx.session.active_proposal.write();
                                if active.as_deref() == Some(name.as_str()) {
                                    *active = None;
                                }
                                OadsPreQueryAction::Reply(
                                    OadsSyntheticResult::command("REVERT PROPOSAL")
                                        .with_header("X-SpecTX-Proposal", name),
                                )
                            }
                            Err(e) => OadsPreQueryAction::Refuse(oads_error_to_refusal(e)),
                        }
                    }
                    SpecTxStmt::RaceProposals {
                        prefix,
                        score_expr,
                        promote_top,
                        with_rebase,
                        ..
                    } => {
                        match self
                            .backend
                            .race_proposals(
                                &prefix,
                                &score_expr,
                                promote_top,
                                with_rebase,
                                taint_mask,
                            )
                            .await
                        {
                            Ok(outcome) => {
                                let payload = json!({
                                    "winner": outcome.winner,
                                    "winning_score": outcome.winning_score,
                                    "winning_digest": outcome.winning_digest,
                                    "promoted": outcome.promoted,
                                    "discarded": outcome.discarded,
                                });
                                let synth = OadsSyntheticResult::single_text(
                                    "race_outcome",
                                    payload.to_string(),
                                    "RACE",
                                )
                                .with_header("X-SpecTX-Winner", outcome.winner)
                                .with_header("X-SpecTX-Digest", outcome.winning_digest);
                                OadsPreQueryAction::Reply(synth)
                            }
                            Err(e) => OadsPreQueryAction::Refuse(oads_error_to_refusal(e)),
                        }
                    }
                    SpecTxStmt::CreateGuard { name, rule } => {
                        match self.backend.add_global_guard(&name, rule).await {
                            Ok(()) => OadsPreQueryAction::Reply(OadsSyntheticResult::command(
                                "CREATE GUARD",
                            )),
                            Err(e) => OadsPreQueryAction::Refuse(oads_error_to_refusal(e)),
                        }
                    }
                    SpecTxStmt::DropGuard { name } => {
                        match self.backend.remove_global_guard(&name).await {
                            Ok(()) => OadsPreQueryAction::Reply(OadsSyntheticResult::command(
                                "DROP GUARD",
                            )),
                            Err(e) => OadsPreQueryAction::Refuse(oads_error_to_refusal(e)),
                        }
                    }
                    SpecTxStmt::ShowProposals => {
                        let list = self.backend.list_proposals().await;
                        let rows = list
                            .into_iter()
                            .map(|p| {
                                vec![
                                    Some(p.name),
                                    Some(p.sandbox),
                                    Some(p.backend),
                                    Some(p.ttl_secs.to_string()),
                                    Some(p.rows_affected.to_string()),
                                    Some(p.guard_count.to_string()),
                                ]
                            })
                            .collect();
                        let synth = OadsSyntheticResult {
                            columns: vec![
                                heliosdb_proxy::oads::OadsColumnDef::text("proposal"),
                                heliosdb_proxy::oads::OadsColumnDef::text("sandbox"),
                                heliosdb_proxy::oads::OadsColumnDef::text("backend"),
                                heliosdb_proxy::oads::OadsColumnDef::text("ttl_secs"),
                                heliosdb_proxy::oads::OadsColumnDef::text("rows_affected"),
                                heliosdb_proxy::oads::OadsColumnDef::text("guards"),
                            ],
                            rows,
                            command_tag: "SHOW PROPOSALS".into(),
                            extra_headers: Vec::new(),
                        };
                        OadsPreQueryAction::Reply(synth)
                    }
                    _ => OadsPreQueryAction::Refuse(OadsRefusal::new(
                        "42601",
                        "unsupported SpecTX statement",
                        400,
                    )),
                }
            } else {
                let active_proposal = ctx.session.active_proposal.read().clone();
                if let Some(active) = active_proposal {
                    // Avoid intercepting session-control commands locally.
                    let upper = trimmed.to_ascii_uppercase();
                    if upper.starts_with("SET ") || upper.starts_with("SHOW ") {
                        return OadsPreQueryAction::Forward;
                    }
                    match self
                        .backend
                        .exec_in_proposal(&active, trimmed, taint_mask)
                        .await
                    {
                        Ok(synth) => OadsPreQueryAction::Reply(synth),
                        Err(e) => OadsPreQueryAction::Refuse(oads_error_to_refusal(e)),
                    }
                } else {
                    OadsPreQueryAction::Forward
                }
            }
        })
    }
}

impl OadsHttpHook for SpecTxProxyHook {
    fn after_response(&self, ctx: &OadsRequestContext, _status: u16) -> Vec<(String, String)> {
        let mut out = vec![(
            "X-SpecTX-Backend".to_string(),
            self.backend.kind_name().to_string(),
        )];
        if let Some(p) = ctx.session.active_proposal.read().clone() {
            out.push(("X-SpecTX-Proposal".to_string(), p));
        }
        out
    }

    fn handle_custom_route<'a>(
        &'a self,
        ctx: &'a OadsRequestContext,
        method: &'a str,
        path: &'a str,
        body: &'a [u8],
    ) -> OadsFuture<'a, Option<OadsHttpRouteResponse>> {
        let clean = path.split('?').next().unwrap_or(path).to_string();
        let method = method.to_string();
        let body = body.to_vec();
        let taint_mask = ctx
            .session
            .taint_mask
            .load(std::sync::atomic::Ordering::Acquire);
        let actor = ctx
            .session
            .actor_role
            .read()
            .clone()
            .unwrap_or_else(|| ctx.user.clone());
        let model = ctx
            .session
            .model_id
            .read()
            .clone()
            .unwrap_or_else(|| "http".into());
        Box::pin(async move {
            if method == "GET" && clean == "/v1/oads/standards" {
                return Some(OadsHttpRouteResponse::json(
                    200,
                    heliosdb_proxy::oads::engines::standards_catalog_json(),
                ));
            }
            if method == "GET" && clean == "/v1/proposals" {
                let items: Vec<Value> = self
                    .backend
                    .list_proposals()
                    .await
                    .into_iter()
                    .map(|p| {
                        json!({
                            "name": p.name,
                            "sandbox": p.sandbox,
                            "backend": p.backend,
                            "ttl_secs": p.ttl_secs,
                            "rows_affected": p.rows_affected,
                            "guard_count": p.guard_count,
                        })
                    })
                    .collect();
                return Some(OadsHttpRouteResponse::json(
                    200,
                    json!({"proposals": items}),
                ));
            }
            if method == "POST" && clean == "/v1/proposals" {
                let parsed: Value = match serde_json::from_slice(&body) {
                    Ok(v) => v,
                    Err(e) => {
                        return Some(OadsHttpRouteResponse::json(
                            400,
                            json!({"error": format!("invalid JSON: {e}")}),
                        ))
                    }
                };
                let Some(name) = parsed
                    .get("name")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                else {
                    return Some(OadsHttpRouteResponse::json(
                        400,
                        json!({"error": "proposal name required", "sqlstate": "ST001"}),
                    ));
                };
                let ttl_secs = parsed
                    .get("ttl_secs")
                    .and_then(Value::as_u64)
                    .unwrap_or(300);
                let guards: Vec<String> = parsed
                    .get("guards")
                    .and_then(Value::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter_map(Value::as_str)
                            .map(str::to_string)
                            .collect()
                    })
                    .unwrap_or_default();
                return Some(
                    match self
                        .backend
                        .begin_proposal(name, ttl_secs, guards, &actor, &model)
                        .await
                    {
                        Ok(sandbox) => OadsHttpRouteResponse::json(
                            201,
                            json!({
                                "name": name,
                                "sandbox": sandbox,
                                "backend": self.backend.kind_name(),
                                "ttl_secs": ttl_secs,
                                "status": "open",
                            }),
                        )
                        .with_header("X-SpecTX-Proposal", name)
                        .with_header("X-SpecTX-Backend", self.backend.kind_name()),
                        Err(e) => {
                            let r = oads_error_to_refusal(e);
                            OadsHttpRouteResponse::json(r.http_status, r.to_http_json())
                        }
                    },
                );
            }
            if method == "POST" && clean.starts_with("/v1/proposals/") {
                let rest = &clean["/v1/proposals/".len()..];
                if let Some((name, action)) = rest.rsplit_once('/') {
                    match action {
                        "prove" => {
                            return Some(match self.backend.prove_proposal(name).await {
                                Ok(proof) => OadsHttpRouteResponse::json(
                                    200,
                                    json!({
                                        "name": name,
                                        "digest": proof.digest,
                                        "receipt": proof.digest,
                                        "datapr_json": proof.canonical_json,
                                        "verified": true,
                                    }),
                                )
                                .with_header("X-SpecTX-Proposal", name)
                                .with_header("X-SpecTX-Digest", proof.digest),
                                Err(e) => {
                                    let r = oads_error_to_refusal(e);
                                    OadsHttpRouteResponse::json(r.http_status, r.to_http_json())
                                }
                            });
                        }
                        "promote" => {
                            let with_rebase = serde_json::from_slice::<Value>(&body)
                                .ok()
                                .and_then(|v| v.get("with_rebase").and_then(Value::as_bool))
                                .unwrap_or(false);
                            return Some(
                                match self
                                    .backend
                                    .promote_proposal(name, with_rebase, taint_mask)
                                    .await
                                {
                                    Ok(digest) => OadsHttpRouteResponse::json(
                                        200,
                                        json!({
                                            "name": name,
                                            "status": "promoted",
                                            "digest": digest,
                                        }),
                                    )
                                    .with_header("X-SpecTX-Proposal", name)
                                    .with_header("X-SpecTX-Digest", digest),
                                    Err(e) => {
                                        let r = oads_error_to_refusal(e);
                                        OadsHttpRouteResponse::json(r.http_status, r.to_http_json())
                                    }
                                },
                            );
                        }
                        "revert" => {
                            return Some(match self.backend.revert_proposal(name).await {
                                Ok(()) => OadsHttpRouteResponse::json(
                                    200,
                                    json!({
                                        "name": name,
                                        "status": "reverted",
                                    }),
                                )
                                .with_header("X-SpecTX-Proposal", name),
                                Err(e) => {
                                    let r = oads_error_to_refusal(e);
                                    OadsHttpRouteResponse::json(r.http_status, r.to_http_json())
                                }
                            });
                        }
                        _ => {}
                    }
                }
            }
            None
        })
    }
}

impl OadsMcpHook for SpecTxProxyHook {
    fn extra_tools(&self) -> Vec<OadsMcpToolDef> {
        vec![
            OadsMcpToolDef {
                name: "spectx_begin_proposal".into(),
                description:
                    "Open an isolated SpecTX proposal sandbox with optional SQL/static guards."
                        .into(),
                input_schema: json!({
                    "type": "object",
                    "properties": {
                        "name": { "type": "string" },
                        "ttl_secs": { "type": "integer", "default": 900 },
                        "guards": { "type": "array", "items": { "type": "string" } }
                    },
                    "required": ["name"]
                }),
            },
            OadsMcpToolDef {
                name: "spectx_prove".into(),
                description:
                    "Evaluate guards and emit deterministic RFC 8785 .dpr.json + SHA-256 digest."
                        .into(),
                input_schema: json!({
                    "type": "object",
                    "properties": { "name": { "type": "string" } },
                    "required": ["name"]
                }),
            },
            OadsMcpToolDef {
                name: "spectx_promote".into(),
                description:
                    "Atomically promote a proved proposal onto production if all guards pass."
                        .into(),
                input_schema: json!({
                    "type": "object",
                    "properties": {
                        "name": { "type": "string" },
                        "with_rebase": { "type": "boolean", "default": false }
                    },
                    "required": ["name"]
                }),
            },
            OadsMcpToolDef {
                name: "spectx_revert".into(),
                description: "Discard a proposal sandbox without touching production.".into(),
                input_schema: json!({
                    "type": "object",
                    "properties": { "name": { "type": "string" } },
                    "required": ["name"]
                }),
            },
            OadsMcpToolDef {
                name: "spectx_race".into(),
                description:
                    "Score competing proposals by prefix, promote top winner, and discard losers."
                        .into(),
                input_schema: json!({
                    "type": "object",
                    "properties": {
                        "prefix": { "type": "string" },
                        "score_expr": { "type": "string" },
                        "promote_top": { "type": "integer", "default": 1 }
                    },
                    "required": ["prefix", "score_expr"]
                }),
            },
            OadsMcpToolDef {
                name: "spectx_list_proposals".into(),
                description: "List all active SpecTX proposal sandboxes.".into(),
                input_schema: json!({ "type": "object", "properties": {} }),
            },
        ]
    }

    fn call_tool<'a>(
        &'a self,
        ctx: &'a OadsRequestContext,
        tool_name: &'a str,
        args: &'a Value,
    ) -> OadsFuture<'a, Option<Result<OadsMcpToolResult, OadsRefusal>>> {
        Box::pin(async move {
            let taint = ctx
                .session
                .taint_mask
                .load(std::sync::atomic::Ordering::Acquire);
            match tool_name {
                "spectx_begin_proposal" => {
                    let Some(name) = args.get("name").and_then(Value::as_str) else {
                        return Some(Err(OadsRefusal::new("42601", "missing 'name'", 400)));
                    };
                    let ttl_secs = args.get("ttl_secs").and_then(Value::as_u64).unwrap_or(900);
                    let guards: Vec<String> = args
                        .get("guards")
                        .and_then(Value::as_array)
                        .map(|arr| {
                            arr.iter()
                                .filter_map(Value::as_str)
                                .map(str::to_string)
                                .collect()
                        })
                        .unwrap_or_default();
                    let res = self
                        .backend
                        .begin_proposal(name, ttl_secs, guards, &ctx.user, "mcp-agent")
                        .await
                        .map(|sandbox| {
                            *ctx.session.active_proposal.write() = Some(name.to_string());
                            let obj = json!({
                                "proposal": name,
                                "sandbox": sandbox,
                                "backend": self.backend.kind_name(),
                            });
                            OadsMcpToolResult {
                                text: obj.to_string(),
                                structured_content: Some(obj),
                                extra_headers: vec![("X-SpecTX-Proposal".into(), name.into())],
                            }
                        })
                        .map_err(oads_error_to_refusal);
                    Some(res)
                }
                "spectx_prove" => {
                    let Some(name) = args.get("name").and_then(Value::as_str) else {
                        return Some(Err(OadsRefusal::new("42601", "missing 'name'", 400)));
                    };
                    let res = self
                        .backend
                        .prove_proposal(name)
                        .await
                        .map(|proof| {
                            let obj = json!({
                                "proposal": proof.proposal,
                                "digest": proof.digest,
                                "all_guards_passed": proof.all_guards_passed,
                                "canonical_json": proof.canonical_json,
                            });
                            OadsMcpToolResult {
                                text: obj.to_string(),
                                structured_content: Some(obj),
                                extra_headers: vec![
                                    ("X-SpecTX-Proposal".into(), name.into()),
                                    ("X-SpecTX-Digest".into(), proof.digest),
                                ],
                            }
                        })
                        .map_err(oads_error_to_refusal);
                    Some(res)
                }
                "spectx_promote" => {
                    let Some(name) = args.get("name").and_then(Value::as_str) else {
                        return Some(Err(OadsRefusal::new("42601", "missing 'name'", 400)));
                    };
                    let with_rebase = args
                        .get("with_rebase")
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                    let res = self
                        .backend
                        .promote_proposal(name, with_rebase, taint)
                        .await
                        .map(|digest| {
                            let mut active = ctx.session.active_proposal.write();
                            if active.as_deref() == Some(name) {
                                *active = None;
                            }
                            let obj =
                                json!({ "proposal": name, "promoted": true, "digest": digest });
                            OadsMcpToolResult {
                                text: obj.to_string(),
                                structured_content: Some(obj),
                                extra_headers: vec![
                                    ("X-SpecTX-Proposal".into(), name.into()),
                                    ("X-SpecTX-Digest".into(), digest),
                                ],
                            }
                        })
                        .map_err(oads_error_to_refusal);
                    Some(res)
                }
                "spectx_revert" => {
                    let Some(name) = args.get("name").and_then(Value::as_str) else {
                        return Some(Err(OadsRefusal::new("42601", "missing 'name'", 400)));
                    };
                    let res = self
                        .backend
                        .revert_proposal(name)
                        .await
                        .map(|()| {
                            let mut active = ctx.session.active_proposal.write();
                            if active.as_deref() == Some(name) {
                                *active = None;
                            }
                            let obj = json!({ "proposal": name, "reverted": true });
                            OadsMcpToolResult {
                                text: obj.to_string(),
                                structured_content: Some(obj),
                                extra_headers: vec![("X-SpecTX-Proposal".into(), name.into())],
                            }
                        })
                        .map_err(oads_error_to_refusal);
                    Some(res)
                }
                "spectx_race" => {
                    let (Some(prefix), Some(score_expr)) = (
                        args.get("prefix").and_then(Value::as_str),
                        args.get("score_expr").and_then(Value::as_str),
                    ) else {
                        return Some(Err(OadsRefusal::new(
                            "42601",
                            "missing 'prefix' or 'score_expr'",
                            400,
                        )));
                    };
                    let promote_top =
                        args.get("promote_top").and_then(Value::as_u64).unwrap_or(1) as u32;
                    let res = self
                        .backend
                        .race_proposals(prefix, score_expr, promote_top, true, taint)
                        .await
                        .map(|o| {
                            let obj = json!({
                                "winner": o.winner,
                                "winning_score": o.winning_score,
                                "winning_digest": o.winning_digest,
                                "promoted": o.promoted,
                                "discarded": o.discarded,
                            });
                            OadsMcpToolResult {
                                text: obj.to_string(),
                                structured_content: Some(obj),
                                extra_headers: vec![
                                    ("X-SpecTX-Winner".into(), o.winner),
                                    ("X-SpecTX-Digest".into(), o.winning_digest),
                                ],
                            }
                        })
                        .map_err(oads_error_to_refusal);
                    Some(res)
                }
                "spectx_list_proposals" => {
                    let list = self.backend.list_proposals().await;
                    let arr: Vec<Value> = list
                        .into_iter()
                        .map(|p| {
                            json!({
                                "name": p.name,
                                "sandbox": p.sandbox,
                                "backend": p.backend,
                                "ttl_secs": p.ttl_secs,
                                "age_secs": p.age_secs,
                                "guards": p.guard_count,
                                "rows_affected": p.rows_affected,
                            })
                        })
                        .collect();
                    let obj = json!({ "proposals": arr });
                    Some(Ok(OadsMcpToolResult {
                        text: obj.to_string(),
                        structured_content: Some(obj),
                        extra_headers: Vec::new(),
                    }))
                }
                _ => None,
            }
        })
    }
}

/// Build an [`OadsRegistry`] containing only the SpecTX hook.
pub fn build_spectx_registry(backend: Arc<dyn ShadowBackend>) -> Arc<OadsRegistry> {
    let hook = Arc::new(SpecTxProxyHook::new(backend));
    OadsRegistryBuilder::new()
        .with_query_hook(hook.clone())
        .with_mcp_hook(hook.clone())
        .with_http_hook(hook)
        .build()
}

/// Build a live [`ProxyServer`] configured with `SpecTX` across PG wire, HTTP `/sql`, and MCP.
pub async fn build_spectx_proxy_server(
    opts: SpecTxServeOptions,
) -> Result<(ProxyServer, Arc<dyn ShadowBackend>), String> {
    let backend = open_shadow_backend(opts.upstream.clone(), opts.backend_kind).await?;
    let mut cfg = ProxyConfig {
        listen_address: opts.listen_address,
        ..ProxyConfig::default()
    };
    cfg.oads.enabled = true;
    let mut primary = NodeConfig::new(opts.upstream.host.clone(), opts.upstream.port);
    primary.role = NodeRole::Primary;
    primary.weight = 1;
    primary.enabled = true;
    primary.name = Some("primary".into());
    cfg.nodes = vec![primary];
    if let Some(http_addr) = opts.http_listen {
        cfg.http_gateway.enabled = true;
        cfg.http_gateway.listen_address = http_addr;
        cfg.http_gateway.backend_host = opts.upstream.host.clone();
        cfg.http_gateway.backend_port = opts.upstream.port;
        cfg.http_gateway.backend_user = opts.upstream.user.clone();
        cfg.http_gateway.backend_password = opts.upstream.password.clone();
        cfg.http_gateway.backend_database = Some(opts.upstream.database.clone());
    }
    if let Some(mcp_addr) = opts.mcp_listen {
        cfg.mcp.enabled = true;
        cfg.mcp.listen_address = mcp_addr;
        cfg.mcp.backend_host = opts.upstream.host.clone();
        cfg.mcp.backend_port = opts.upstream.port;
        cfg.mcp.backend_user = opts.upstream.user.clone();
        cfg.mcp.backend_password = opts.upstream.password.clone();
        cfg.mcp.backend_database = Some(opts.upstream.database.clone());
        cfg.mcp.read_only = false;
    }
    let reg = build_spectx_registry(Arc::clone(&backend));
    let server = ProxyServer::new(cfg)
        .map_err(|e| format!("failed to build ProxyServer: {e}"))?
        .with_oads_registry(reg);
    Ok((server, backend))
}
