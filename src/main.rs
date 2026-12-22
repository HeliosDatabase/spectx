#![forbid(unsafe_code)]
//! `spectx-proxy`: `OADS-001` SpecTX / `DataPR` v0.1 CLI and live proxy server.

use std::env;
use std::process;

use oads_core::OADS_SPEC_VERSION;
use spectx::proxy::{build_spectx_proxy_server, SpecTxServeOptions};
use spectx::shadow::{ShadowBackendKind, UpstreamConfig};
use spectx::{parse_spectx_sql, InMemorySpecTxEngine, MutationKind};

const CLI_VERSION: &str = env!("CARGO_PKG_VERSION");

fn print_usage() {
    println!(
        "spectx-proxy {CLI_VERSION} — OADS-001 SpecTX / DataPR CLI (Powered by HeliosDB)\n\
         \n\
         USAGE:\n\
         \x20 spectx-proxy --demo\n\
         \x20 spectx-proxy parse \"<SPECT-SQL>\"\n\
         \x20 spectx-proxy serve --upstream <host:port> --listen <host:port> [OPTIONS]\n\
         \x20 spectx-proxy --version\n\
         \x20 spectx-proxy --help\n\
         \n\
         SERVE OPTIONS:\n\
         \x20 --upstream <host:port>     Upstream PostgreSQL or HeliosDB-Nano address\n\
         \x20 --listen <host:port>       PG wire listen address (default 127.0.0.1:6432)\n\
         \x20 --user <user>              Upstream user (default postgres)\n\
         \x20 --password <pass>          Upstream password (optional)\n\
         \x20 --database <db>            Upstream database (default postgres)\n\
         \x20 --http-listen <addr>       Optional HTTP POST /sql gateway address\n\
         \x20 --mcp-listen <addr>        Optional MCP JSON-RPC gateway address\n\
         \x20 --backend <kind>           auto|postgres|nano|embedded-nano (default auto)\n\
         \x20 --webhook-url <url>        Optional DataPR webhook URL on PROVE"
    );
}

fn run_demo() -> Result<(), String> {
    println!("=== SpecTX (OADS-001 v{OADS_SPEC_VERSION}) Reference Demo ===");

    let mut engine = InMemorySpecTxEngine::new();
    engine.seed_table("ledger", &[("acct-101", 10_000), ("acct-102", 5_000)]);
    println!(
        "[main @ SCN {}] seeded ledger sum = {}",
        engine.main_scn(),
        engine.table_sum("ledger")
    );

    let begin_sql = "BEGIN PROPOSAL 'refund-492' TTL '15m' \
        GUARD (SELECT SUM(balance) FROM ledger) >= 0 \
        GUARD (SELECT COUNT(*) FROM deleted_rows) < 50;";
    let parsed_begin = engine
        .execute_sql(begin_sql, "support_agent", "spectx-demo")
        .map_err(|e| e.to_string())?;
    println!("[1/5 BEGIN PROPOSAL] parsed: {parsed_begin:?}");

    engine
        .record_mutation(
            "refund-492",
            "ledger",
            "acct-101",
            MutationKind::Update,
            Some(9_500),
        )
        .map_err(|e| e.to_string())?;
    engine
        .record_mutation(
            "refund-492",
            "ledger",
            "acct-refund-492",
            MutationKind::Insert,
            Some(500),
        )
        .map_err(|e| e.to_string())?;

    engine
        .begin_proposal(
            "rogue-drain",
            300,
            vec!["(SELECT SUM(balance) FROM ledger) >= 0".into()],
            "support_agent",
            "injected-agent",
        )
        .map_err(|e| e.to_string())?;
    engine
        .record_mutation(
            "rogue-drain",
            "ledger",
            "acct-101",
            MutationKind::Update,
            Some(-99_000),
        )
        .map_err(|e| e.to_string())?;
    match engine.promote_proposal("rogue-drain", false) {
        Err(err) if err.sqlstate() == "SX002" => {
            println!("[2/5 GUARD BLOCK] blocked rogue proposal as expected: {err}");
        }
        other => {
            return Err(format!(
                "expected SX002 block on rogue proposal, got: {other:?}"
            ));
        }
    }
    engine
        .revert_proposal("rogue-drain")
        .map_err(|e| e.to_string())?;

    let proof = engine
        .prove_proposal("refund-492")
        .map_err(|e| e.to_string())?;
    println!("[3/5 PROVE PROPOSAL] digest = {}", proof.digest);
    println!("  .dpr.json = {}", proof.canonical_json);

    let scn = engine
        .promote_proposal("refund-492", false)
        .map_err(|e| e.to_string())?;
    println!(
        "[4/5 PROMOTE PROPOSAL] promoted 'refund-492' -> main SCN {scn} (ledger sum = {})",
        engine.table_sum("ledger")
    );

    let race_sql = "RACE 3 PROPOSALS FOR 'pricing_rebalance' \
        SCORE BY (SELECT expected_margin FROM sim_metrics) PROMOTE TOP 1 WITH REBASE;";
    let parsed_race = parse_spectx_sql(race_sql).map_err(|e| e.to_string())?;
    println!("[5/5 RACE] parsed: {parsed_race:?}");

    engine.seed_table("pricing", &[("sku-pro", 100)]);
    let race_guards = vec!["(SELECT MIN(price) FROM pricing) >= 50".into()];
    for (name, price) in [
        ("pricing_rebalance_1", 110),
        ("pricing_rebalance_2", 125),
        ("pricing_rebalance_3", 20),
    ] {
        engine
            .begin_proposal(name, 300, race_guards.clone(), "pricing_agent", "race-sim")
            .map_err(|e| e.to_string())?;
        engine
            .record_mutation(
                name,
                "pricing",
                "sku-pro",
                MutationKind::Update,
                Some(price),
            )
            .map_err(|e| e.to_string())?;
    }

    let outcome = engine
        .race_proposals(
            &[
                ("pricing_rebalance_1", 84),
                ("pricing_rebalance_2", 96),
                ("pricing_rebalance_3", 500),
            ],
            true,
            true,
        )
        .map_err(|e| e.to_string())?;
    println!(
        "  RACE winner = {} (score={}, digest={}, promoted_scn={:?}, discarded={:?})",
        outcome.winner,
        outcome.winning_score,
        outcome.winning_digest,
        outcome.promoted_scn,
        outcome.discarded
    );
    println!("=== SpecTX Demo: PASS ===");
    Ok(())
}

fn parse_host_port(raw: &str) -> Result<(String, u16), String> {
    let (host, port_str) = raw
        .rsplit_once(':')
        .ok_or_else(|| format!("expected host:port, got '{raw}'"))?;
    let port = port_str
        .parse::<u16>()
        .map_err(|_| format!("invalid port in '{raw}'"))?;
    Ok((host.to_string(), port))
}

fn parse_serve_args(args: &[String]) -> Result<SpecTxServeOptions, String> {
    let mut upstream_raw = None::<String>;
    let mut listen = "127.0.0.1:6432".to_string();
    let mut user = "postgres".to_string();
    let mut password = None::<String>;
    let mut database = "postgres".to_string();
    let mut http_listen = None::<String>;
    let mut mcp_listen = None::<String>;
    let mut backend_kind = ShadowBackendKind::Auto;
    let mut webhook_url = None::<String>;

    let mut i = 0;
    while i < args.len() {
        let flag = args[i].as_str();
        let next = |idx: &mut usize| -> Result<String, String> {
            *idx += 1;
            args.get(*idx)
                .cloned()
                .ok_or_else(|| format!("missing value for {flag}"))
        };
        match flag {
            "--upstream" => upstream_raw = Some(next(&mut i)?),
            "--listen" => listen = next(&mut i)?,
            "--user" => user = next(&mut i)?,
            "--password" => password = Some(next(&mut i)?),
            "--database" => database = next(&mut i)?,
            "--http-listen" => http_listen = Some(next(&mut i)?),
            "--mcp-listen" => mcp_listen = Some(next(&mut i)?),
            "--backend" => backend_kind = ShadowBackendKind::parse(&next(&mut i)?)?,
            "--webhook-url" => webhook_url = Some(next(&mut i)?),
            other => return Err(format!("unknown serve flag: {other}")),
        }
        i += 1;
    }
    let (host, port) = parse_host_port(
        upstream_raw
            .as_deref()
            .ok_or_else(|| "missing required --upstream <host:port>".to_string())?,
    )?;
    Ok(SpecTxServeOptions {
        listen_address: listen,
        upstream: UpstreamConfig {
            host,
            port,
            user,
            password,
            database,
            webhook_url,
        },
        http_listen,
        mcp_listen,
        backend_kind,
    })
}

fn run_serve(args: &[String]) -> Result<(), String> {
    let opts = parse_serve_args(args)?;
    let listen = opts.listen_address.clone();
    let rt = tokio::runtime::Runtime::new()
        .map_err(|e| format!("failed to start tokio runtime: {e}"))?;
    rt.block_on(async move {
        let (server, backend) = build_spectx_proxy_server(opts).await?;
        eprintln!(
            "spectx-proxy {CLI_VERSION} listening on {listen} (backend={})",
            backend.kind_name()
        );
        server
            .run()
            .await
            .map_err(|e| format!("spectx-proxy server exited with error: {e}"))
    })
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        print_usage();
        return;
    }

    match args[1].as_str() {
        "--version" | "-V" => {
            println!("spectx-proxy {CLI_VERSION} (OADS-001 SpecTX v{OADS_SPEC_VERSION}, Powered by HeliosDB)");
        }
        "--help" | "-h" => {
            print_usage();
        }
        "--demo" => {
            if let Err(err) = run_demo() {
                eprintln!("spectx-proxy demo failed: {err}");
                process::exit(1);
            }
        }
        "parse" => {
            if args.len() < 3 {
                eprintln!("error: missing SQL argument for `parse`");
                process::exit(2);
            }
            let sql = args[2..].join(" ");
            match parse_spectx_sql(&sql) {
                Ok(stmt) => println!("OK: {stmt:?}"),
                Err(err) => {
                    eprintln!("PARSE ERROR ({}): {err}", err.sqlstate());
                    process::exit(1);
                }
            }
        }
        "serve" => {
            if let Err(err) = run_serve(&args[2..]) {
                eprintln!("spectx-proxy serve failed: {err}");
                process::exit(1);
            }
        }
        other => {
            eprintln!("unknown argument: {other}");
            print_usage();
            process::exit(2);
        }
    }
}
