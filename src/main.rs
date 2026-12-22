#![forbid(unsafe_code)]
//! `spectx-proxy`: `OADS-001` SpecTX / `DataPR` v0.1 reference CLI.

use std::env;
use std::process;

use oads_core::OADS_SPEC_VERSION;
use spectx::{parse_spectx_sql, InMemorySpecTxEngine, MutationKind};

const CLI_VERSION: &str = env!("CARGO_PKG_VERSION");

fn print_usage() {
    println!(
        "spectx-proxy {CLI_VERSION} — OADS-001 SpecTX / DataPR CLI (Powered by HeliosDB)\n\
         \n\
         USAGE:\n\
         \x20 spectx-proxy --demo\n\
         \x20 spectx-proxy parse \"<SPECT-SQL>\"\n\
         \x20 spectx-proxy --version\n\
         \x20 spectx-proxy --help"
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

    // 1. Parse and open a guarded proposal via OADS-001 SQL grammar.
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

    // 2. Demonstrate fail-closed GUARD enforcement (SX002) against a rogue proposal.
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

    // 3. Emit deterministic RFC 8785 .dpr.json + SHA-256 digest via PROVE PROPOSAL.
    let proof = engine
        .prove_proposal("refund-492")
        .map_err(|e| e.to_string())?;
    println!("[3/5 PROVE PROPOSAL] digest = {}", proof.digest);
    println!("  .dpr.json = {}", proof.canonical_json);

    // 4. Promote refund-492 cleanly onto main.
    let scn = engine
        .promote_proposal("refund-492", false)
        .map_err(|e| e.to_string())?;
    println!(
        "[4/5 PROMOTE PROPOSAL] promoted 'refund-492' -> main SCN {scn} (ledger sum = {})",
        engine.table_sum("ledger")
    );

    // 5. Run a multi-world RACE across 3 competing pricing proposals and promote TOP 1.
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
            .record_mutation(name, "pricing", "sku-pro", MutationKind::Update, Some(price))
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
        other => {
            eprintln!("unknown argument: {other}");
            print_usage();
            process::exit(2);
        }
    }
}
