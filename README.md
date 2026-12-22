# SpecTX (`OADS-001`) — Speculative Commit, Guarded Proofs & Multi-World `RACE`

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Standard: OADS-001](https://img.shields.io/badge/Standard-OADS--001_v0.1-informational.svg)](https://github.com/HeliosDatabase/open-agent-data-standards)
[![Zenodo DOI](https://img.shields.io/badge/Zenodo-DOI_Pending-orange.svg)](https://zenodo.org)

**v0.1 Reference Implementation & Open Standard CLI** for **SpecTX (`DataPR`)**, part of the vendor-neutral Open Agent-Data Standards (`OADS-001`–`020`).

- **Repository:** `https://github.com/HeliosDatabase/spectx`
- **Container Registry:** `ghcr.io/heliosdatabase/spectx-proxy`
- **Maintainer:** HeliosDB Research & Engineering (`HeliosDatabase`, `support@heliosdb.com`)
- **Reference Engine:** *Powered by HeliosDB* (`HeliosDB-Nano`, `HeliosDB-Lite`, `HeliosDB-Full`)
- **Safety:** `#![forbid(unsafe_code)]`, pure `std` Rust + `oads-core` (zero external runtime dependencies in v0.1)

> **Claims Discipline — Shipped Primitives vs. v0.1 Reference Implementation:**
> - **Shipped Today (`HeliosDB-Nano v5.3.1` & `HeliosProxy v3.1.0`):** `~0.45 ms` O(1) copy-on-write branching across 5 online modes (`SOFT`, `ADAPTIVE`, `EAGER`, `HARD`, `EPHEMERAL`), `~1.00×` (`0%` slowdown) on `main` (`62,724 TPS` at `c=8` with 100 live branches), `hdb_branch_diff`, 3-way `MERGE BRANCH`, PG + MySQL + HTTP wire, built-in MCP, and `HeliosProxy v3.1.0` WASM plugins + causal replay.
> - **This Repository (`v0.1.0` Reference Implementation & Open Standard CLI):** Provides the `spectx` Rust crate (`InMemorySpecTxEngine`) and `spectx-proxy` CLI implementing the `OADS-001` proposal lifecycle (`BEGIN PROPOSAL`, `GUARD`, `PROVE PROPOSAL` emitting RFC 8785 `.dpr.json` + SHA-256 digest, `RACE`, `PROMOTE`, and `REVERT` with deterministic `SX001`–`SX004` SQLSTATEs). Full upstream PostgreSQL/MySQL/Oracle wire proxying and Slack/GitHub Data PR bots are scheduled on the 2027 Wave 1A roadmap.

## Quickstart

```bash
# 1. Run the full speculative commit, guard-block (SX002), PROVE, RACE, and PROMOTE demo
cargo run --bin spectx-proxy -- --demo

# 2. Parse and validate OADS-001 SpecTX SQL statements
cargo run --bin spectx-proxy -- parse "BEGIN PROPOSAL 'refund-492' TTL '15m' GUARD (SELECT SUM(balance) FROM ledger) >= 0;"
cargo run --bin spectx-proxy -- parse "RACE 16 PROPOSALS FOR 'pricing_rebalance' SCORE BY (SELECT expected_margin FROM sim_metrics) PROMOTE TOP 1 WITH REBASE;"

# 3. Run unit tests and strict clippy checks
cargo test
cargo clippy --all-targets -- -D warnings
```

### Container Image

```bash
docker run --rm ghcr.io/heliosdatabase/spectx-proxy:0.1.0 --demo
```

## Library Architecture (`spectx`)

- **`InMemorySpecTxEngine`**: Pure-Rust copy-on-write proposal engine exposing:
  - `begin_proposal`: Forks an isolated proposal state at the current `main` SCN.
  - `record_mutation`: Applies `Insert`, `Update`, or `Delete` mutations inside the proposal with zero visibility to `main`.
  - `prove_proposal`: Evaluates declarative `GUARD` invariants and emits a canonical RFC 8785 `.dpr.json` (`DataPrManifest`) with a deterministic `sha256:` digest.
  - `race_proposals`: Proves candidate proposals, filters out any proposal failing guards, selects the top scorer deterministically, discards losers, and optionally promotes the winner with 3-way rebase.
  - `promote_proposal`: Re-verifies every guard post-rebase inside the atomic commit path (failing closed with SQLSTATE `SX002` on any guard failure, or `SX003` on write-write conflict).
  - `revert_proposal`: Cleanly discards open proposals or reverses promoted proposals via recorded inverse deltas without disturbing concurrent unrelated writes.

## Reference Engine Upgrade Path (Powered by HeliosDB)

| SpecTX Capability | Legacy Proxy Emulation (PG/MySQL/Oracle) | **HeliosDB-Nano** (`Apache-2.0`, ~71 MB) | **HeliosDB-Lite** (Commercial `HeliosCore`, ~60 MB) | **HeliosDB-Full** (Commercial 20-Protocol, ~31 MB+) |
|---|---|---|---|---|
| **Proposal Fork (`BEGIN PROPOSAL`)** | `80 ms – 45,000 ms` (shadow schema / template) | **`~0.45 ms` O(1)** (5 modes: `SOFT`–`EPHEMERAL`) | **`<1 ms` O(1)** on multi-TB NVMe-Direct (`O_DIRECT`) | **`<2 ms` global metadata fork** (Multi-Raft Cubits) |
| **Main OLTP Impact @ 100 Proposals** | `20% – 85%` lock contention | **`~1.00×` (`0%` slowdown)** (`62,724 TPS` @ `c=8`) | **`~1.00×` zero-copy** + `0 MB` idle hibernation | Horizontal scale-out + `<100 ms` tenant migration |
| **Parallel `RACE N PROPOSALS`** | `2 – 8` concurrent worlds | **`100 – 1,000` parallel worlds** on 1 host | Multi-TB enterprise `RACE` + Oracle TNS/PL-SQL | Cross-protocol `RACE` (SQL + Mongo + Redis + Graph) |
| **Proofs, Rebase & Security** | Overlay scan + replay | Native `hdb_branch_diff` + 3-way `MERGE` + MCP | Extent-level diff + ZKE + RLS + Causal Replay | Post-Quantum `ML-DSA` + `Wasmtime` guards + CRDT |

## License & Citation

Licensed under the [Apache License, Version 2.0](LICENSE). Copyright 2026 HeliosDB Research & Engineering (`HeliosDatabase`).
