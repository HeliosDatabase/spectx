# SpecTX (`OADS-001`) — Speculative Commit, Guarded Proofs & Multi-World `RACE`

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Standard: OADS-001](https://img.shields.io/badge/Standard-OADS--001_v0.1-informational.svg)](https://github.com/HeliosDatabase/open-agent-data-standards)

**`OADS-001` (`SpecTX` / `DataPR`) reference library and live `spectx-proxy` drop-in proxy** for PostgreSQL and HeliosDB-Nano, part of the vendor-neutral [Open Agent-Data Standards (`OADS-001`–`020`)](https://github.com/HeliosDatabase/open-agent-data-standards).

- **Repository:** `https://github.com/HeliosDatabase/spectx`
- **Maintainer:** HeliosDB Research & Engineering (`HeliosDatabase`, `support@heliosdb.com`)
- **Safety & Stack:** `#![forbid(unsafe_code)]`, built on `oads-core` (`v0.1.0`), `heliosdb-proxy` (`3.4.0`, `oads` seams), `tokio`, `reqwest` (rustls), and optional embedded `heliosdb-nano` (`--features nano-shadow`).

## What Ships in `v0.1.0`

- **Live wire proxy (`spectx-proxy serve`):** Intercepts `SpecTX` SQL (`BEGIN PROPOSAL`, `GUARD`, `PROVE PROPOSAL`, `PROMOTE PROPOSAL`, `REVERT PROPOSAL`, `RACE`, `SHOW PROPOSALS`, `CREATE/DROP GUARD`) over PostgreSQL wire (`Simple` + `Extended`), optional HTTP `POST /sql`, and optional MCP JSON-RPC, routing active proposal DML to pluggable shadow backends (`auto`, `postgres`, `nano`, or optional `embedded-nano`).
- **Control-plane HTTP routes (served when `--http-listen` is set):**
  - `GET /v1/oads/standards` — advertised `OADS` capabilities metadata
  - `GET /v1/proposals` — list active proposals
  - `POST /v1/proposals` — create a new proposal
  - `POST /v1/proposals/{name}/{prove,promote,revert,race}` — run lifecycle actions and emit canonical RFC 8785 `.dpr.json` digests (`SX001`–`SX004` SQLSTATEs on refusal)
- **Reference engine library (`spectx::InMemorySpecTxEngine`):** Pure-Rust copy-on-write proposal engine (`begin_proposal`, `record_mutation`, `prove_proposal`, `race_proposals`, `promote_proposal`, `revert_proposal`) for embedding and tests.
- **Native HeliosDB pairing:** Tested against `HeliosProxy v3.4.0` and `HeliosDB-Nano v5.4+` (native copy-on-write branches via `CREATE DATABASE BRANCH`, `hdb_branch_diff`, and `MERGE BRANCH`). External Slack/GitHub Data PR bot integrations remain on the roadmap.

## Quickstart

### Build from Source or Install via Cargo

```bash
# Install binary directly from GitHub
cargo install --git https://github.com/HeliosDatabase/spectx.git --tag v0.1.0 --locked

# Or clone and run locally
git clone https://github.com/HeliosDatabase/spectx.git && cd spectx
cargo run --locked --bin spectx-proxy -- --demo
```

### Run the Offline Lifecycle Demo & SQL Parser

```bash
# Full speculative commit, guard-block (SX002), PROVE, RACE, and PROMOTE demo
spectx-proxy --demo

# Parse and validate OADS-001 SpecTX SQL statements
spectx-proxy parse "BEGIN PROPOSAL 'refund-492' TTL '15m' GUARD (SELECT SUM(balance) FROM ledger) >= 0;"
spectx-proxy parse "RACE 16 PROPOSALS FOR 'pricing_rebalance' SCORE BY (SELECT expected_margin FROM sim_metrics) PROMOTE TOP 1 WITH REBASE;"
```

### Front PostgreSQL or HeliosDB-Nano (`spectx-proxy serve`)

```bash
spectx-proxy serve \
  --upstream 127.0.0.1:5432 \
  --listen 127.0.0.1:6432 \
  --http-listen 127.0.0.1:8080 \
  --user postgres \
  --database postgres \
  --backend auto
```

| Flag | Default | Purpose |
|---|---|---|
| `--upstream <host:port>` | *(required)* | Upstream PostgreSQL or HeliosDB-Nano address |
| `--listen <host:port>` | `127.0.0.1:6432` | PostgreSQL wire listen address |
| `--user <user>` | `postgres` | Upstream user |
| `--password <pass>` | *(none)* | Upstream password |
| `--database <db>` | `postgres` | Upstream database name |
| `--http-listen <addr>` | *(off)* | Optional HTTP `POST /sql` + `/v1/*` gateway address |
| `--mcp-listen <addr>` | *(off)* | Optional MCP JSON-RPC gateway address |
| `--backend <kind>` | `auto` | Shadow backend: `auto`, `postgres`, `nano`, or `embedded-nano` *(requires `--features nano-shadow`)* |
| `--webhook-url <url>` | *(none)* | Optional DataPR webhook URL invoked on `PROVE` |

### Docker (Build Locally)

```bash
docker build -t spectx-proxy:0.1.0 .
docker run --rm spectx-proxy:0.1.0 --demo
```

## Verification & Conformance (`oads-tck`)

```bash
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --locked

# Optional black-box OADS-001 conformance against a running instance
cargo install --git https://github.com/HeliosDatabase/open-agent-data-standards.git --tag v0.1.0 oads-tck
oads-tck --http http://127.0.0.1:8080 --suite OADS-001
```

## Reference Engine Comparison (*Powered by HeliosDB*)

| SpecTX Capability | Legacy Proxy Emulation (PG/MySQL/Oracle) | **HeliosDB-Nano** (`Apache-2.0`) | **HeliosDB-Lite** (Commercial `HeliosCore`) | **HeliosDB-Full** (Commercial Multi-Protocol) |
|---|---|---|---|---|
| **Proposal Fork (`BEGIN PROPOSAL`)** | Shadow schema / template copy | O(1) CoW branching (5 online modes) | O(1) extent-backed NVMe-Direct branching | Global metadata fork (Multi-Raft) |
| **Parallel `RACE N PROPOSALS`** | Bounded by shadow schema/table cost | High-density local parallel worlds | Multi-TB enterprise `RACE` + Oracle TNS | Cross-protocol `RACE` |
| **Proofs, Rebase & Security** | Overlay scan + replay | Native `hdb_branch_diff` + 3-way `MERGE` | Extent-level diff + ZKE + RLS + Causal Replay | `Wasmtime` guards + PQ audit receipts |

## License

Licensed under the [Apache License, Version 2.0](LICENSE). Copyright 2026 HeliosDB Research & Engineering (`HeliosDatabase`). Zenodo omnibus DOI publication is pending.
