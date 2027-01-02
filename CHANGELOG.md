# Changelog

All notable changes to `spectx` (`spectx-proxy`) are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Changed
- Upgraded `heliosdb-proxy` dependency from `3.6` to `4.2` (targeting `4.2.0` on crates.io).
- Upgraded `heliosdb-proxy` dependency from `3.5` to `3.6` (matching published `3.6.0` on crates.io).

## [0.1.0] - 2026-12-23

### Added
- `InMemorySpecTxEngine` pure-Rust reference engine (`#![forbid(unsafe_code)]`) implementing `BEGIN PROPOSAL`, `GUARD`, `PROVE PROPOSAL` (RFC 8785 `.dpr.json` + SHA-256 digest), `RACE`, `PROMOTE`, and `REVERT` with deterministic `SX001`–`SX004` SQLSTATEs.
- `spectx-proxy` CLI (`--demo`, `parse`, `serve`) wired to published `heliosdb-proxy` `3.4.0` (`oads` seams) and `oads-core` `v0.1.0` across PostgreSQL wire, optional HTTP `POST /sql`, and optional MCP JSON-RPC.
- Pluggable shadow backends: `auto`, `postgres` shadow schemas, native `HeliosDB-Nano` CoW branches (`nano`), and optional embedded `heliosdb-nano` (`--features nano-shadow`).
- Control-plane HTTP routes: `GET /v1/oads/standards`, `GET/POST /v1/proposals`, and `POST /v1/proposals/{name}/{prove,promote,revert,race}`.
- Standalone CI workflow (`.github/workflows/ci.yml`), `Dockerfile`, and `CONTRIBUTING.md`.
