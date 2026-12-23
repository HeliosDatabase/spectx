# Contributing to SpecTX (`spectx-proxy`)

Thank you for contributing to the `OADS-001` `SpecTX` / `DataPR` reference engine and proxy.

## Guidelines

- Retain `#![forbid(unsafe_code)]` across all library and binary crates.
- Keep commits concise and sign off under the Apache-2.0 license (`LICENSE`).
- Keep `README.md` strictly grounded in verified CLI flags, HTTP routes, and measured behavior.

## Local Checks

```bash
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --locked
cargo run --locked --bin spectx-proxy -- --demo
```
