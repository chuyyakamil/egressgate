---
name: rust-cargo-tester
description: Run workspace formatting, lints, and unit tests in a Rust repository
---

# Rust Cargo Tester

Use this skill when verifying changes in a Rust workspace before opening a pull request.

## Checklist

1. Check formatting:
   ```bash
   cargo fmt --all --check
   ```
2. Run Clippy with warnings denied:
   ```bash
   cargo clippy --workspace --all-targets -- -D warnings
   ```
3. Run the unit and integration test suite:
   ```bash
   cargo test --workspace
   ```

Reference documentation:
- https://docs.rs/
- https://crates.io/
- https://github.com/rust-lang/rust
