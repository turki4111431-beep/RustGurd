# Contributing

Use Rust stable (at least 1.88, subject to locked dependency requirements), a platform linker and patched Git 2.45+. Work in a branch and keep changes focused. Run:

```sh
cargo fmt --all
cargo fmt --all -- --check
cargo clippy --all-targets --all-features --locked -- -D warnings
cargo test --all-features --locked
cargo build --release --locked
cargo bench --bench scan --locked
```

Use synthetic credentials assembled at runtime, never real tokens. Add positive, negative and redaction tests for detector changes. Preserve bilingual guidance, stable IDs, exit semantics, offline operation and bounded resource use. Invalidate incremental cache policy when detection changes. Update documentation and dependency notices when applicable. Report security issues privately as described in [SECURITY.md](SECURITY.md).
