# Publishing RustGuard

Repository name: rustguard
Description: Local secret scanner and Rust dependency auditor with a native desktop GUI.

Extract this archive. From its root, run:

```cmd
cargo fmt --all
cargo test --all-features --locked
cargo build --release --locked --features gui --bin rustguard-gui
```

Launch the GUI and test it before publishing binaries. Review any formatting changes. Create a public GitHub repository named rustguard, then commit the source (including Cargo.lock and hidden files). Do not upload reports, credentials, target or advisory-db. Enable private vulnerability reporting. After CI passes, tag v0.1.0 to trigger a draft prerelease. Review the draft and its binaries before publishing. The package version stays 0.1.0 to match the release workflow.

No build or runtime verification was performed during this packaging pass. Action pins and third-party notice completeness have not been independently verified.
