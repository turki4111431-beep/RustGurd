# RustGuard Desktop (English)

On Windows, from the project root, run:

```cmd
cargo build --release --locked --features gui --bin rustguard-gui
```

The supplied Cargo.lock includes GUI dependencies. Internet access is required for dependency downloads. Then launch `target\release\rustguard-gui.exe`.

The GUI uses the existing scanner directly, with local, staged, history and RustSec audit modes, severity filters and report export. Select a local RustSec database for audit. The existing CLI retains baseline and hook commands. The GUI does not download or update the database automatically.

Keep Cargo.lock committed and use `--locked` for reproducible dependency resolution. This GUI has not been compiled or runtime-tested in the packaging environment.
