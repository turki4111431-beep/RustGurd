# RustGuard

[العربية](README.ar.md) · [Rules](docs/rules.md) · [Security Diff](docs/security-diff.md) · [Configuration](docs/configuration.md)

RustGuard is a local security scanner with an English desktop GUI and a command-line interface. The CLI is a tool for catching credentials and sensitive files before a commit. It also checks a Rust workspace's `Cargo.lock` against a local RustSec snapshot. The CLI and remediation guidance are available in English and Arabic.

A staged scan reads **what Git will commit**, even if you've already removed a credential from the working file. **Security Diff** lets a team review existing problems and fail CI only when a new finding meets its severity threshold.

## Download the desktop app

| Platform | Download | Open |
| --- | --- | --- |
| Windows x64 | [RustGuard GUI .exe](https://github.com/turki4111431-beep/RustGurd/releases/download/v0.1.0/RustGuard-v0.1.0-windows-x64.exe) | Double-click the downloaded file. |
| Linux x86-64 | [RustGuard GUI AppImage](https://github.com/turki4111431-beep/RustGurd/releases/download/v0.1.0/RustGuard-v0.1.0-linux-x86_64.AppImage) | Mark it executable, then open it. |

On Linux, run these commands from the download folder.

```sh
chmod +x RustGuard-v0.1.0-linux-x86_64.AppImage
./RustGuard-v0.1.0-linux-x86_64.AppImage
```

If FUSE is unavailable, run the AppImage with `--appimage-extract-and-run`. The download checksums and earlier beta source are on the [Releases page](https://github.com/turki4111431-beep/RustGurd/releases).

## Run a scan in the GUI

1. Click **Browse project…** and select a folder you are authorized to scan.
2. Choose **Local secrets**, **Git staged changes**, **Git history**, or **Rust dependency audit**. The audit needs a local [RustSec database](docs/audit.md).
3. Click **Run scan**. Expand a finding for remediation guidance or use **Export report…** to save JSON, SARIF, or text.

For build instructions, see the [desktop guide](docs/gui.md).

## Build the command-line tool from source

From the source directory, with [Rust stable](https://www.rust-lang.org/tools/install) and its platform linker installed, run

```sh
cargo install --locked --path .
rustguard --version
rustguard doctor
```

The first build may download the locked dependencies. Use `cargo install --offline --locked --path .` with a populated cache. Project scans have no online setup step. Git scans and hook management require a patched Git with [`--no-lazy-fetch` support](https://git-scm.com/docs/git/2.45.0), version 2.45 or newer.

## Check a project

Run from the repository root, or use `--root PATH`. Only scan repositories you are authorized to inspect.

```sh
rustguard scan
rustguard scan --staged
rustguard scan --history
rustguard --lang ar scan
rustguard scan --entropy --fail-on medium
rustguard scan --format json --output ../review.json
rustguard scan --format sarif --output ../review.sarif
```

* `scan` checks local text and filenames, including hidden files. Nested `.gitignore` rules apply. Use `--no-ignore` for ignored local settings such as `.env`.
* `scan --staged` checks full changed index blobs. `scan --history` checks changed files across the complete local ancestry of `HEAD`. Both include tracked changes that match `.gitignore`. They use local Git objects without fetching. See [scope and limitations](docs/git.md).
* `init` writes an optional [configuration file](examples/rustguard.toml). Review `exclude`, `suppress`, entropy, resource limits and custom regex rules with `doctor`. `--no-config` uses built-in defaults.
* `hook install` adds a pre-commit check running `rustguard scan --staged`. `hook uninstall` removes the unmodified RustGuard hook. Existing unrelated hooks are preserved.
* `audit --db PATH` reads `Cargo.lock` and a trusted local [RustSec advisory database](https://github.com/RustSec/advisory-db). To prepare one, follow the [offline audit guide](docs/audit.md). Fetching or refreshing that database is an explicit, separate network operation. The scanner never does it automatically.

The [24 built-in rules](docs/rules.md) cover provider tokens, hardcoded passwords, credentials embedded in URLs or authorization headers, armored private keys, environment files, sensitive filenames and optional high-entropy strings. A finding tells you where to look, why the rule fired and how to respond. For real exposure, [revoke or rotate the credential and review its use](https://docs.github.com/en/code-security/secret-scanning/working-with-secret-scanning-and-push-protection/remediating-a-leaked-secret). Deleting a line alone leaves earlier copies usable.

## Adopt Security Diff

Review an initial scan before saving a baseline. Run the comparison after edits.

```sh
rustguard baseline create
rustguard baseline compare --fail-on high
```

The following terminal output came from a local test with a synthetic setting, then a new synthetic token in `client.rs`. The comparison exited 1.

```text
RustGuard 0.1.0  |  Files 2  |  Findings 2
Security Diff  |  New 1  |  Existing 1  |  Resolved 0

[NEW high] github-token  client.rs:1
  The value resembles a GitHub token.
  Revoke the exposed credential, check recent use and inject its replacement at runtime.
  Fingerprint  b32bbf0b1d05246ec35ba180e42593045f51b9a745a6f808e58de9f34bfabfcf

[EXISTING high] hardcoded-secret  settings.toml:1
  A credential-like setting has a literal value.
  Revoke the exposed credential, check recent use and inject its replacement at runtime.
  Fingerprint  26a9a768940cf00d2544b600b638209ef5784e023842686c461f85843a7cf89b

Binary 0  |  Links/special 0  |  Excluded 1  |  Suppressed 0  |  Reused 0
```

The baseline holds rule IDs, severities and fingerprints, without source paths or secret values. A line shift preserves identity. Replacing the credential or moving it to a different path creates a new finding. `--incremental` on both commands records and reuses clean-file digests. Review changes before refreshing the baseline with `baseline create --force`. Retire fixed findings promptly so their return is flagged. Read the [comparison guide](docs/security-diff.md) for details, including a [GitHub Actions example](examples/github-actions.yml) that takes its baseline from the protected base commit.

### Automation

| Exit | Meaning |
| --- | --- |
| `0` | Completed below the failure threshold, or a management command succeeded |
| `1` | At least one finding met or exceeded the threshold. For comparisons, only new findings count. |
| `2` | Invalid invocation, unsafe or unreadable input, resource limit, incomplete scan or write failure |

`--fail-on` accepts `low`, `medium`, `high` (default) and `critical`. Lower severities remain in reports. Machine formats use stable English keys, with localized explanations. SARIF 2.1.0 includes relative URIs, line numbers and fingerprints. Resolutions are in the run properties to avoid reopening old alerts. `--output` requires a new file. Otherwise the report goes to stdout. Progress uses interactive stderr and is disabled under `CI` or with `--quiet`. Check exit codes even when the report parses.

## Privacy and limits

- The CLI has no telemetry, upload, online credential validation or auto-update path. It never builds the scanned project. Git modes invoke a trusted local Git. Use local disks and trusted tools, parent paths and Git metadata. Running inside hosted CI makes logs visible under that service's permissions.
- Source lines and matched values are omitted from all reports. Reports contain relative paths, rule IDs, locations and stable fingerprints. RustGuard masks paths matching detection rules, known values in that file and unsafe display characters. Treat filenames, reports, baselines, custom IDs and audit package metadata as potentially sensitive. Deterministic hashes can reveal whether a guessed weak value matches.
- Scans skip links, special files and binary bodies. Default limits include 4 MiB per file and 64 KiB per line. Oversized or malformed text makes the scan incomplete. Review [resource limits](docs/configuration.md) and skipped counts.
- Detection is heuristic. Unknown, split, transformed or excluded secrets may be missed. A result below threshold cannot establish that a project is safe. A baseline tracks current scan scope, not revocation or deletion from history.
- The audit checks crates.io packages in one v3/v4 lockfile. It cannot detect unpublished vulnerabilities or compensate for a stale or tampered database. See [security boundaries](SECURITY.md).

## How it fits

[Gitleaks](https://github.com/gitleaks/gitleaks#creating-a-baseline) supports Git, directory and standard input scans and can filter existing findings with a baseline. RustGuard's working-tree comparison keeps existing and resolved records visible alongside new ones. It has a narrower signature set and no stdin scan. [cargo-audit](https://github.com/RustSec/rustsec/tree/main/cargo-audit) is a dedicated RustSec client. RustGuard combines local snapshot matching with secret checks and bilingual output, leaving database management to the operator. Rule coverage and results can differ. No performance comparison with other tools has been made.

## Design and contributing

The [architecture guide](docs/architecture.md) describes how bounded traversal and Git readers feed one detector, how sensitive values become fingerprints, and how reports are rendered. [Benchmarks](docs/performance.md) include workload sizes and reproduction steps.

See [CONTRIBUTING.md](CONTRIBUTING.md) for local checks and synthetic fixture guidelines, [SECURITY.md](SECURITY.md) for private reporting and [ROADMAP.md](ROADMAP.md) for priorities. RustGuard uses the [MIT license](LICENSE). Bundled dependencies retain [their own notices](THIRD-PARTY-NOTICES.txt).


## Desktop GUI

```sh
cargo build --release --locked --features gui --bin rustguard-gui
```

On Windows, launch `target\\release\\rustguard-gui.exe`. See [Desktop GUI build instructions](docs/gui.md).
