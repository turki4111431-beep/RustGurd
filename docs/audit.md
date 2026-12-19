# Audit a Rust workspace offline

Run the command from the directory containing the workspace `Cargo.lock`. Supply the **root** of a trusted local [RustSec advisory database](https://github.com/RustSec/advisory-db), the directory that contains `crates/`.

```sh
rustguard audit --db /opt/security/rustsec-db
```

On Windows, for example, set the path once per PowerShell session.

```powershell
$env:RUSTSEC_ADVISORY_DB = 'C:\Security\rustsec-db'
rustguard audit
```

For CI, pass explicit directories and use JSON on standard output. This example exits with code 1 if a High or Critical finding is present. Code 0 means the configured threshold was not reached. Code 2 means the audit failed or its inputs were invalid.

```sh
rustguard --root ./workspace --no-config audit --db /opt/security/rustsec-db --format json --fail-on high
```

The audit reads local files. It never runs Cargo, resolves dependencies, executes a build script, updates a registry, or fetches advisory data. Keep both inputs on a local disk. A disconnected machine can use a verified copy of a snapshot prepared elsewhere.

## Prepare or refresh a snapshot

This optional step uses **Git and the network**. From a trusted directory outside the project being checked, clone the upstream database into a new location.

```sh
git clone --depth 1 https://github.com/RustSec/advisory-db.git rustsec-db
git -C rustsec-db log -1 --format="%H %cI"
```

Record the commit and its date alongside audit results. For repeatable checks, distribute the same reviewed snapshot to each runner. To refresh it, make a fresh clone into another directory, verify the revision against your trusted source and point `--db` at that location. Avoid allowing pull requests to supply or modify the snapshot. RustGuard neither verifies its provenance nor checks its age. A stale or incomplete copy can miss vulnerabilities even when it parses successfully.

## Interpret a finding

The [RustSec library](https://docs.rs/rustsec/0.34.0/rustsec/) reads each [Markdown advisory](https://github.com/RustSec/advisory-db/blob/main/EXAMPLE_ADVISORY.md) and evaluates its affected version ranges. A match identifies the advisory, the public crate, and the line containing its name in the lockfile. Review the indicated file under `crates/<name>/` in the snapshot to check whether the affected code or platform is relevant. Upgrade the dependency or its parent, regenerate the lockfile in a trusted development environment, run the project's tests and repeat the audit.

* RustGuard checks direct and transitive crates.io packages in one [Cargo.lock](https://doc.rust-lang.org/cargo/guide/cargo-toml-vs-cargo-lock.html) with format version 3 or 4. Run separate audits for nested workspaces that have their own lockfiles. All locked target platforms and optional packages are considered. This can include packages absent from a specific build.
* Git dependencies, local paths, private registries, yanked versions, the Rust toolchain and informational notices are outside this check. Withdrawn and draft advisories are ignored. A project with only local packages can have zero matches.
* Severity follows the RustSec CVSS rating. A zero score maps to Low. Unscored vulnerabilities default to High so they receive review.
* Reports omit credentials, source URLs, advisory prose, build metadata and the text of prerelease labels. A trailing `-…` marks a prerelease. Matching and fingerprinting use the full version.
* The parser checks package identity, version, source, and the syntax of any supplied checksum. It does not verify downloaded artifacts, resolve the dependency graph or establish that the lockfile agrees with `Cargo.toml`.

## Limits and errors

The audit stops on missing or unsupported lockfiles, an empty advisory collection, invalid advisory data or exceeded limits. It rejects symbolic links and Windows reparse points at the input roots and within the files and directories it opens. Use trusted parent paths and stable snapshots. Errors omit input lines and parser details to protect private data.

| Input | Fixed audit limit |
| --- | --- |
| Lockfile | 4 MiB, 20,000 packages |
| Advisory | 256 KiB per file |
| Database | 64 MiB of advisory text, 50,000 entries under `crates/` including package directories |
| Matching | 250,000 comparisons, 10,000 findings |

These limits apply independently of the secret scanner's file settings.
