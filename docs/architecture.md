# Architecture

RustGuard is a single Rust CLI with no background service. `main` and `cli` dispatch commands and map outcomes to exit codes. `config` validates policy and custom rules. `storage` handles local file access and atomic output; `walk` enumerates eligible working-tree inputs. `git` reads local index or history blobs without lazy fetching.

`engine::Scanner` applies resource budgets and feeds bounded input into `rules`. Working-tree batches use a bounded Rayon pool; Git scanning is serial. Provider signatures take precedence over contextual matches and optional entropy. Findings carry rule IDs, severity, location, localized guidance and fingerprints, not raw matched credentials. `baseline` compares fingerprints and optionally reuses clean-file digests bound to policy. `audit` independently checks a lockfile against a local RustSec database. `report` renders human, JSON or SARIF output.

The design is heuristic, not a proof of safety. See [rules](rules.md), [configuration](configuration.md), [Git scope](git.md), [Security Diff](security-diff.md) and [audit](audit.md).
