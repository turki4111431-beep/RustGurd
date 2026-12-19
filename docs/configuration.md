# Configuration and limits

Run `rustguard init` in the project root to write [the starter file](../examples/rustguard.toml) as `.rustguard.toml`. It never replaces an existing file. An absent file selects the defaults below. Unknown keys, duplicate rule IDs, malformed patterns and out-of-range values fail validation. Use `rustguard doctor` to check a policy before installing the hook.

`--root PATH` selects the project directory. It defaults to the current directory. The optional directory after `scan` takes precedence. RustGuard does not search parent directories. Paths supplied explicitly for `--output`, `--db` and `--baseline` are relative to the process working directory. Point these at trusted locations.

## Options

| TOML key | Default | Allowed values and meaning |
| --- | --- | --- |
| `language` | `"en"` | `"en"` or `"ar"`. For reports, `--lang` overrides `RUSTGUARD_LANG`, which overrides the file. Use the flag or environment variable for help, hooks, init and early errors. |
| `fail_on` | `"high"` | `"low"`, `"medium"`, `"high"` or `"critical"`. The threshold is inclusive. `--fail-on` overrides it. |
| `entropy` | `false` | Boolean. A single `scan --entropy` also enables this check. |
| `entropy_min_length` | `24` | 8–1,024 characters |
| `entropy_threshold` | `4.5` | 1.0–8.0 bits per character. See [entropy limits](rules.md). |
| `threads` | `4` | 1–16, capped at available CPU parallelism. Git modes read serially. |
| `max_file_bytes` | `4194304` | 1 byte–256 MiB per file or Git blob |
| `max_line_bytes` | `65536` | 1 KiB–1 MiB per line, excluding LF or CRLF |
| `max_total_bytes` | `2147483648` | 1 byte–64 GiB of selected file sizes per scan, excluding oversized files |
| `max_files` | `100000` | 1–500,000 selected regular files or raw Git path records |
| `max_findings` | `5000` | 1–20,000 distinct unsuppressed hits counted per input file or blob before deduplication across history |
| `max_commits` | `1000` | 1–50,000 commits reachable from HEAD |
| `exclude` | `[]` | Up to 256 positive gitignore-style patterns, each up to 512 bytes |
| `suppress` | `[]` | Reviewed, exact lowercase 64-character finding fingerprints |
| `[[rules]]` | none | Up to 32 tables with `id`, `pattern` and `severity` |

## What is scanned

Local scans include hidden files. They read nested `.gitignore` files inside the selected root and honor negation within visited directories. A pruned directory stays pruned. Rules apply to tracked and untracked working files alike. RustGuard does not read global Git ignores, `.git/info/exclude` or `.ignore`. Use `--no-ignore` to include paths hidden by `.gitignore`. Current project exclusions still apply. `--no-config` skips the project policy entirely. Git modes ignore `.gitignore` and still honor explicit exclusions. See [Git sources](git.md).

The scanner reserves `.git` directories and the root `.rustguard-baseline.json` name, skips symbolic links, reparse points and special files, and checks sensitive names even on binary or oversized files. A NUL byte in the initial buffer (up to 8 KiB) marks binary data. Binary contents are outside the text scan. UTF-16, archives, embedded payloads and secrets split across lines require separate review. Text containing invalid UTF-8 or later NULs gets a best-effort scan and an incomplete result.

## Reduce false positives

First inspect the file locally and verify the match. If the credential could be valid, rotate it before considering any suppression. For a reviewed synthetic fixture, copy its entire fingerprint from the report into `suppress`. A different value or path then triggers a new alert. Keep a review reason in a TOML comment. Use exclusions for known generated directories only. Never put a secret into an exclusion, a regex example or a rule ID.

```toml
fail_on = "medium"
exclude = ["/generated/", "snapshots/*.golden"]
suppress = []

[[rules]]
id = "deployment-label"
pattern = '\bDEPLOY_(?P<secret>[A-Z0-9]{18})\b'
severity = "high"
```

Use single-quoted TOML strings for regexes. Rule IDs match `^[a-z][a-z0-9-]{1,47}$`. Each pattern is at most 1,024 bytes. See the [rule catalog](rules.md) for syntax, built-in IDs and matching behavior.

## Resource and failure behavior

* A policy is limited to 128 KiB. Each `.gitignore` is limited to 64 KiB, 2,048 lines and 1,024 bytes per pattern. Traversal accepts UTF-8 names and paths up to 4,096 bytes. It stops beyond 64 directory levels or `max(4096, 4 × max_files)` directory entries.
* Oversized files, overlong lines and malformed text cause exit 2. The report includes counts and up to 12 examples, with one diagnostic per affected file. An overlong line is discarded through its newline. Later lines remain eligible. Security Diff withholds resolutions and refuses to write a baseline when incomplete.
* Other hard limits, filesystem failures and malformed policies abort with exit 2. Fix the input, narrow the scope deliberately or adjust a reviewed limit. Report consumers should require a successful parse and check the process exit code.
* A baseline is limited to 16 MiB and 20,000 findings. Incremental mode can record up to 100,000 clean-file digests. Audit has [separate input limits](audit.md).
* Report files use a temporary sibling followed by a no-clobber write. Choose a new output path each run. Keep reports outside the tree to avoid scanning your own output.
