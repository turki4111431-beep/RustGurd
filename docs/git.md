# Git scans and pre-commit checks

Run these commands from the top of a working tree. Use a current, patched Git
release on a trusted absolute `PATH` entry outside both the project and your
current directory. RustGuard requires the [Git 2.45 `--no-lazy-fetch` option](https://git-scm.com/docs/git/2.45.0)
to keep object reads offline. Local file scans work without Git.

```sh
rustguard doctor
rustguard scan --staged
rustguard scan --history --format json
```

## What gets checked

| Command | Source | Scope |
| --- | --- | --- |
| `scan` | Working files | Honors local ignore rules by default |
| `scan --staged` | Git index | Full contents of added or changed regular files, including renamed and copied destinations |
| `scan --history` | Local commits reachable from `HEAD` | Full contents of changed regular files at each commit, including root commits and files later deleted |

Staged scans work before the first commit. If you stage a credential and then
edit it out of the working file, **stage the correction too**. Run the staged
check again before committing. The hook also respects temporary indexes that
Git creates directly inside `.git` for partial commits.

Both Git modes check tracked changes even when a path matches `.gitignore`.
They use the current working copy of `.rustguard.toml`, including exclusions
and suppressions. Review that policy when inspecting someone else's changes.
Use `rustguard --no-config scan --staged` to apply built-in defaults.

History scans follow every parent. For merge commits RustGuard checks changes
against the first parent, which includes edits made while resolving conflicts.
Duplicate findings keep one representative commit ID. This ID identifies an
occurrence and may differ from the commit that first introduced the value.
Other branches outside the ancestry of `HEAD`, reflogs, commit messages, tags,
and unreachable objects are outside the scan. Rotate a credential that reached
history even if a later commit deleted it.

## Install the hook

Make sure the Git client you actually use can find `rustguard` on a trusted
`PATH`. A GUI client can have a different environment from your terminal.

```sh
rustguard hook install
rustguard scan --staged
```

The installer creates `.git/hooks/pre-commit` with a fixed shell script that
runs `exec rustguard scan --staged`. A finding at the configured threshold,
an incomplete scan or an error blocks the commit. Existing unrelated hooks
are preserved. If you use `core.hooksPath` or a hook manager, add the command
to your existing pre-commit routine and propagate its exit status.

Run `rustguard hook uninstall` to remove the exact script RustGuard installed.
Manual edits prevent automatic removal. Hooks are local and can be bypassed
with [Git's `--no-verify` option](https://git-scm.com/docs/githooks#_pre_commit).
Keep an independent check in CI.

## Boundaries and troubleshooting

- Use a normal local checkout with a real `.git` directory. Bare repositories,
  linked worktrees, object alternates and history grafts are unsupported.
  Run from a full clone with an existing commit for history scans. A shallow
  CI checkout needs full history before the scan starts.
- RustGuard calls Git directly with fixed options. Scans disable pagers,
  prompts, filesystem monitors, replacement refs, external diffs, text
  conversion, and lazy fetching. A missing required object causes an error.
  [Batch object reads](https://git-scm.com/docs/git-cat-file#_batch_output)
  use validated object IDs and return stored bytes without checkout filters.
  Git LFS pointers remain pointers. Submodule contents and symbolic link
  targets are skipped. Scan submodules separately from standalone clones.
- Use a checkout created by trusted Git. Treat Git metadata and the local
  toolchain as trusted inputs. Avoid pointing Git at an arbitrary supplied
  `.git` directory or modifying its contents concurrently. Git itself reads
  repository configuration and parses the index, pack files and history.
  RustGuard bounds its own reads, without imposing OS memory or time limits
  on Git. System and global Git configuration are ignored for scanning, so
  shared repositories that rely on `safe.directory` may require a checkout
  owned by the scanning user. Hook management checks the configured hook path.
- Git paths must be relative UTF-8 paths of up to 4,096 bytes. Backslashes,
  colons, control characters and empty, `.`, `..` or `.git` components cause
  an error. RustGuard never opens a working file to get its Git blob contents.
- `max_commits` counts every reachable commit, including empty commits.
  `max_files` counts changed path records, including deletions, exclusions and
  both sides of a rename. `max_total_bytes` counts included blob sizes even
  if the scanner stops early on binary data. Oversized files are skipped and
  marked incomplete. A breached limit, unsupported path, unresolved conflict
  or failed Git command returns exit code 2. Review the cause before retrying.
