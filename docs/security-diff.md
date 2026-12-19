# Security Diff

Use a baseline to adopt secret scanning in a repository that already has findings. Review each one first. A baseline postpones enforcement of recorded findings. It cannot make a leaked credential safe.

## Adopt it locally

```sh
rustguard scan
rustguard baseline create
rustguard baseline compare --fail-on high
```

1. Run `scan` from the root. Remove exposed credentials and revoke or rotate real values. Investigate any skipped files.
2. Save the reviewed state. Creation returns 0 when the snapshot is complete and has been written, even if findings were recorded.
3. Make changes and compare. A previously unseen finding at or above the chosen severity returns 1. Existing issues and resolutions remain visible without blocking this check. An incomplete or failed scan returns 2.
4. After fixing an issue, review the diff and run `rustguard baseline create --force` to retire the old fingerprint. Until you do this, restoring that exact credential at that exact path counts as existing.

Protect `.rustguard-baseline.json` like a policy file. It contains a format version, rule IDs, severities and SHA-256 fingerprints. Paths, line numbers, commit IDs, snippets and matched values are omitted. Resolved records therefore carry the rule, severity and prior fingerprint. Locate the previous occurrence using a trusted prior report or a scan of the earlier revision. Anyone with a baseline and knowledge of the path and rule could test guesses for weak values. Keep it private when that matters.

## Identity and scope

A finding's digest covers a versioned domain followed by length-prefixed rule ID, slash-separated relative path and matched value. Private keys use an incremental hash of the block with normalized line endings. Filename-only checks use an empty value. Duplicate occurrences of the same value and rule within a file collapse to one representative location.

| Change | Classification |
| --- | --- |
| Insert lines above a match | Existing |
| Add another copy to the same file | Existing, one report entry |
| Replace a detected value | Old resolved, replacement new |
| Move the value to another path | Old resolved, destination new |
| Remove the last occurrence | Resolved |
| Change only a rule's severity | Existing at current severity |

Security Diff compares **local working trees**. Staged checks, history checks and dependency audits are separate commands. A resolution means absent from the current scan scope. Changes to ignore files, exclusions, suppressions, policy, binary classification or scanner version can also remove findings. Keep policy and scope consistent. A resolution says nothing about copies in history or the validity of a credential.

## Incremental comparison

```sh
rustguard baseline create --incremental
rustguard baseline compare --incremental
```

The first command saves digests of clean text files alongside the normal baseline. The comparison reads file contents and binds the digest to the path, scanner version and configuration. Matching clean files skip content rules. Changed files are rewound and scanned. Unchanged files with findings are rescanned so line numbers and explanations remain available. The optimization can cost more on a cold disk or after widespread changes. File timestamps alone never decide whether a file is clean. Use a trusted baseline only. Leave this option off in CI unless you control the snapshot.

## Pull request checks

The [GitHub Actions example](../examples/github-actions.yml) builds the tool from a pinned revision in a separate directory, retrieves the baseline from the base commit and scans the candidate checkout. It uses read-only permissions and sends no reports to a third-party service. Running on hosted CI still places source and terminal logs on the runner.

For that example, prepare the initial snapshot with `rustguard --no-config baseline create --no-ignore` on a clean checkout of the base revision. Keep build products and local settings outside it. Commit the reviewed baseline. Set repository variables `RUSTGUARD_REPOSITORY` to the tool's public owner/name and `RUSTGUARD_REVISION` to its reviewed full commit SHA. Copy the example into `.github/workflows/` and protect workflow and baseline changes through code review. The example applies built-in policy to prevent proposed changes to configuration or ignore files from suppressing alerts. It never builds the candidate project.
