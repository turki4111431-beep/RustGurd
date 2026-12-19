# Detection rules

RustGuard looks for evidence of an accidental disclosure. It never sends a
candidate to a service to see whether it works. A match can be a fixture, a
revoked credential or an unrelated string. Inspect the location locally.
If a real secret escaped, revoke or rotate it first. Removing a line from the
current checkout leaves earlier copies in Git history.

The default failure threshold is **high**. Lower-severity findings still
appear in reports. The exact patterns and localized remediation text live in
[src/rules.rs](../src/rules.rs).

## Provider signatures

These checks run even in comments, documentation and unlabelled strings.
Prefixes are case-sensitive and start at an ASCII word boundary. Counts
refer to the suffix after the listed prefix. **Alphanumeric** means ASCII
letters and digits. **URL-safe** adds `_` and `-`. Lengths are RustGuard
heuristics and can differ from a provider's current issuance policy.

| Rule | Severity | Trigger |
| --- | --- | --- |
| `github-token` | High | [GitHub](https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/about-authentication-to-github) prefixes `ghp_`, `gho_`, `ghu_`, `ghs_` or `ghr_` and at least 30 alphanumeric characters. Also `github_pat_` with at least 30 alphanumeric characters or underscores, and `ghs_` with a numeric app ID, underscore and at least 24 URL-safe characters or dots. |
| `gitlab-token` | High | [GitLab](https://docs.gitlab.com/security/tokens/) prefixes `glpat-`, `gloas-`, `gldt-`, `glrt-` or `glcbt-` and at least 20 URL-safe characters. |
| `aws-access-key` | Medium | `AKIA` or `ASIA` followed by 16 uppercase letters or digits and an ASCII word boundary. An [AWS key ID](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_identifiers.html) alone cannot authenticate. Check for a corresponding secret access key. |
| `google-api-key` | High | `AIza` followed by 35 URL-safe characters. Check the key's usage restrictions. |
| `slack-token` | High | `xoxb-`, `xoxp-`, `xoxa-`, `xoxr-`, `xoxs-` or `xapp-` with at least 20 alphanumeric characters or hyphens. See [Slack token types](https://docs.slack.dev/authentication/tokens/). |
| `stripe-key` | High | [Stripe](https://docs.stripe.com/keys) secret or restricted key prefix `sk_live_`, `sk_test_`, `rk_live_` or `rk_test_` and at least 16 alphanumeric characters. The rule excludes publishable prefixes. |
| `openai-key` | High | `sk-proj-`, `sk-svcacct-` or `sk-admin-` with at least 20 URL-safe characters, or `sk-` with at least 32 alphanumeric characters. Other services can share this prefix. |
| `npm-token` | High | `npm_` followed by at least 30 alphanumeric characters. |
| `pypi-token` | High | `pypi-` followed by at least 32 URL-safe characters. |
| `huggingface-token` | High | `hf_` followed by at least 30 alphanumeric characters. |
| `digitalocean-token` | High | `dop_v1_` followed by 64 lowercase hexadecimal characters. |
| `digitalocean-refresh` | High | `dor_v1_` followed by 64 lowercase hexadecimal characters. |
| `shopify-token` | High | `shpat_` followed by 32 lowercase hexadecimal characters. |
| `grafana-token` | High | `glsa_`, 32 alphanumeric characters, underscore, eight lowercase hexadecimal characters. |
| `sendgrid-key` | High | `SG.` followed by 22 URL-safe characters, a dot and 43 URL-safe characters. |
| `discord-webhook` | High | Discord webhook URL with a 17–20 digit ID and at least 60 URL-safe token characters. |
| `telegram-bot-token` | High | 8–12 digits, colon and 35 URL-safe characters; heuristic and may match unrelated data. |

## Private keys and contextual checks

- **`private-key` · Critical** detects an armored BEGIN delimiter for a
  private key or private key block, including encrypted, RSA, EC, OpenSSH
  and PGP variants. Public keys and certificate headers alone do not match.
  A marker is sufficient even when the body is truncated. Security Diff
  fingerprints the block incrementally, including its delimiter lines with
  normalized line endings. A new opening marker or end of file closes an
  unterminated block. Replacing a key at the same path can therefore produce
  a new finding.
- **`url-password` · High** looks for a nonempty password between the
  user separator and the host in a URL. An empty username is allowed.
  The password is matched as written, without percent decoding.
- **`authorization` · High** recognizes a case-insensitive Authorization
  field with `:` or `=`, a Basic, Bearer or Token scheme, then at least
  eight characters from `A-Za-z0-9._~+/=-`.
- **`hardcoded-secret` · High** looks for a literal of at least four UTF-8
  bytes after `=`, `:`, `:=` or `=>`. It handles single quotes, double
  quotes, backticks and bare values. Case-insensitive field suffixes include
  `password`, `passwd`, `passphrase`, `pwd`, `secret` and `token`.
  `pass` can stand alone or follow an underscore, dot or hyphen.
  A suffix of `key` must follow `api`, `access`, `auth`, `secret`, `private`,
  `signing`, `encryption`, `session` or `account`, optionally separated by
  an underscore, dot or hyphen.

For overlapping credentials, a provider signature or private key takes
priority, followed by URL passwords, Authorization headers, general
assignments and finally entropy. Different values on the same line can each
produce a finding. Custom rules run independently.

Contextual checks skip common placeholders such as `<secret>`, `CHANGEME`,
`YOUR_API_KEY_HERE`, masked values and variable references. Bare assignments
also skip common type names and expressions like `process.env.API_KEY`.
These heuristics can miss a real password that resembles a placeholder.
Provider signatures are still checked. For example, a realistic synthetic
provider token can still trigger a finding in a template.

## Filename checks

Names are compared without ASCII case distinctions. Path findings use the
name alone and can coexist with findings from the file's contents.

| Rule | Severity | Trigger |
| --- | --- | --- |
| `env-file` | Medium | `.env`, names ending in `.env`, names starting with `.env.`, or `.envrc`. Final suffixes `.example`, `.sample`, `.template`, `.dist`, `.defaults` and `.schema` skip this name check only. |
| `sensitive-file` | High | `id_rsa`, `id_dsa`, `id_ecdsa`, `id_ed25519`, `id_ecdsa_sk`, `id_ed25519_sk`, `.pgpass`, `.netrc`, `_netrc`, `.pypirc`, `terraform.tfstate`, `terraform.tfstate.backup`, `credentials.json`, paths ending in `.aws/credentials` as complete path components, and filenames ending in `.p12`, `.pfx`, `.ppk`, `.jks` or `.keystore`. |

For example, a public certificate may use a `.pem` extension, so that
extension alone does not trigger a finding. A private key marker in a text
file can trigger a finding regardless of extension.

## Optional entropy check

`high-entropy` is **low** severity and disabled by default. To enable it,
put these fields at the top level of `.rustguard.toml`.

```toml
entropy = true
entropy_threshold = 4.5
entropy_min_length = 24
```

RustGuard computes Shannon entropy in bits per character for each run
matching `[A-Za-z0-9+/_-]+={0,2}`. Both the threshold and minimum length
are inclusive. The configuration accepts lengths from 8 to 1,024 and
thresholds from 1.0 to 8.0. A run with 32 distinct characters has an
entropy of 5 bits per character. The alphabet limits the attainable entropy,
so a very high threshold can suppress all matches. Encoded data and build
artifacts can also score highly. Start with a local scan and review the
results before lowering the CI threshold.

## Custom rules

Append a table for each rule. Choose a stable, non-sensitive ID because it
appears in reports and participates in Security Diff.

```toml
[[rules]]
id = "internal-ticket"
pattern = '\bTICKET=(?P<secret>synthetic_[A-Z0-9]{12})\b'
severity = "high"
```

The [Rust regex syntax](https://docs.rs/regex/latest/regex/#syntax) applies
to a single line. TOML literal strings preserve backslashes. Backreferences
and lookaround are unsupported. A nonempty named capture `secret` selects
the value used for fingerprinting. Otherwise the full nonempty match is
used. This lets a rule ignore surrounding text that may change. Avoid
embedding actual secrets in either a pattern or an ID.

Up to 32 custom rules are allowed. Each ID must match `^[a-z][a-z0-9-]{1,47}$`
and be unique across all rules, including disabled built-ins. Each pattern is
limited to 1,024 bytes. The regex builder uses a nesting limit of 32, a
512 KiB compiled size limit and a 256 KiB lazy DFA cache limit per pattern.
Blank patterns and patterns matching an empty input are rejected. Zero-width
matches are ignored but still count toward the limit of 128 matches per rule
per line. Exceeding that limit stops the scan with an error.

## Coverage limits

RustGuard uses line-oriented heuristics. It does not evaluate expressions,
join split string literals, decode arbitrary data, validate key material
or parse each programming language. Escapes, custom token prefixes,
multiline literals, binary data and excluded files can hide credentials.
Check scan statistics for skipped or incomplete input. Prefer narrow
fingerprint suppressions over excluding entire directories after reviewing
false positives. See [configuration](configuration.md) for resource limits
and exclusions.
