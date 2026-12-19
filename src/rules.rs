//! Offline, line-oriented credential checks. Nothing in a match is safe to display.

use std::ops::Range;

use regex::{Match, Regex, RegexBuilder};

use crate::{
    config::{Config, CustomRule},
    error::{Error, Result},
    model::Severity,
};

type Text = [&'static str; 2];

// Deliberately no Debug or Serialize. Only the scanner should consume the value.
pub struct Hit<'a> {
    pub id: &'a str,
    pub severity: Severity,
    pub value: &'a str,
    pub why: Text,
    pub fix: Text,
}

struct Rule {
    id: &'static str,
    severity: Severity,
    why: Text,
    fix: Text,
}

impl Rule {
    fn hit<'a>(&self, value: &'a str) -> Hit<'a> {
        Hit {
            id: self.id,
            severity: self.severity,
            value,
            why: self.why,
            fix: self.fix,
        }
    }
}

const ROTATE: Text = [
    "Revoke the exposed credential, check recent use and inject its replacement at runtime.",
    "ألغِ بيانات الاعتماد المكشوفة وراجع استخدامها الأخير ومرّر البديل عند التشغيل.",
];

const fn token(id: &'static str, why: Text) -> Rule {
    Rule {
        id,
        severity: Severity::High,
        why,
        fix: ROTATE,
    }
}

// One capture per alternative in the combined regex. Use noncapturing groups inside.
const SIGNATURES: &[(&str, Rule)] = &[
    (
        r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----",
        Rule {
            id: "private-key",
            severity: Severity::Critical,
            why: [
                "A private key block starts here.",
                "تبدأ هنا كتلة مفتاح خاص.",
            ],
            fix: [
                "Replace the key pair, revoke trust in the old key and store private keys outside Git.",
                "استبدل زوج المفاتيح وألغِ الثقة بالمفتاح القديم واحفظ المفاتيح الخاصة خارج Git.",
            ],
        },
    ),
    (
        r"\b(?:ghs_[0-9]+_[A-Za-z0-9_.-]{24,}|gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,})",
        token(
            "github-token",
            [
                "The value resembles a GitHub token.",
                "تشبه القيمة رمز وصول إلى GitHub.",
            ],
        ),
    ),
    (
        r"\bgl(?:pat|oas|dt|rt|cbt)-[A-Za-z0-9_-]{20,}",
        token(
            "gitlab-token",
            [
                "The value resembles a GitLab token.",
                "تشبه القيمة رمز وصول إلى GitLab.",
            ],
        ),
    ),
    (
        r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b",
        Rule {
            id: "aws-access-key",
            severity: Severity::Medium,
            why: [
                "The value resembles an AWS access key ID. The ID alone cannot authenticate.",
                "تشبه القيمة معرّف مفتاح وصول إلى AWS. لا يكفي المعرّف وحده للمصادقة.",
            ],
            fix: [
                "Check for the corresponding secret key and rotate the credentials if exposed.",
                "ابحث عن المفتاح السري المقابل واستبدل بيانات الاعتماد إذا انكشفت.",
            ],
        },
    ),
    (
        r"\bAIza[A-Za-z0-9_-]{35}",
        token(
            "google-api-key",
            [
                "The value resembles a Google API key.",
                "تشبه القيمة مفتاح واجهة Google البرمجية.",
            ],
        ),
    ),
    (
        r"\b(?:xox[baprs]|xapp)-[A-Za-z0-9-]{20,}",
        token(
            "slack-token",
            [
                "The value resembles a Slack token.",
                "تشبه القيمة رمز وصول إلى Slack.",
            ],
        ),
    ),
    (
        r"\b[rs]k_(?:live|test)_[A-Za-z0-9]{16,}",
        token(
            "stripe-key",
            [
                "The value resembles a Stripe secret or restricted key.",
                "تشبه القيمة مفتاح Stripe سريًا أو مقيّدًا.",
            ],
        ),
    ),
    (
        r"\bsk-(?:(?:proj-|svcacct-|admin-)[A-Za-z0-9_-]{20,}|[A-Za-z0-9]{32,})",
        token(
            "openai-key",
            [
                "The value resembles an OpenAI API key.",
                "تشبه القيمة مفتاح واجهة OpenAI البرمجية.",
            ],
        ),
    ),
    (
        r"\bnpm_[A-Za-z0-9]{30,}",
        token(
            "npm-token",
            [
                "The value resembles an npm access token.",
                "تشبه القيمة رمز وصول إلى npm.",
            ],
        ),
    ),
    (
        r"\bpypi-[A-Za-z0-9_-]{32,}",
        token(
            "pypi-token",
            [
                "The value resembles a PyPI token.",
                "تشبه القيمة رمز وصول إلى PyPI.",
            ],
        ),
    ),
    (
        r"\bhf_[A-Za-z0-9]{30,}\b",
        token(
            "huggingface-token",
            [
                "The value resembles a Hugging Face credential.",
                "تشبه القيمة بيانات اعتماد Hugging Face.",
            ],
        ),
    ),
    (
        r"\bdop_v1_[a-f0-9]{64}\b",
        token(
            "digitalocean-token",
            [
                "The value resembles a DigitalOcean credential.",
                "تشبه القيمة بيانات اعتماد DigitalOcean.",
            ],
        ),
    ),
    (
        r"\bdor_v1_[a-f0-9]{64}\b",
        token(
            "digitalocean-refresh",
            [
                "The value resembles a DigitalOcean refresh credential.",
                "تشبه القيمة بيانات اعتماد تحديث DigitalOcean.",
            ],
        ),
    ),
    (
        r"\bshpat_[a-f0-9]{32}\b",
        token(
            "shopify-token",
            [
                "The value resembles a Shopify credential.",
                "تشبه القيمة بيانات اعتماد Shopify.",
            ],
        ),
    ),
    (
        r"\bglsa_[A-Za-z0-9]{32}_[a-f0-9]{8}\b",
        token(
            "grafana-token",
            [
                "The value resembles a Grafana credential.",
                "تشبه القيمة بيانات اعتماد Grafana.",
            ],
        ),
    ),
    (
        r"\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b",
        token(
            "sendgrid-key",
            [
                "The value resembles a SendGrid credential.",
                "تشبه القيمة بيانات اعتماد SendGrid.",
            ],
        ),
    ),
    (
        r"\bhttps://(?:discord(?:app)?\.com)/api/webhooks/[0-9]{17,20}/[A-Za-z0-9_-]{60,}\b",
        token(
            "discord-webhook",
            [
                "The value resembles a Discord webhook credential.",
                "تشبه القيمة بيانات اعتماد ويب هوك Discord.",
            ],
        ),
    ),
    (
        r"\b[0-9]{8,12}:[A-Za-z0-9_-]{35}\b",
        token(
            "telegram-bot-token",
            [
                "The value resembles a Telegram bot credential.",
                "تشبه القيمة بيانات اعتماد بوت Telegram.",
            ],
        ),
    ),
];

// Each pattern captures only the credential. Priority goes to a provider signature,
// then URL/header credentials, then general assignments and finally entropy.
const CONTEXT: &[(&str, Rule)] = &[
    (
        r#"[A-Za-z][A-Za-z0-9+.-]{0,31}://[^\s:@/"'?#]*:([^\s@/"'?#]+)@[^\s/"'?#]"#,
        Rule {
            id: "url-password",
            severity: Severity::High,
            why: [
                "A URL embeds a password before the host name.",
                "يحتوي الرابط على كلمة مرور قبل اسم المضيف.",
            ],
            fix: [
                "Rotate the password and use a credential helper or runtime configuration.",
                "غيّر كلمة المرور واستخدم مدير بيانات الاعتماد أو إعدادات وقت التشغيل.",
            ],
        },
    ),
    (
        r#"(?i-u:\bauthorization)["']?\s*[:=]\s*["']?(?i-u:bearer|basic|token)\s+([A-Za-z0-9._~+/=-]{8,})"#,
        token(
            "authorization",
            [
                "An Authorization header contains a literal credential.",
                "تحتوي ترويسة Authorization على بيانات اعتماد مكتوبة صراحةً.",
            ],
        ),
    ),
    (
        // Avoid matching unrelated names like "compass" or "bypass".
        concat!(
            r#"(?i-u:\b(?:(?:[\w.-]*[_.-])?pass|[\w.-]*(?:pass(?:word|wd|phrase)|pwd|secret|token|"#,
            r#"(?:api|access|auth|secret|private|signing|encryption|session|account)[_.-]?key)))"#,
            r#"["']?\s*(?::=|=>|=|:)\s*(?:"([^"\r\n]+)"|'([^'\r\n]+)'|`([^`\r\n]+)`|(?P<bare>[^\s"',;`()\[\]{}]+))"#,
        ),
        token(
            "hardcoded-secret",
            [
                "A credential-like setting has a literal value.",
                "أُسنِدت قيمة صريحة إلى إعداد يشبه بيانات اعتماد.",
            ],
        ),
    ),
];

const ENV_FILE: Rule = Rule {
    id: "env-file",
    severity: Severity::Medium,
    why: [
        "The file name suggests local environment settings.",
        "يشير اسم الملف إلى إعدادات بيئة محلية.",
    ],
    fix: [
        "Keep local values untracked and commit a template with empty fields.",
        "استبعد القيم المحلية من التتبّع وأضف قالبًا بحقول فارغة إلى المستودع.",
    ],
};

const SENSITIVE_FILE: Rule = Rule {
    id: "sensitive-file",
    severity: Severity::High,
    why: [
        "This file name is commonly used for credentials, keystores or infrastructure state.",
        "يُستخدم اسم الملف عادةً لبيانات الاعتماد أو مخازن المفاتيح أو حالة البنية التحتية.",
    ],
    fix: [
        "Inspect locally, remove sensitive files from Git and rotate any exposed secrets.",
        "افحص الملف محليًا وأزل الملفات الحساسة من Git واستبدل الأسرار المكشوفة.",
    ],
};

const ENTROPY: Rule = Rule {
    id: "high-entropy",
    severity: Severity::Low,
    why: [
        "A long, varied string meets the configured entropy threshold.",
        "بلغت سلسلة طويلة ومتنوعة حد الإنتروبيا المحدد.",
    ],
    fix: [
        "Check whether this is a credential or ordinary encoded data. Rotate exposed credentials.",
        "تحقّق مما إذا كانت القيمة بيانات اعتماد أم بيانات مرمّزة عادية واستبدل بيانات الاعتماد المكشوفة.",
    ],
};

const CUSTOM_LIMIT: usize = 128;

struct Custom {
    id: String,
    severity: Severity,
    pattern: Regex,
}

impl Custom {
    fn new(rule: &CustomRule) -> Result<Self> {
        let invalid = || {
            Error::new(
                "Invalid custom regex. Check syntax, complexity and empty matches.",
                "تعبير نمطي مخصّص غير صالح. راجع الصياغة والتعقيد والمطابقات الفارغة.",
            )
        };
        // Regex errors can contain the entire pattern. Do not propagate them.
        let pattern = RegexBuilder::new(&rule.pattern)
            .nest_limit(32)
            .size_limit(512 * 1024)
            .dfa_size_limit(256 * 1024)
            .build()
            .map_err(|_| invalid())?;
        if rule.pattern.trim().is_empty() || pattern.is_match("") {
            return Err(invalid());
        }
        Ok(Self {
            id: rule.id.clone(),
            severity: rule.severity,
            pattern,
        })
    }

    fn scan<'a>(&'a self, line: &'a str, emit: &mut impl FnMut(Hit<'a>)) -> Result<()> {
        // A repeated search with a user-supplied pattern can be quadratic in line length.
        for (i, captures) in self.pattern.captures_iter(line).enumerate() {
            if i == CUSTOM_LIMIT {
                return Err(Error::new(
                    "A custom rule exceeded 128 matches on one line. Narrow its pattern.",
                    "تجاوزت قاعدة مخصّصة 128 مطابقة في سطر واحد. ضيّق نطاق التعبير النمطي.",
                ));
            }
            let Some(value) = captures
                .name("secret")
                .filter(|m| !m.is_empty())
                .or_else(|| captures.get(0))
            else {
                continue;
            };
            if !value.is_empty() {
                emit(Hit {
                    id: &self.id,
                    severity: self.severity,
                    value: value.as_str(),
                    why: [
                        "A configured detection rule matched this line.",
                        "طابق هذا السطر قاعدة كشف مخصّصة.",
                    ],
                    fix: [
                        "Review the custom rule and remove or rotate any exposed credential.",
                        "راجع القاعدة المخصّصة وأزل بيانات الاعتماد المكشوفة أو استبدلها.",
                    ],
                });
            }
        }
        Ok(())
    }
}

pub struct Rules {
    signatures: Regex,
    context: Vec<(Regex, &'static Rule)>,
    entropy: Option<(Regex, usize, f64)>,
    custom: Vec<Custom>,
}

fn builtin(pattern: &str) -> Result<Regex> {
    Regex::new(pattern).map_err(|_| {
        Error::new(
            "Failed to compile a built-in rule.",
            "تعذّر تجهيز إحدى قواعد الكشف المدمجة.",
        )
    })
}

impl Rules {
    pub fn new(config: &Config) -> Result<Self> {
        let mut custom = Vec::new();
        for (i, rule) in config.rules.iter().enumerate() {
            let mut reserved = SIGNATURES.iter().chain(CONTEXT).map(|(_, r)| r).chain([
                &ENV_FILE,
                &SENSITIVE_FILE,
                &ENTROPY,
            ]);
            if reserved.any(|r| r.id == rule.id)
                || config.rules[..i].iter().any(|r| r.id == rule.id)
            {
                return Err(Error::new(
                    "Duplicate rule ID. Custom rules must have unique IDs distinct from built-in rules.",
                    "معرّف قاعدة مكرّر. استخدم معرّفات فريدة للقواعد المخصّصة تختلف عن معرّفات القواعد المدمجة.",
                ));
            }
            custom.push(Custom::new(rule)?);
        }

        let alternatives = SIGNATURES
            .iter()
            .map(|(s, _)| *s)
            .collect::<Vec<_>>()
            .join(")|(");
        let signatures = builtin(&format!("(?-u:({alternatives}))"))?;
        debug_assert_eq!(signatures.captures_len(), SIGNATURES.len() + 1);
        let context = CONTEXT
            .iter()
            .map(|(s, r)| Ok((builtin(s)?, r)))
            .collect::<Result<_>>()?;
        let entropy = if config.entropy {
            Some((
                builtin(r"[A-Za-z0-9+/_-]+={0,2}")?,
                config.entropy_min_length,
                config.entropy_threshold,
            ))
        } else {
            None
        };
        Ok(Self {
            signatures,
            context,
            entropy,
            custom,
        })
    }

    pub fn path<'a>(&'a self, path: &str, mut emit: impl FnMut(Hit<'a>)) {
        let lower = path.to_ascii_lowercase();
        let name = lower.rsplit('/').next().unwrap_or_default();
        let env = name.ends_with(".env") || name.starts_with(".env.") || name == ".envrc";
        let template = [
            ".example",
            ".sample",
            ".template",
            ".dist",
            ".defaults",
            ".schema",
        ]
        .iter()
        .any(|suffix| name.ends_with(suffix));
        if env && !template {
            emit(ENV_FILE.hit(""));
        }
        let sensitive = matches!(
            name,
            "id_rsa"
                | "id_dsa"
                | "id_ecdsa"
                | "id_ed25519"
                | "id_ecdsa_sk"
                | "id_ed25519_sk"
                | ".pgpass"
                | ".netrc"
                | "_netrc"
                | ".pypirc"
                | "terraform.tfstate"
                | "terraform.tfstate.backup"
                | "credentials.json"
        ) || [".p12", ".pfx", ".ppk", ".jks", ".keystore"]
            .iter()
            .any(|s| name.ends_with(s))
            || lower == ".aws/credentials"
            || lower.ends_with("/.aws/credentials");
        if sensitive {
            emit(SENSITIVE_FILE.hit(""));
        }
    }

    pub fn line<'a>(&'a self, line: &'a str, mut emit: impl FnMut(Hit<'a>)) -> Result<()> {
        // Empty on most lines. Ranges preserve priority without retaining any
        // credential copies or comparing every candidate with every previous one.
        let mut covered = Vec::new();
        // Avoid allocating capture locations on clean lines.
        if self.signatures.is_match(line) {
            for captures in self.signatures.captures_iter(line) {
                if let Some(((_, rule), value)) = SIGNATURES
                    .iter()
                    .zip(captures.iter().skip(1))
                    .find_map(|(signature, m)| m.map(|value| (signature, value)))
                {
                    covered.push(value.range());
                    emit(rule.hit(value.as_str()));
                }
            }
        }

        if line.contains([':', '=']) {
            for (pattern, rule) in &self.context {
                if !pattern.is_match(line) {
                    continue;
                }
                let prior = covered.len();
                for captures in pattern.captures_iter(line) {
                    let Some(value) = captures.iter().skip(1).flatten().next() else {
                        continue;
                    };
                    if overlaps(&covered[..prior], value) {
                        continue;
                    }
                    // Exclude reference expressions and placeholders from entropy as well.
                    covered.push(value.range());
                    if placeholder(value.as_str()) {
                        continue;
                    }
                    if rule.id == "hardcoded-secret"
                        && (value.len() < 4
                            || (captures.name("bare").is_some() && bare_reference(line, value)))
                    {
                        continue;
                    }
                    emit(rule.hit(value.as_str()));
                }
                if prior > 0 && covered.len() != prior {
                    covered.sort_unstable_by_key(|r| r.start);
                }
            }
        }

        if let Some((pattern, min, threshold)) = &self.entropy {
            for value in pattern.find_iter(line) {
                let candidate = value.as_str();
                if candidate.len() >= *min
                    && !overlaps(&covered, value)
                    && !placeholder(candidate)
                    && shannon(candidate) >= *threshold
                {
                    emit(ENTROPY.hit(candidate));
                }
            }
        }
        for rule in &self.custom {
            rule.scan(line, &mut emit)?;
        }
        Ok(())
    }
}

// Each pass uses non-overlapping matches and skips anything covered by a
// previous pass, so sorting by start also keeps end positions sorted.
fn overlaps(covered: &[Range<usize>], value: Match<'_>) -> bool {
    let i = covered.partition_point(|r| r.end <= value.start());
    covered.get(i).is_some_and(|r| r.start < value.end())
}

fn placeholder(value: &str) -> bool {
    let v = value.trim();
    let variable = |s: &str| s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
    v.is_empty()
        || (v.starts_with('<') && v.ends_with('>'))
        || (v.starts_with('%') && v.ends_with('%'))
        || v.strip_prefix('{')
            .and_then(|s| s.strip_suffix('}'))
            .is_some_and(variable)
        || v.starts_with("${")
        || v.starts_with("{{")
        || v.starts_with("$(")
        || v.strip_prefix('$').is_some_and(variable)
        || v.bytes().all(|b| matches!(b, b'*' | b'x' | b'X' | b'.'))
        || [
            "example",
            "placeholder",
            "redacted",
            "changeme",
            "change-me",
            "change_me",
            "replace_me",
            "replace-me",
            "replace_with_your_api_key",
            "your_api_key",
            "your_api_key_here",
            "your-api-key",
            "your-api-key-here",
            "your_token",
            "your_token_here",
            "your-token",
            "your_secret_here",
            "your-password",
            "your_password",
            "dummy",
            "null",
            "none",
            "undefined",
        ]
        .iter()
        .any(|word| v.eq_ignore_ascii_case(word))
}

fn bare_reference(line: &str, value: Match<'_>) -> bool {
    let v = value.as_str();
    v.starts_with(['&', '*', '$', '<', '#', '='])
        || v.contains("::")
        || line[value.end()..].starts_with(['(', '[', '{'])
        || [
            "process.env.",
            "os.environ",
            "env.",
            "config.",
            "settings.",
            "secrets.",
            "self.",
            "this.",
        ]
        .iter()
        .any(|s| v.starts_with(s))
        || [
            "true", "false", "string", "object", "option", "bytes", "bool", "password", "token",
            "secret", "value",
        ]
        .iter()
        .any(|word| v.eq_ignore_ascii_case(word))
        || v.starts_with("Option<")
}

fn shannon(ascii: &str) -> f64 {
    let mut counts = [0usize; 128];
    for b in ascii.bytes() {
        counts[usize::from(b)] += 1;
    }
    counts
        .into_iter()
        .filter(|&count| count != 0)
        .map(|count| {
            let p = count as f64 / ascii.len() as f64;
            -p * p.log2()
        })
        .sum()
}

#[cfg(test)]
mod tests {
    use std::sync::LazyLock;

    use super::*;

    static DEFAULT: LazyLock<Rules> = LazyLock::new(|| Rules::new(&Config::default()).unwrap());

    fn matches<'a>(rules: &'a Rules, line: &'a str) -> Vec<(&'a str, &'a str)> {
        let mut found = Vec::new();
        rules
            .line(line, |hit| {
                assert!(hit.why.iter().chain(&hit.fix).all(|s| !s.is_empty()));
                found.push((hit.id, hit.value))
            })
            .unwrap();
        found
    }

    // Assemble synthetic fixtures at runtime so this source can be scanned too.
    #[test]
    fn provider_signatures_work_outside_assignment_context() {
        for (id, prefix, length) in [
            ("github-token", "ghp_", 36),
            ("github-token", "ghs_123_", 80),
            ("github-token", "github_pat_", 82),
            ("gitlab-token", "glpat-", 20),
            ("gitlab-token", "gldt-", 20),
            ("aws-access-key", "AKIA", 16),
            ("aws-access-key", "ASIA", 16),
            ("google-api-key", "AIza", 35),
            ("slack-token", "xoxb-", 40),
            ("stripe-key", "sk_live_", 24),
            ("stripe-key", "rk_test_", 24),
            ("openai-key", "sk-proj-", 70),
            ("openai-key", "sk-", 48),
            ("npm-token", "npm_", 36),
            ("pypi-token", "pypi-", 100),
        ] {
            let fixture = format!("{prefix}{}", "A".repeat(length));
            let line = format!("ملاحظة '{fixture}'");
            assert_eq!(matches(&DEFAULT, &line), [(id, fixture.as_str())]);
        }
    }

    #[test]
    fn additional_provider_signatures() {
        let fixtures = [
            ("huggingface-token", format!("hf_{}", "A".repeat(34))),
            ("digitalocean-token", format!("dop_v1_{}", "a".repeat(64))),
            ("digitalocean-refresh", format!("dor_v1_{}", "b".repeat(64))),
            ("shopify-token", format!("shpat_{}", "a".repeat(32))),
            (
                "grafana-token",
                format!("glsa_{}_{}", "A".repeat(32), "a".repeat(8)),
            ),
            (
                "sendgrid-key",
                format!("SG.{}.{}", "A".repeat(22), "B".repeat(43)),
            ),
            (
                "discord-webhook",
                format!(
                    "https://discord.com/api/webhooks/{}/{}",
                    "1".repeat(18),
                    "A".repeat(68)
                ),
            ),
            (
                "telegram-bot-token",
                format!("{}:{}", "1".repeat(10), "A".repeat(35)),
            ),
        ];
        for (id, fixture) in fixtures {
            assert_eq!(matches(&DEFAULT, &fixture), [(id, fixture.as_str())]);
        }
        for short in ["hf_short", "dop_v1_short", "shpat_short", "SG.short"] {
            assert!(matches(&DEFAULT, short).is_empty());
        }
    }

    #[test]
    fn private_headers_include_encrypted_keys_and_exclude_public_material() {
        for kind in [
            "PRIVATE KEY",
            "RSA PRIVATE KEY",
            "OPENSSH PRIVATE KEY",
            "EC PRIVATE KEY",
            "ENCRYPTED PRIVATE KEY",
            "PGP PRIVATE KEY BLOCK",
        ] {
            let header = format!("-----BEGIN {kind}-----");
            DEFAULT
                .line(&header, |hit| assert_eq!(hit.severity, Severity::Critical))
                .unwrap();
            assert_eq!(
                matches(&DEFAULT, &header),
                [("private-key", header.as_str())]
            );
        }
        for kind in ["PGP PUBLIC KEY BLOCK", "CERTIFICATE", "PUBLIC KEY"] {
            assert!(matches(&DEFAULT, &format!("-----BEGIN {kind}-----")).is_empty());
        }
    }

    #[test]
    fn literals_keep_only_credential_bytes() {
        let literal = "synthetic-قيمة!2";
        for key in [
            "API_KEY",
            "clientSecret",
            "DB_PASSWORD",
            "DB_PASS",
            "password",
            "AWS_SECRET_ACCESS_KEY",
            "auth-token",
            "passphrase",
            "accessToken",
            "apikey",
            "SIGNING_KEY",
        ] {
            for line in [
                format!("{key}={literal}"),
                format!(r#"{{"{key}": "{literal}"}}"#),
                format!("let {key} := '{literal}';"),
                format!("--{key}={literal}"),
            ] {
                assert_eq!(matches(&DEFAULT, &line), [("hardcoded-secret", literal)]);
            }
        }
        let phrase = format!("{literal} with spaces");
        let line = format!("PASSWORD = '{phrase}'");
        assert_eq!(
            matches(&DEFAULT, &line),
            [("hardcoded-secret", "synthetic-قيمة!2 with spaces")]
        );
    }

    #[test]
    fn url_authentication_and_assignments_respect_match_priority() {
        let key = format!("ghp_{}", "A".repeat(36));
        let encoded = "synthetic%20pass!";
        let header = "c3ludGhldGlj";
        let url = format!("postgresql://dev:{encoded}@localhost/db");
        let line = format!("TOKEN='{url}' Authorization: Basic {header} api_key='{key}'");
        let mut found = matches(&DEFAULT, &line);
        found.sort_unstable();
        assert_eq!(
            found,
            [
                ("authorization", header),
                ("github-token", key.as_str()),
                ("url-password", encoded)
            ]
        );
        let redis = format!("redis://:{encoded}@localhost:6379");
        assert_eq!(matches(&DEFAULT, &redis), [("url-password", encoded)]);
        let bearer = format!("Authorization: Bearer {key}");
        assert_eq!(matches(&DEFAULT, &bearer), [("github-token", key.as_str())]);
    }

    #[test]
    fn references_placeholders_and_public_prefixes_are_not_literals() {
        for text in [
            "TOKEN=${API_TOKEN}",
            "token = process.env.AUTH_TOKEN",
            "api_key = os.getenv('API_KEY')",
            "secret = getSecret()",
            "client_secret: ${{ secrets.CLIENT_SECRET }}",
            "password = '$DB_PASSWORD'",
            "password = '{credential}'",
            "api_key = 'YOUR_API_KEY_HERE'",
            "password = '<secret>'",
            "API_KEY = 'your-api-key'",
            "password = '*******'",
            "password = 'CHANGEME'",
            "password: String",
            "token = None",
            "TOKEN=",
            "token == other",
            "Authorization: Bearer $ACCESS_TOKEN",
            "https://user:${PASSWORD}@example.test",
            "https://user@example.test",
            "api_key_count=123456",
            "password_length = 1234",
            "bypass = 'local-only'",
            "compass = 'north'",
            "ghp_short",
        ] {
            assert!(matches(&DEFAULT, text).is_empty(), "{text}");
        }
        assert!(matches(&DEFAULT, &format!("pk_live_{}", "A".repeat(32))).is_empty());
        assert!(matches(&DEFAULT, &format!("AKIA{}", "A".repeat(17))).is_empty());
    }

    #[test]
    fn paths_match_file_names_and_treat_templates_separately() {
        let ids = |path| {
            let mut found = Vec::new();
            DEFAULT.path(path, |hit| {
                assert!(hit.value.is_empty());
                found.push(hit.id)
            });
            found
        };
        for path in [
            ".env",
            "dir/.env.local",
            "مشروع/.ENV.production",
            "api/app.env",
            ".envrc",
        ] {
            assert_eq!(ids(path), ["env-file"]);
        }
        for path in [
            ".aws/credentials",
            "project/.aws/credentials",
            ".netrc",
            "x/id_ed25519",
            "certs/prod.PFX",
            "keys/release.jks",
            "terraform.tfstate.backup",
        ] {
            assert_eq!(ids(path), ["sensitive-file"]);
        }
        for path in [
            ".env.example",
            ".env.local.sample",
            ".env.template",
            ".env/example",
            "id_rsa.pub",
            "doc/keys.txt",
            "not.aws/credentials",
            "credentials.json.bak",
            "public.pem",
        ] {
            assert!(ids(path).is_empty());
        }
    }

    #[test]
    fn entropy_is_optional_inclusive_and_secondary_to_specific_hits() {
        let candidate = "ABCDEFGHIJKLMNOPQRSTUVWXYZ012345";
        assert_eq!(shannon(candidate), 5.0);
        assert!(matches(&DEFAULT, candidate).is_empty());
        let make = |minimum, threshold| {
            Rules::new(&Config {
                entropy: true,
                entropy_min_length: minimum,
                entropy_threshold: threshold,
                ..Default::default()
            })
            .unwrap()
        };
        let rules = make(32, 5.0);
        assert_eq!(matches(&rules, candidate), [("high-entropy", candidate)]);
        assert!(matches(&make(33, 5.0), candidate).is_empty());
        assert!(matches(&make(32, 5.1), candidate).is_empty());
        assert!(matches(&rules, &"A".repeat(4096)).is_empty());
        let line = format!("TOKEN='{candidate}' {candidate}");
        assert_eq!(
            matches(&rules, &line),
            [("hardcoded-secret", candidate), ("high-entropy", candidate)]
        );
    }

    fn custom(id: &str, pattern: &str) -> CustomRule {
        CustomRule {
            id: id.into(),
            pattern: pattern.into(),
            severity: Severity::Medium,
        }
    }

    #[test]
    fn custom_patterns_select_named_or_whole_values() {
        let rules = Rules::new(&Config {
            rules: vec![
                custom("my-id", r"REF=(?P<secret>test-[0-9]+)"),
                custom("my-other", r"dummy"),
            ],
            ..Default::default()
        })
        .unwrap();
        assert_eq!(
            matches(&rules, "REF=test-1 REF=test-2 dummy"),
            [
                ("my-id", "test-1"),
                ("my-id", "test-2"),
                ("my-other", "dummy")
            ]
        );
    }

    #[test]
    fn duplicate_ids_oversized_patterns_and_excessive_matches_fail_closed() {
        for rules in [
            vec![custom("env-file", "fixture")],
            vec![custom("high-entropy", "fixture")],
            vec![custom("github-token", "fixture")],
            vec![custom("authorization", "fixture")],
            vec![custom("mine", "fixture"), custom("mine", "other")],
            vec![custom("mine", "(")],
            vec![custom("mine", r".*")],
            vec![custom("mine", r"\w{1000000}")],
        ] {
            assert!(
                Rules::new(&Config {
                    rules,
                    ..Default::default()
                })
                .is_err()
            );
        }
        let rules = Rules::new(&Config {
            rules: vec![custom("mine", "x")],
            ..Default::default()
        })
        .unwrap();
        assert!(rules.line(&"x".repeat(128), |_| {}).is_ok());
        assert!(rules.line(&"x".repeat(129), |_| {}).is_err());
    }
}
