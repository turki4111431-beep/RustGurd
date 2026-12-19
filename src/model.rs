use clap::ValueEnum;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::language::Language;

#[derive(Clone, Copy, Debug, Serialize, Deserialize, Eq, Ord, PartialEq, PartialOrd, ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn label(self, lang: Language) -> &'static str {
        match self {
            Self::Low => lang.pick("low", "منخفض"),
            Self::Medium => lang.pick("medium", "متوسط"),
            Self::High => lang.pick("high", "مرتفع"),
            Self::Critical => lang.pick("critical", "حرج"),
        }
    }
}

/// This is the entire finding record stored in a baseline. No source or location.
#[derive(Debug, Clone, Serialize, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Identity {
    pub fingerprint: String,
    pub rule: String,
    pub severity: Severity,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum State {
    Current,
    New,
    Existing,
}

#[derive(Debug)]
pub struct Finding {
    pub identity: Identity,
    pub path: String,
    pub line: usize,
    pub commit: Option<String>,
    pub why: [String; 2],
    pub fix: [String; 2],
    pub state: State,
}

impl Finding {
    /// Consume the sensitive slice here. No report or error type has a field for it.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        id: &str,
        severity: Severity,
        path: &str,
        line: usize,
        commit: Option<&str>,
        value: &str,
        why: [String; 2],
        fix: [String; 2],
    ) -> Self {
        let mut hash = Sha256::new();
        hash.update(b"RustGuard:finding:v1");
        for item in [id, path, value] {
            hash.update((item.len() as u64).to_be_bytes());
            hash.update(item.as_bytes());
        }
        Self {
            identity: Identity {
                fingerprint: digest_hex(hash),
                rule: id.into(),
                severity,
            },
            path: path.into(),
            line,
            commit: commit.map(str::to_owned),
            why,
            fix,
            state: State::Current,
        }
    }
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Problem {
    FileTooLarge,
    LineTooLong,
    InvalidText,
}

#[derive(Debug, Serialize)]
pub struct Diagnostic {
    pub path: String,
    pub line: Option<usize>,
    pub commit: Option<String>,
    pub problem: Problem,
}

#[derive(Debug, Default, Serialize)]
pub struct Stats {
    pub files: usize,
    pub binary: usize,
    pub reused: usize,
    pub links: usize,
    pub excluded: usize,
    pub suppressed: usize,
    pub oversized: usize,
    pub long_lines: usize,
    pub invalid_utf8: usize,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub diagnostics: Vec<Diagnostic>,
}

impl Stats {
    pub fn incomplete(&self) -> bool {
        self.oversized > 0 || self.long_lines > 0 || self.invalid_utf8 > 0
    }
}

#[derive(Debug, Default)]
pub struct Report {
    pub stats: Stats,
    pub findings: Vec<Finding>,
    pub resolved: Vec<Identity>,
    pub compared: bool,
}

impl Report {
    pub fn failing(&self, threshold: Severity) -> bool {
        self.findings.iter().any(|finding| {
            finding.state != State::Existing && finding.identity.severity >= threshold
        })
    }
}

pub(crate) fn is_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
}

pub(crate) fn digest_hex(hash: Sha256) -> String {
    use std::fmt::Write;
    let mut hex = String::with_capacity(64);
    for byte in hash.finalize() {
        write!(&mut hex, "{byte:02x}").expect("String writes are infallible");
    }
    hex
}
