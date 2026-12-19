use std::collections::BTreeSet;
use std::path::Path;

use ignore::gitignore::{Gitignore, GitignoreBuilder};
use serde::{Deserialize, Serialize};

use crate::error::{Error, Result, WRITE};
use crate::language::Language;
use crate::model::{Severity, is_digest};
use crate::storage;

pub const CONFIG: &str = ".rustguard.toml";
const BAD: Error = Error::new(
    "Invalid .rustguard.toml. Check field names, sizes, rule IDs and value ranges in docs/configuration.md.",
    "إعدادات .rustguard.toml غير صالحة. راجع الحقول والأحجام ومعرّفات القواعد وحدود القيم في docs/configuration.md.",
);

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CustomRule {
    pub id: String,
    pub pattern: String,
    pub severity: Severity,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub language: Language,
    pub fail_on: Severity,
    pub entropy: bool,
    pub entropy_threshold: f64,
    pub entropy_min_length: usize,
    pub max_file_bytes: u64,
    pub max_line_bytes: usize,
    pub max_files: usize,
    pub max_total_bytes: u64,
    pub max_findings: usize,
    pub max_commits: usize,
    pub threads: usize,
    pub exclude: Vec<String>,
    pub suppress: BTreeSet<String>,
    pub rules: Vec<CustomRule>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            language: Language::En,
            fail_on: Severity::High,
            entropy: false,
            entropy_threshold: 4.5,
            entropy_min_length: 24,
            max_file_bytes: 4 * 1024 * 1024,
            max_line_bytes: 65536,
            max_files: 100_000,
            max_total_bytes: 2 * 1024 * 1024 * 1024,
            max_findings: 5000,
            max_commits: 1000,
            threads: 4,
            exclude: Vec::new(),
            suppress: BTreeSet::new(),
            rules: Vec::new(),
        }
    }
}

pub(crate) fn valid_id(id: &str) -> bool {
    (2..=48).contains(&id.len())
        && id.as_bytes()[0].is_ascii_lowercase()
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

impl Config {
    pub fn init(root: &Path) -> Result<()> {
        storage::write_atomic(&root.join(CONFIG), false, |out| {
            out.write_all(include_bytes!("../examples/rustguard.toml"))
                .map_err(|_| WRITE)
        })
    }

    pub fn load(root: &Path) -> Result<Self> {
        let dir = storage::root_dir(root)?;
        match storage::read_optional(&dir, CONFIG, 128 * 1024, BAD)? {
            None => Ok(Self::default()),
            Some(text) => Self::parse(&text),
        }
    }

    pub fn parse(text: &str) -> Result<Self> {
        let config: Self = toml::from_str(text).map_err(|_| BAD)?;
        config.validate()?;
        Ok(config)
    }

    pub fn validate(&self) -> Result<()> {
        if !(1.0..=8.0).contains(&self.entropy_threshold)
            || !(8..=1024).contains(&self.entropy_min_length)
            || !(1..=256 * 1024 * 1024).contains(&self.max_file_bytes)
            || !(1024..=1024 * 1024).contains(&self.max_line_bytes)
            || !(1..=500_000).contains(&self.max_files)
            || !(1..=64 * 1024 * 1024 * 1024).contains(&self.max_total_bytes)
            || !(1..=20_000).contains(&self.max_findings)
            || !(1..=50_000).contains(&self.max_commits)
            || !(1..=16).contains(&self.threads)
            || self.rules.len() > 32
            || self
                .rules
                .iter()
                .any(|r| !valid_id(&r.id) || r.pattern.len() > 1024)
            || self.suppress.iter().any(|s| !is_digest(s))
            || self.exclude.len() > 256
            || self
                .exclude
                .iter()
                .any(|p| p.is_empty() || p.len() > 512 || p.starts_with(['!', '#']))
        {
            return Err(BAD);
        }
        Ok(())
    }

    pub(crate) fn exclusions(&self) -> Result<Gitignore> {
        let mut builder = GitignoreBuilder::new("");
        for pattern in &self.exclude {
            builder.add_line(None, pattern).map_err(|_| BAD)?;
        }
        builder.build().map_err(|_| BAD)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn starter_matches_defaults() {
        let cfg = Config::parse(include_str!("../examples/rustguard.toml")).unwrap();
        assert_eq!(
            toml::to_string(&cfg).unwrap(),
            toml::to_string(&Config::default()).unwrap()
        );
    }

    #[test]
    fn rejects_invalid_or_ambiguous_options() {
        for invalid in [
            "threads = 0",
            "entropy_threshold = nan",
            "max_files = -1",
            "entopy = true",
            "suppress = ['short']",
            "exclude = ['!file']",
            "max_line_bytes = 999999999",
            "[[rules]]\nid = 'path/../../'\npattern = 'a'\nseverity = 'high'",
        ] {
            assert!(Config::parse(invalid).is_err());
        }
    }
}
