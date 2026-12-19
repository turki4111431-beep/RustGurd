//! Security Diff. A snapshot is data, never a collection of source excerpts.
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::config::valid_id;
use crate::error::{Error, Result, WRITE};
use crate::model::{Identity, Report, State, is_digest};
use crate::storage;

pub const NAME: &str = ".rustguard-baseline.json";
pub(crate) const MAX_CACHE: usize = 100_000;
const INVALID: Error = Error::new(
    "Missing, unsafe or invalid baseline. Review it or run rustguard baseline create.",
    "ملف خط الأساس مفقود أو غير آمن أو غير صالح. راجعه أو شغّل rustguard baseline create.",
);

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Baseline {
    version: u32,
    findings: Vec<Identity>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub clean_files: BTreeSet<String>,
}

impl Baseline {
    pub fn load(path: &Path) -> Result<Self> {
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let dir = storage::root_dir(parent).map_err(|_| INVALID)?;
        let name = path.file_name().and_then(|s| s.to_str()).ok_or(INVALID)?;
        let text = storage::read_optional(&dir, name, 16 * 1024 * 1024, INVALID)?.ok_or(INVALID)?;
        let data: Self = serde_json::from_str(&text).map_err(|_| INVALID)?;
        let mut unique = BTreeSet::new();
        if data.version != 1
            || data.findings.len() > 20_000
            || data.clean_files.len() > MAX_CACHE
            || data.clean_files.iter().any(|s| !is_digest(s))
            || data.findings.iter().any(|id| {
                !valid_id(&id.rule)
                    || !is_digest(&id.fingerprint)
                    || !unique.insert(id.fingerprint.as_str())
            })
        {
            return Err(INVALID);
        }
        Ok(data)
    }

    pub fn save(
        root: &Path,
        report: &Report,
        clean_files: BTreeSet<String>,
        force: bool,
    ) -> Result<()> {
        if report.stats.incomplete() {
            return Err(Error::new(
                "Refusing to save a baseline from an incomplete scan.",
                "لا يمكن حفظ خط أساس من فحص غير مكتمل.",
            ));
        }
        let data = Self {
            version: 1,
            findings: report.findings.iter().map(|f| f.identity.clone()).collect(),
            clean_files,
        };
        let path = root.join(NAME);
        if !force && path.symlink_metadata().is_ok() {
            return Err(Error::new(
                "Baseline already exists. Review the diff before using --force.",
                "خط الأساس موجود. راجع الفروق قبل استخدام --force.",
            ));
        }
        storage::write_atomic(&path, force, |out| {
            serde_json::to_writer_pretty(out, &data).map_err(|_| WRITE)
        })
    }

    pub fn compare(self, report: &mut Report) -> Result<()> {
        let mut previous: BTreeMap<_, _> = self
            .findings
            .into_iter()
            .map(|id| (id.fingerprint.clone(), id))
            .collect();
        for current in &mut report.findings {
            current.state = match previous.remove(&current.identity.fingerprint) {
                Some(id) if id.rule != current.identity.rule => return Err(INVALID),
                Some(_) => State::Existing,
                None => State::New,
            };
        }
        report.compared = true;
        // Unobserved does not imply resolved when the scan was truncated.
        if !report.stats.incomplete() {
            report.resolved = previous.into_values().collect();
        }
        Ok(())
    }
}
