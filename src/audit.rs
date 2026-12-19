//! Offline RustSec matching. No Cargo invocation, network client or Git checkout.

use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};

use cap_fs_ext::DirExt;
use cap_std::fs::Dir;
use rustsec::{
    Advisory, Collection, SourceId, Version, advisory::Severity as Cvss, database::Query,
    osv::ranges_for_advisory,
};
use serde::Deserialize;

use crate::{
    error::{Error, Result},
    model::{Finding, Severity},
    storage::{linked, read_optional, root_dir},
};

const LOCK_BYTES: u64 = 4 * 1024 * 1024;
const ADVISORY_BYTES: u64 = 256 * 1024;
const DATABASE_BYTES: u64 = 64 * 1024 * 1024;
const MAX_ENTRIES: usize = 50_000;
const MAX_PACKAGES: usize = 20_000;
const MAX_FINDINGS: usize = 10_000;
const MAX_COMPARISONS: usize = 250_000;

const LOCK_ERROR: Error = Error::new(
    "Expected a readable, regular Cargo.lock (v3 or v4, up to 4 MiB) with valid packages at the project root.",
    "يلزم ملف Cargo.lock عادي ومقروء في جذر المشروع، بالإصدار 3 أو 4 وبحجم لا يتجاوز 4 ميبي بايت، ويحتوي على حزم صالحة.",
);

const DB_ERROR: Error = Error::new(
    "Cannot load the RustSec database. Check --db, its crates directory, file limits and advisory format.",
    "تعذّر تحميل قاعدة RustSec. تحقّق من المسار المحدد في --db ومجلد crates وحدود الملفات وتنسيق النشرات.",
);

fn subdir(dir: &Dir, name: &str) -> Result<Dir> {
    let meta = dir.symlink_metadata(name).map_err(|_| DB_ERROR)?;
    if !meta.is_dir() || linked(&meta) {
        return Err(DB_ERROR);
    }
    dir.open_dir_nofollow(name).map_err(|_| DB_ERROR)
}

fn entry_name(entry: std::io::Result<cap_std::fs::DirEntry>, left: &mut usize) -> Result<String> {
    *left = left.checked_sub(1).ok_or(DB_ERROR)?;
    entry
        .map_err(|_| DB_ERROR)?
        .file_name()
        .into_string()
        .map_err(|_| DB_ERROR)
}

// Match package identities directly. Resolving dependency edges can multiply
// a single very long URL across every reference to the same package.
#[derive(Deserialize)]
struct Lock {
    version: u32,
    package: Vec<LockedPackage>,
}

#[derive(Deserialize)]
struct LockedPackage {
    name: toml::Spanned<String>,
    version: Version,
    source: Option<SourceId>,
    checksum: Option<String>,
}

type Packages = BTreeMap<String, BTreeMap<Version, usize>>;

fn valid_crate(name: &str) -> bool {
    (1..=64).contains(&name.len())
        && name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
}

fn packages(text: &str) -> Result<Packages> {
    let lock: Lock = toml::from_str(text).map_err(|_| LOCK_ERROR)?;
    if !matches!(lock.version, 3 | 4) || !(1..=MAX_PACKAGES).contains(&lock.package.len()) {
        return Err(LOCK_ERROR);
    }
    let mut result = Packages::new();
    let mut line = 1;
    let mut previous = 0;
    for package in lock.package {
        let name = package.name.get_ref();
        if name.is_empty()
            || name.chars().any(char::is_whitespace)
            || package
                .checksum
                .as_ref()
                .is_some_and(|s| s.len() != 64 || !s.bytes().all(|b| b.is_ascii_hexdigit()))
        {
            return Err(LOCK_ERROR);
        }
        if !package.source.is_some_and(|s| s.is_default_registry()) {
            continue;
        }
        if !valid_crate(name) {
            return Err(LOCK_ERROR);
        }
        let offset = package.name.span().start;
        let segment = text.get(previous..offset).ok_or(LOCK_ERROR)?;
        line += segment.bytes().filter(|&b| b == b'\n').count();
        previous = offset;
        result
            .entry(package.name.into_inner())
            .or_default()
            .entry(package.version)
            .or_insert(line);
    }
    Ok(result)
}

fn parse_advisory(text: &str, package: &str, filename: &str) -> Result<Advisory> {
    // Check the prefix before the parser takes a byte slice of an invalid header.
    if !text.starts_with("```toml") {
        return Err(DB_ERROR);
    }
    let mut advisory: Advisory = text.parse().map_err(|_| DB_ERROR)?;
    let id = advisory.id();
    if !id.is_rustsec()
        || advisory.metadata.package.as_str() != package
        || advisory
            .metadata
            .collection
            .is_some_and(|c| c != Collection::Crates)
        || !(filename == format!("{id}.md")
            || (id.is_placeholder() && Advisory::is_draft(Path::new(filename))))
    {
        return Err(DB_ERROR);
    }
    advisory.metadata.collection = Some(Collection::Crates);
    Ok(advisory)
}

fn finding(advisory: &Advisory, version: &Version, line: usize) -> Finding {
    let severity = match advisory.severity() {
        Some(Cvss::Critical) => Severity::Critical,
        Some(Cvss::High) | None => Severity::High,
        Some(Cvss::Medium) => Severity::Medium,
        Some(Cvss::Low | Cvss::None) => Severity::Low,
    };
    let id = advisory.id().as_str();
    let name = advisory.metadata.package.as_str();
    // Never echo registry URLs, arbitrary build metadata or prerelease strings.
    let base = format!("{}.{}.{}", version.major, version.minor, version.patch);
    let shown = if version.pre.is_empty() {
        base
    } else {
        format!("{base}-…")
    };
    let ranges = advisory.versions.patched();
    let fix = if ranges.is_empty() {
        [
            format!(
                "No patch is listed. Review crates/{name}/{id}.md and replace or remove this dependency."
            ),
            format!("لا يوجد إصلاح مدرج. راجع crates/{name}/{id}.md واستبدل هذه التبعية أو أزلها."),
        ]
    } else if ranges.len() > 8
        || ranges.iter().any(|range| {
            range.comparators.len() > 2 || range.comparators.iter().any(|cmp| !cmp.pre.is_empty())
        })
    {
        [
            format!("Choose a patched release from crates/{name}/{id}.md and refresh Cargo.lock."),
            format!("اختر إصدارًا مُصحّحًا من crates/{name}/{id}.md ثم حدّث Cargo.lock."),
        ]
    } else {
        let patched = ranges
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(" | ");
        [
            format!(
                "Upgrade to a patched release ({patched}) and refresh Cargo.lock. See crates/{name}/{id}.md"
            ),
            format!(
                "حدّث الحزمة إلى إصدار مُصحّح ({patched}) ثم حدّث Cargo.lock. راجع crates/{name}/{id}.md"
            ),
        ]
    };
    Finding::new(
        id,
        severity,
        "Cargo.lock",
        line,
        None,
        &format!("{name}@{version}"),
        [
            format!("Cargo.lock pins {name} {shown}, a version affected by {id}."),
            format!("يثبّت Cargo.lock الحزمة {name} بالإصدار {shown} المتأثر بالثغرة {id}."),
        ],
        fix,
    )
}

/// Check the workspace lockfile against a trusted, local RustSec snapshot.
pub fn audit(root: &Path, db: &Path) -> Result<Vec<Finding>> {
    let project = root_dir(root).map_err(|_| LOCK_ERROR)?;
    let locked = packages(
        &read_optional(&project, "Cargo.lock", LOCK_BYTES, LOCK_ERROR)?.ok_or(LOCK_ERROR)?,
    )?;
    let database = root_dir(db).map_err(|_| DB_ERROR)?;
    let crates = subdir(&database, "crates")?;
    let mut bytes_left = DATABASE_BYTES;
    let mut entries_left = MAX_ENTRIES;
    let mut comparisons_left = MAX_COMPARISONS;
    let mut ids = BTreeSet::new();
    let mut findings = Vec::new();
    let query = Query::crate_scope().package_source(SourceId::default());
    // Only filesystem entries from the trusted DB become paths. Never join an
    // untrusted Cargo.lock package name onto the database path.
    for entry in crates.entries().map_err(|_| DB_ERROR)? {
        let name = entry_name(entry, &mut entries_left)?;
        if name.starts_with('.') {
            continue;
        }
        if !valid_crate(&name) {
            return Err(DB_ERROR);
        }
        let dir = subdir(&crates, &name)?;
        for file in dir.entries().map_err(|_| DB_ERROR)? {
            let filename = entry_name(file, &mut entries_left)?;
            if filename.starts_with('.') {
                continue;
            }
            let text = read_optional(&dir, &filename, ADVISORY_BYTES.min(bytes_left), DB_ERROR)?
                .ok_or(DB_ERROR)?;
            bytes_left -= text.len() as u64;
            let advisory = parse_advisory(&text, &name, &filename)?;
            if advisory.id().is_placeholder() {
                continue;
            }
            if !ids.insert(advisory.id().clone()) {
                return Err(DB_ERROR);
            }
            if !query.matches(&advisory) {
                continue;
            }
            let Some(versions) = locked.get(&name) else {
                continue;
            };
            let ranges = ranges_for_advisory(&advisory.versions);
            comparisons_left = comparisons_left
                .checked_sub(versions.len().saturating_mul(ranges.len().max(1)))
                .ok_or(crate::error::LIMIT)?;
            for (version, &line) in versions {
                if ranges.iter().any(|range| range.affects(version)) {
                    if findings.len() >= MAX_FINDINGS {
                        return Err(crate::error::LIMIT);
                    }
                    findings.push(finding(&advisory, version, line));
                }
            }
        }
    }
    if ids.is_empty() {
        return Err(DB_ERROR);
    }
    findings.sort_unstable_by(|a, b| (a.line, &a.identity.rule).cmp(&(b.line, &b.identity.rule)));
    Ok(findings)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, path::PathBuf};
    use tempfile::{TempDir, tempdir};

    const PACKAGE: &str = r#"[[package]]
name = "rustguard-example"
version = "1.2.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
"#;
    const ADVISORY: &str = r#"```toml
id = "RUSTSEC-2003-9999"
package = "rustguard-example"
date = "2003-03-03"

[versions]
patched = [">= 1.3.0"]
unaffected = ["< 1.0.0"]
```

# Synthetic advisory

A synthetic issue for use in offline tests.
"#;

    struct Fixture {
        temp: TempDir,
        db: PathBuf,
        lock: PathBuf,
        advisory: PathBuf,
    }

    impl Fixture {
        fn new() -> Self {
            let temp = tempdir().unwrap();
            let db = temp.path().join("db");
            let lock = temp.path().join("Cargo.lock");
            let advisory = db.join("crates/rustguard-example/RUSTSEC-2003-9999.md");
            fs::create_dir_all(advisory.parent().unwrap()).unwrap();
            fs::write(&advisory, ADVISORY).unwrap();
            fs::write(&lock, format!("version = 4\n{PACKAGE}")).unwrap();
            Self {
                temp,
                db,
                lock,
                advisory,
            }
        }

        fn check(&self) -> Result<Vec<Finding>> {
            audit(self.temp.path(), &self.db)
        }
    }

    #[test]
    fn matches_versions_once_at_the_name_line_including_sparse_registry() {
        let f = Fixture::new();
        let patched = PACKAGE.replace("1.2.0", "1.3.0");
        let unaffected = PACKAGE.replace("1.2.0", "0.9.0");
        let sparse = PACKAGE.replace("1.2.0", "1.1.0").replace(
            "registry+https://github.com/rust-lang/crates.io-index",
            "sparse+https://index.crates.io/",
        );
        fs::write(
            &f.lock,
            format!("version = 3\n{PACKAGE}{PACKAGE}{sparse}{patched}{unaffected}"),
        )
        .unwrap();
        let hits = f.check().unwrap();
        assert_eq!(hits.len(), 2);
        assert_eq!((hits[0].line, hits[1].line), (3, 11));
        assert_eq!(hits[0].path, "Cargo.lock");
        assert_eq!(hits[0].identity.rule, "RUSTSEC-2003-9999");
        assert_eq!(hits[0].identity.severity, Severity::High);
        assert_ne!(hits[0].identity.fingerprint, hits[1].identity.fingerprint);
        assert!(hits[0].why[0].contains("rustguard-example 1.2.0"));
        assert!(hits[0].fix[0].contains("1.3.0"));
        assert!(hits[0].fix[1].contains("حدّث"));
    }

    #[test]
    fn respects_cvss_and_reports_no_available_patch() {
        let f = Fixture::new();
        let data = ADVISORY
            .replace("toml\n", "toml\n[advisory]\n")
            .replace(
                "[versions]",
                "cvss = \"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H\"\n[versions]",
            )
            .replace("[\">= 1.3.0\"]", "[]");
        fs::write(&f.advisory, data).unwrap();
        let hits = f.check().unwrap();
        assert_eq!(hits[0].identity.severity, Severity::Critical);
        assert!(hits[0].fix[0].contains("No patch"));
    }

    #[test]
    fn ignores_non_registry_packages_and_informational_or_withdrawn_advisories() {
        let f = Fixture::new();
        for field in [
            "withdrawn = \"2003-03-04\"",
            "informational = \"unmaintained\"",
        ] {
            fs::write(
                &f.advisory,
                ADVISORY.replace("[versions]", &format!("{field}\n[versions]")),
            )
            .unwrap();
            assert!(f.check().unwrap().is_empty());
        }
        fs::write(&f.advisory, ADVISORY).unwrap();
        let local = PACKAGE.split_once("source").unwrap().0;
        let private = PACKAGE.replace(
            "github.com/rust-lang/crates.io-index",
            "example.invalid/private",
        );
        let git = private.replace("registry+", "git+");
        fs::write(&f.lock, format!("version = 4\n{local}{private}{git}")).unwrap();
        assert!(f.check().unwrap().is_empty());
    }

    #[test]
    fn keeps_urls_prereleases_build_strings_and_parser_diagnostics_private() {
        let f = Fixture::new();
        let private = PACKAGE.replace(
            "github.com/rust-lang/crates.io-index",
            "user:canary@example.invalid/private",
        );
        let public = PACKAGE.replace("1.2.0", "1.2.0-canary+canary");
        fs::write(&f.lock, format!("version = 4\n{private}{public}")).unwrap();
        let hits = f.check().unwrap();
        assert_eq!(hits.len(), 1);
        assert!(!format!("{hits:?}").contains("canary"));
        for bad in [
            "canary",
            "version = 4",
            "version = 999\n[[package]]",
            "[[package]]\nname='canary'",
        ] {
            fs::write(&f.lock, bad).unwrap();
            assert!(!format!("{:?}", f.check().unwrap_err()).contains("canary"));
        }
    }

    #[test]
    fn refuses_missing_packages_invalid_checksums_and_traversal() {
        for invalid in [
            PACKAGE.replace("rustguard-example", "../canary"),
            PACKAGE.replace("1.2.0", "nonsense"),
            format!("{PACKAGE}checksum = \"{}\"\n", "a界".repeat(16)),
            String::from("package = []"),
        ] {
            assert!(packages(&format!("version = 4\n{invalid}")).is_err());
        }
        assert!(packages(PACKAGE).is_err());
    }

    #[test]
    fn fails_closed_for_empty_corrupt_misplaced_or_oversized_data() {
        let f = Fixture::new();
        fs::remove_file(&f.advisory).unwrap();
        assert!(f.check().is_err());
        for invalid in [
            "界".repeat(32),
            ADVISORY.replace("rustguard-example", "wrong"),
            ADVISORY.replace("9999", "9998"),
            ADVISORY.replace(">= 1.3.0", "bad semver"),
            "x".repeat(ADVISORY_BYTES as usize + 1),
        ] {
            fs::write(&f.advisory, invalid).unwrap();
            assert!(f.check().is_err());
        }
        fs::write(&f.advisory, ADVISORY).unwrap();
        fs::File::create(&f.lock)
            .unwrap()
            .set_len(LOCK_BYTES + 1)
            .unwrap();
        assert!(f.check().is_err());
    }

    #[cfg(unix)]
    #[test]
    fn does_not_read_linked_lockfiles_advisories_or_package_directories() {
        use std::os::unix::fs::symlink;
        let f = Fixture::new();
        for path in [
            f.lock.as_path(),
            f.advisory.as_path(),
            f.advisory.parent().unwrap(),
        ] {
            let moved = f.temp.path().join("moved");
            fs::rename(path, &moved).unwrap();
            symlink(&moved, path).unwrap();
            assert!(f.check().is_err());
            fs::remove_file(path).unwrap();
            fs::rename(&moved, path).unwrap();
        }
    }
}
