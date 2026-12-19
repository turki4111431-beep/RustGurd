//! Bounded local scanning. Git supplies the same line reader with blob data.
use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead, BufReader, Read, Seek};
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};

use ignore::gitignore::Gitignore;
use rayon::prelude::*;
use sha2::{Digest, Sha256};

use crate::baseline::{MAX_CACHE, NAME};
use crate::config::Config;
use crate::error::{LIMIT, READ, Result};
use crate::git;
use crate::model::{Diagnostic, Finding, Problem, Report, Stats, digest_hex};
use crate::rules::{Hit, Rules};
use crate::storage;
use crate::walk::{Input, Walker};

#[derive(Clone, Copy, Default)]
pub enum Cache<'a> {
    #[default]
    Off,
    Record,
    Reuse(&'a BTreeSet<String>),
}

#[derive(Default)]
pub struct ScanResult {
    pub report: Report,
    pub clean_files: BTreeSet<String>,
}

pub struct Scanner<'a> {
    config: &'a Config,
    rules: Rules,
    excluded: Gitignore,
    policy: Sha256,
}

impl<'a> Scanner<'a> {
    pub fn new(config: &'a Config) -> Result<Self> {
        config.validate()?;
        let mut policy = Sha256::new();
        policy.update(concat!("RustGuard:clean:v2:", env!("CARGO_PKG_VERSION")));
        policy.update(serde_json::to_vec(config).map_err(|_| READ)?);
        Ok(Self {
            config,
            rules: Rules::new(config)?,
            excluded: config.exclusions()?,
            policy,
        })
    }

    pub fn local(
        &self,
        root: &Path,
        no_ignore: bool,
        cache: Cache<'_>,
        mut progress: impl FnMut(usize),
    ) -> Result<ScanResult> {
        let dir = storage::root_dir(root)?;
        let mut walker = Walker::new(self.config, &self.excluded, no_ignore);
        let workers = self
            .config
            .threads
            .min(std::thread::available_parallelism().map_or(1, usize::from));
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(workers)
            .build()
            .map_err(|_| LIMIT)?;
        let mut all = Accumulator::default();
        let budget = AtomicUsize::new(0);
        let mut bytes = 0;
        let batch_size = workers * 8;
        let mut batch = Vec::with_capacity(batch_size);
        let mut flush = |items: &mut Vec<Input>| -> Result<()> {
            let results: Result<Vec<_>> = pool.install(|| {
                items
                    .par_iter_mut()
                    .map(|item| self.file(item, cache, &budget))
                    .collect()
            });
            for result in results? {
                all.merge(result);
            }
            items.clear();
            progress(all.scan.report.stats.files);
            Ok(())
        };
        walker.visit(&dir, "", 0, &mut |input| {
            if input.file.is_some() {
                bytes += input.size;
                if bytes > self.config.max_total_bytes {
                    return Err(LIMIT);
                }
            }
            batch.push(input);
            if batch.len() == batch_size {
                flush(&mut batch)?;
            }
            Ok(())
        })?;
        if !batch.is_empty() {
            flush(&mut batch)?;
        }
        all.scan.report.stats.links = walker.links;
        all.scan.report.stats.excluded = walker.skipped;
        Ok(all.finish())
    }

    pub fn git(
        &self,
        root: &Path,
        mode: git::Mode,
        mut progress: impl FnMut(usize),
    ) -> Result<ScanResult> {
        let mut all = Accumulator::default();
        let budget = AtomicUsize::new(0);
        let skipped = std::cell::Cell::new(0);
        git::scan(
            root,
            mode,
            self.config.max_commits,
            self.config.max_files,
            self.config.max_file_bytes,
            self.config.max_total_bytes,
            |path| {
                let include = !path.eq_ignore_ascii_case(NAME)
                    && !self
                        .excluded
                        .matched_path_or_any_parents(path, false)
                        .is_ignore();
                if !include {
                    skipped.set(skipped.get() + 1);
                }
                include
            },
            |path, commit, reader| {
                let mut file = FileScan::new(self, path, commit, &budget)?;
                if let Some(reader) = reader {
                    file.text(reader, None)?;
                } else {
                    file.oversized();
                }
                all.merge(file.finish()?);
                progress(all.scan.report.stats.files);
                Ok(())
            },
        )?;
        all.scan.report.stats.excluded = skipped.get();
        Ok(all.finish())
    }

    fn file(
        &self,
        input: &mut Input,
        cache: Cache<'_>,
        budget: &AtomicUsize,
    ) -> Result<FileResult> {
        let mut scan = FileScan::new(self, &input.path, None, budget)?;
        let Some(file) = &mut input.file else {
            scan.oversized();
            return scan.finish();
        };
        let mut hash = None;
        if !matches!(cache, Cache::Off) {
            let mut key = self.policy.clone();
            key.update((input.path.len() as u64).to_be_bytes());
            key.update(&input.path);
            match cache {
                Cache::Record => hash = Some(key),
                Cache::Reuse(clean) if !clean.is_empty() => {
                    // Never trust mtime or size alone. Rewind only on cache miss.
                    let mut buf = [0u8; 16384];
                    let mut remaining = input.size;
                    loop {
                        let n = file.read(&mut buf).map_err(|_| READ)?;
                        if n == 0 {
                            break;
                        }
                        remaining = remaining.checked_sub(n as u64).ok_or(READ)?;
                        key.update(&buf[..n]);
                    }
                    if remaining != 0 {
                        return Err(READ);
                    }
                    if clean.contains(&digest_hex(key)) {
                        scan.result.stats.reused = 1;
                        return scan.finish();
                    }
                    file.rewind().map_err(|_| READ)?;
                }
                _ => {}
            }
        }
        let mut bounded = file.take(input.size + 1);
        scan.text(&mut bounded, hash.as_mut())?;
        let mut result = scan.finish()?;
        if result.stats.binary == 0 {
            if bounded.limit() != 1 {
                return Err(READ);
            }
            if result.ids.is_empty() && !result.stats.incomplete() && result.stats.suppressed == 0 {
                result.clean = hash.map(digest_hex);
            }
        }
        Ok(result)
    }
}

#[derive(Default)]
struct FileResult {
    stats: Stats,
    ids: BTreeMap<String, Finding>,
    clean: Option<String>,
}

#[derive(Default)]
struct Accumulator {
    seen: BTreeSet<String>,
    scan: ScanResult,
}

impl Accumulator {
    fn merge(&mut self, file: FileResult) {
        let stats = &mut self.scan.report.stats;
        stats.files += 1;
        stats.binary += file.stats.binary;
        stats.reused += file.stats.reused;
        stats.suppressed += file.stats.suppressed;
        stats.oversized += file.stats.oversized;
        stats.long_lines += file.stats.long_lines;
        stats.invalid_utf8 += file.stats.invalid_utf8;
        if stats.diagnostics.len() < 12 {
            stats.diagnostics.extend(file.stats.diagnostics);
        }
        for (key, finding) in file.ids {
            if self.seen.insert(key) {
                self.scan.report.findings.push(finding);
            }
        }
        if let Some(clean) = file.clean
            && self.scan.clean_files.len() < MAX_CACHE
        {
            self.scan.clean_files.insert(clean);
        }
    }

    fn finish(mut self) -> ScanResult {
        self.scan.report.findings.sort_unstable_by(|a, b| {
            a.path
                .cmp(&b.path)
                .then(a.line.cmp(&b.line))
                .then(a.identity.fingerprint.cmp(&b.identity.fingerprint))
        });
        self.scan
    }
}

struct KeyBlock {
    line: usize,
    hash: Sha256,
    hit: Hit<'static>,
}

struct FileScan<'a> {
    scanner: &'a Scanner<'a>,
    path: &'a str,
    commit: Option<&'a str>,
    budget: &'a AtomicUsize,
    mask_path: bool,
    exhausted: bool,
    block: Option<KeyBlock>,
    result: FileResult,
}

impl<'a> FileScan<'a> {
    fn new(
        scanner: &'a Scanner<'a>,
        path: &'a str,
        commit: Option<&'a str>,
        budget: &'a AtomicUsize,
    ) -> Result<Self> {
        let mut mask_path = path.chars().any(|c| c.is_control() ||
            matches!(c, '\u{061c}' | '\u{200e}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'));
        scanner.rules.line(path, |_| mask_path = true)?;
        let mut file = Self {
            scanner,
            path,
            commit,
            budget,
            mask_path,
            exhausted: false,
            block: None,
            result: FileResult::default(),
        };
        scanner.rules.path(path, |hit| file.record(hit, 1));
        Ok(file)
    }

    fn record(&mut self, hit: Hit<'_>, line: usize) {
        if self.exhausted {
            return;
        }
        if !hit.value.is_empty() && self.path.contains(hit.value) {
            self.mask_path = true;
        }
        let finding = Finding::new(
            hit.id,
            hit.severity,
            self.path,
            line,
            self.commit,
            hit.value,
            hit.why.map(String::from),
            hit.fix.map(String::from),
        );
        let key = &finding.identity.fingerprint;
        if self.scanner.config.suppress.contains(key) {
            self.result.stats.suppressed += 1;
        } else if !self.result.ids.contains_key(key) {
            if self.budget.fetch_add(1, Ordering::Relaxed) >= self.scanner.config.max_findings {
                self.exhausted = true;
            } else {
                self.result.ids.insert(key.clone(), finding);
            }
        }
    }

    // Keep only one example per file and bound the summary across files.
    fn diagnose(&mut self, problem: Problem, line: Option<usize>) {
        if self.result.stats.diagnostics.is_empty() {
            self.result.stats.diagnostics.push(Diagnostic {
                path: self.path.into(),
                line,
                commit: self.commit.map(str::to_owned),
                problem,
            });
        }
    }

    fn oversized(&mut self) {
        self.result.stats.oversized += 1;
        self.diagnose(Problem::FileTooLarge, None);
    }

    fn close_key(&mut self) {
        if let Some(block) = self.block.take() {
            self.record(
                Hit {
                    value: &digest_hex(block.hash),
                    ..block.hit
                },
                block.line,
            );
        }
    }

    fn line(&mut self, line: &str, number: usize) -> Result<()> {
        self.scanner.rules.line(line, |hit| {
            if hit.id == "private-key" {
                self.close_key();
                self.block = Some(KeyBlock {
                    line: number,
                    hash: Sha256::new(),
                    hit: Hit {
                        id: "private-key",
                        value: "",
                        severity: hit.severity,
                        why: hit.why,
                        fix: hit.fix,
                    },
                });
            } else {
                self.record(hit, number);
            }
        })?;
        if let Some(block) = self.block.as_mut() {
            block.hash.update(line);
            block.hash.update(b"\n");
            if line.contains("-----END ") && line.contains("PRIVATE KEY") {
                self.close_key();
            }
        }
        if self.exhausted {
            return Err(LIMIT);
        }
        Ok(())
    }

    fn text(&mut self, reader: &mut dyn Read, mut hash: Option<&mut Sha256>) -> Result<()> {
        let mut src = BufReader::with_capacity(8192, reader);
        if src.fill_buf().map_err(|_| READ)?.contains(&0) {
            self.result.stats.binary += 1;
            return Ok(());
        }
        let limit = self.scanner.config.max_line_bytes;
        let mut bytes = Vec::with_capacity(256);
        let mut number = 0;
        loop {
            bytes.clear();
            let n = (&mut src)
                .take(limit as u64 + 2)
                .read_until(b'\n', &mut bytes)
                .map_err(|_| READ)?;
            if n == 0 {
                break;
            }
            number += 1;
            if let Some(digest) = &mut hash {
                digest.update(&bytes);
            }
            let newline = bytes.last() == Some(&b'\n');
            if newline {
                bytes.pop();
            }
            if bytes.last() == Some(&b'\r') {
                bytes.pop();
            }
            if bytes.len() > limit {
                self.result.stats.long_lines += 1;
                self.diagnose(Problem::LineTooLong, Some(number));
                if !newline {
                    src.skip_until(b'\n').map_err(|_| READ)?;
                }
                continue;
            }
            let text = String::from_utf8_lossy(&bytes);
            if matches!(text, std::borrow::Cow::Owned(_)) || bytes.contains(&0) {
                self.result.stats.invalid_utf8 += 1;
                self.diagnose(Problem::InvalidText, Some(number));
            }
            self.line(&text, number)?;
        }
        self.close_key();
        Ok(())
    }

    fn finish(mut self) -> Result<FileResult> {
        if self.exhausted {
            return Err(LIMIT);
        }
        if self.mask_path {
            for diagnostic in &mut self.result.stats.diagnostics {
                diagnostic.path = "[redacted-path]".into();
            }
            for f in self.result.ids.values_mut() {
                f.path = "[redacted-path]".into();
            }
        }
        Ok(self.result)
    }
}
