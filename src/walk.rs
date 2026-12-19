//! Single directory iterator with a bounded stack of nested .gitignore matchers.
//! Files are opened before dispatch so a queued path cannot later turn into a link.
use std::path::Path;

use cap_fs_ext::DirExt;
use cap_std::fs::{Dir, File};
use ignore::gitignore::{Gitignore, GitignoreBuilder};

use crate::baseline;
use crate::config::Config;
use crate::error::{Error, LIMIT, READ, Result};
use crate::storage;

const IGNORE: Error = Error::new(
    "Unsafe, oversized or invalid .gitignore. Review the file or pass --no-ignore.",
    "ملف .gitignore غير آمن أو كبير جدًا أو غير صالح. راجعه أو استخدم --no-ignore.",
);

pub struct Input {
    pub path: String,
    pub file: Option<File>,
    pub size: u64,
}

pub struct Walker<'a> {
    pub config: &'a Config,
    pub excluded: &'a Gitignore,
    pub no_ignore: bool,
    pub links: usize,
    pub skipped: usize,
    entries: usize,
    files: usize,
    ignore_stack: Vec<Gitignore>,
}

impl<'a> Walker<'a> {
    pub fn new(config: &'a Config, excluded: &'a Gitignore, no_ignore: bool) -> Self {
        Self {
            config,
            excluded,
            no_ignore,
            links: 0,
            skipped: 0,
            entries: 0,
            files: 0,
            ignore_stack: Vec::new(),
        }
    }

    fn push_ignore(&mut self, dir: &Dir, relative: &str) -> Result<bool> {
        if self.no_ignore {
            return Ok(false);
        }
        let Some(text) = storage::read_optional(dir, ".gitignore", 64 * 1024, IGNORE)? else {
            return Ok(false);
        };
        let mut builder = GitignoreBuilder::new(relative);
        for (index, line) in text.lines().enumerate() {
            if index >= 2048 || line.len() > 1024 {
                return Err(IGNORE);
            }
            builder.add_line(None, line).map_err(|_| IGNORE)?;
        }
        self.ignore_stack.push(builder.build().map_err(|_| IGNORE)?);
        Ok(true)
    }

    fn ignored(&self, path: &str, is_dir: bool) -> bool {
        if path.eq_ignore_ascii_case(baseline::NAME)
            || self.excluded.matched(path, is_dir).is_ignore()
        {
            return true;
        }
        for rules in self.ignore_stack.iter().rev() {
            let matched = rules.matched(path, is_dir);
            if !matched.is_none() {
                return matched.is_ignore();
            }
        }
        false
    }

    pub fn visit(
        &mut self,
        dir: &Dir,
        relative: &str,
        depth: usize,
        emit: &mut impl FnMut(Input) -> Result<()>,
    ) -> Result<()> {
        if depth > 64 {
            return Err(LIMIT);
        }
        let pushed = self.push_ignore(dir, relative)?;
        for entry in dir.entries().map_err(|_| READ)? {
            self.entries += 1;
            if self.entries > self.config.max_files.saturating_mul(4).max(4096) {
                return Err(LIMIT);
            }
            let entry = entry.map_err(|_| READ)?;
            let name = entry.file_name();
            let name = name.to_str().ok_or(READ)?;
            if name.eq_ignore_ascii_case(".git") {
                continue;
            }
            let path = if relative.is_empty() {
                name.to_owned()
            } else {
                format!("{relative}/{name}")
            };
            if path.len() > 4096 {
                return Err(LIMIT);
            }
            let meta = dir.symlink_metadata(name).map_err(|_| READ)?;
            if storage::linked(&meta) || !(meta.is_dir() || meta.is_file()) {
                self.links += 1;
            } else if self.ignored(&path, meta.is_dir()) {
                self.skipped += 1;
            } else if meta.is_dir() {
                let child = dir.open_dir_nofollow(name).map_err(|_| READ)?;
                self.visit(&child, &path, depth + 1, emit)?;
            } else {
                self.files += 1;
                if self.files > self.config.max_files {
                    return Err(LIMIT);
                }
                let file = if meta.len() > self.config.max_file_bytes {
                    None
                } else {
                    Some(storage::open(dir, Path::new(name))?)
                };
                emit(Input {
                    path,
                    file,
                    size: meta.len(),
                })?;
            }
        }
        if pushed {
            self.ignore_stack.pop();
        }
        Ok(())
    }
}
