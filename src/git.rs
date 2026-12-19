//! Read immutable Git blobs. A path from Git is only ever used as a label.

use std::env;
use std::fs::{self, Metadata};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdout, Command, Stdio};

use cap_fs_ext::{DirExt, FollowSymlinks, OpenOptionsFollowExt};
use cap_std::fs::{Dir, OpenOptions};

use crate::error::{Error, Result};
use crate::storage;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Staged,
    History,
}

fn git_error() -> Error {
    Error::new(
        "Git failed. Check Git 2.45+, repository integrity and local object availability.",
        "تعذر تشغيل Git. تحقق من توفر Git 2.45 أو أحدث وسلامة المستودع ووجود الكائنات محليًا.",
    )
}

fn repo_error() -> Error {
    Error::new(
        "Use the root of a local working tree with a regular .git directory and index.",
        "استخدم جذر مستودع محلي يحتوي على مجلد ‎.git وفهرس عاديين.",
    )
}

fn hook_error() -> Error {
    Error::new(
        "Cannot manage the hook. Check permissions, custom hook paths and existing hooks.",
        "تعذرت إدارة خطاف Git. تحقق من الأذونات ومسارات الخطافات المخصصة والخطافات الموجودة.",
    )
}

// Do not search relative PATH entries or run an executable inside the scan root.
fn executable(root: &Path) -> Result<PathBuf> {
    let name = if cfg!(windows) { "git.exe" } else { "git" };
    let cwd = fs::canonicalize(".").map_err(|_| git_error())?;
    let outside = |p: &PathBuf| !p.starts_with(root) && !p.starts_with(&cwd);
    env::split_paths(&env::var_os("PATH").ok_or_else(git_error)?)
        .filter(|p| p.is_absolute())
        .filter_map(|dir| dir.canonicalize().ok())
        .filter(outside)
        .filter_map(|dir| dir.join(name).canonicalize().ok())
        .find(|path| outside(path) && path.is_file())
        .ok_or_else(git_error)
}

pub fn available() -> bool {
    available_at(Path::new("."))
}

pub fn available_at(root: &Path) -> bool {
    let Ok(root) = root.canonicalize() else {
        return false;
    };
    executable(&root).is_ok_and(|git| {
        command(&git, &root, false)
            .arg("--version")
            .status()
            .is_ok_and(|status| status.success())
    })
}

// Only the hooksPath check needs to see the user's system/global settings.
fn command(git: &Path, root: &Path, check_hooks: bool) -> Command {
    let mut cmd = Command::new(git);
    for (key, _) in env::vars_os() {
        let name = key.to_string_lossy().to_ascii_uppercase();
        if name.starts_with("GIT_")
            && !(check_hooks
                && matches!(
                    name.as_str(),
                    "GIT_CONFIG_GLOBAL" | "GIT_CONFIG_SYSTEM" | "GIT_CONFIG_NOSYSTEM"
                ))
        {
            cmd.env_remove(key);
        }
    }
    if !check_hooks {
        cmd.env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(["-c", "core.hooksPath=/dev/null"]);
    }
    cmd.current_dir(root)
        .env("GIT_ALLOW_PROTOCOL", "")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_ATTR_NOSYSTEM", "1")
        .args([
            "--no-pager",
            "--no-replace-objects",
            "--no-optional-locks",
            "--no-lazy-fetch",
            "-c",
            "core.fsmonitor=false",
            "-c",
            "core.attributesFile=/dev/null",
            "-c",
            "core.deltaBaseCacheLimit=16m",
            "-c",
            "diff.orderFile=/dev/null",
            "-c",
            "diff.autoRefreshIndex=false",
            "-c",
            "submodule.recurse=false",
            "-c",
            "log.showSignature=false",
            "-c",
            "maintenance.auto=false",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    cmd
}

fn linked(metadata: &Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        // Windows junctions and other reparse points can redirect writes.
        metadata.file_attributes() & 0x400 != 0
    }
    #[cfg(not(windows))]
    metadata.file_type().is_symlink()
}

fn inspect(path: &Path) -> Result<Option<Metadata>> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if !linked(&metadata) => Ok(Some(metadata)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        _ => Err(repo_error()),
    }
}

struct Repository {
    root: PathBuf,
    git: PathBuf,
    shallow: bool,
}

impl Repository {
    fn open(path: &Path) -> Result<Self> {
        if !inspect(path)?.is_some_and(|m| m.is_dir()) {
            return Err(repo_error());
        }
        let root = path.canonicalize().map_err(|_| repo_error())?;
        let git = executable(&root)?;
        let dir = root.join(".git");
        for entry in [dir.clone(), dir.join("objects"), dir.join("refs")] {
            if !inspect(&entry)?.is_some_and(|m| m.is_dir()) {
                return Err(repo_error());
            }
        }
        if !inspect(&dir.join("HEAD"))?.is_some_and(|m| m.is_file()) {
            return Err(repo_error());
        }
        for entry in ["config", "config.worktree", "index", "shallow"] {
            if inspect(&dir.join(entry))?.is_some_and(|m| !m.is_file()) {
                return Err(repo_error());
            }
        }
        for entry in ["info", "objects/info"] {
            if inspect(&dir.join(entry))?.is_some_and(|m| !m.is_dir()) {
                return Err(repo_error());
            }
        }
        for entry in ["commondir", "info/grafts", "objects/info/alternates"] {
            if inspect(&dir.join(entry))?.is_some() {
                return Err(repo_error());
            }
        }
        let mut probe = Pipe::start(command(&git, &root, false).args([
            "rev-parse",
            "--git-dir",
            "--git-common-dir",
            "--show-prefix",
            "--is-inside-work-tree",
            "--is-shallow-repository",
        ]))?;
        for expected in [".git", ".git", "", "true"] {
            if field(&mut probe.out, b'\n', 32)?.ok_or_else(git_error)? != expected {
                return Err(repo_error());
            }
        }
        let shallow = match field(&mut probe.out, b'\n', 8)?.as_deref() {
            Some("true") => true,
            Some("false") => false,
            _ => return Err(repo_error()),
        };
        probe.finish()?;
        Ok(Self { root, git, shallow })
    }

    fn changes(&self, mode: Mode, max_commits: usize) -> Result<Pipe> {
        let mut cmd = command(&self.git, &self.root, false);
        match mode {
            Mode::Staged => {
                // Git supplies a temporary index to pre-commit during e.g.
                // "git commit --only". Accept it only inside this .git.
                if let Some(index) = env::var_os("GIT_INDEX_FILE") {
                    let index = self.root.join(index);
                    if index.parent().and_then(|p| p.canonicalize().ok())
                        != Some(self.root.join(".git"))
                        || !inspect(&index)?.is_some_and(|m| m.is_file())
                    {
                        return Err(repo_error());
                    }
                    // Git for Windows can silently treat a verbatim Win32
                    // path from canonicalize() as an absent (empty) index.
                    let name = index.file_name().ok_or_else(repo_error)?;
                    cmd.env("GIT_INDEX_FILE", Path::new(".git").join(name));
                }
                cmd.args(["diff", "--cached", "--ita-invisible-in-index"]);
            }
            Mode::History => {
                if self.shallow {
                    return Err(Error::new(
                        "History scan requires a full local clone with a commit at HEAD.",
                        "يتطلب فحص السجل نسخة محلية كاملة تحتوي على التزام عند HEAD.",
                    ));
                }
                cmd.args([
                    "log",
                    "--root",
                    "--format=%H",
                    "--no-notes",
                    "--no-decorate",
                    "--no-show-signature",
                    "--no-mailmap",
                    "--diff-merges=first-parent",
                ])
                .arg(format!("--max-count={}", max_commits.saturating_add(1)));
            }
        }
        // Renames and copies become additions. No similarity search, patch,
        // worktree file reads or user-defined conversion of blob contents.
        cmd.args([
            "--raw",
            "-z",
            "--no-abbrev",
            "--no-color",
            "--no-renames",
            "--no-ext-diff",
            "--no-textconv",
            "--ignore-submodules=dirty",
        ]);
        if mode == Mode::History {
            cmd.arg("HEAD");
        }
        Pipe::start(cmd.arg("--"))
    }
}

// Keep child output bounded, including early returns on a malformed stream.
struct Pipe {
    child: Child,
    out: BufReader<ChildStdout>,
}

impl Pipe {
    fn start(cmd: &mut Command) -> Result<Self> {
        let mut child = cmd
            .stdout(Stdio::piped())
            .spawn()
            .map_err(|_| git_error())?;
        let out = BufReader::new(child.stdout.take().ok_or_else(git_error)?);
        Ok(Self { child, out })
    }

    fn finish(mut self) -> Result<()> {
        self.child.stdin.take();
        if self.out.fill_buf().map_err(|_| git_error())?.is_empty()
            && self.child.wait().is_ok_and(|s| s.success())
        {
            Ok(())
        } else {
            Err(git_error())
        }
    }

    fn request(&mut self, operation: &str, oid: &str) -> Result<u64> {
        let input = self.child.stdin.as_mut().ok_or_else(git_error)?;
        writeln!(input, "{operation} {oid}").map_err(|_| git_error())?;
        let line = field(&mut self.out, b'\n', 96)?.ok_or_else(git_error)?;
        line.strip_prefix(oid)
            .and_then(|s| s.strip_prefix(" blob "))
            .and_then(|n| n.parse().ok())
            .ok_or_else(git_error)
    }
}

impl Drop for Pipe {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn field(input: &mut impl BufRead, separator: u8, limit: u64) -> Result<Option<String>> {
    let mut bytes = Vec::new();
    input
        .take(limit + 1)
        .read_until(separator, &mut bytes)
        .map_err(|_| git_error())?;
    match bytes.pop() {
        None => Ok(None),
        Some(b) if b == separator => String::from_utf8(bytes).map(Some).map_err(|_| git_error()),
        _ => Err(git_error()),
    }
}

fn object_id(s: &str) -> bool {
    matches!(s.len(), 40 | 64) && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn valid_path(name: &str) -> bool {
    !name.contains(['\\', ':'])
        && !name.chars().any(char::is_control)
        && name
            .split('/')
            .all(|part| !matches!(part, "" | "." | "..") && !part.eq_ignore_ascii_case(".git"))
}

// With rename detection off, each raw record has exactly one following path.
fn changed_blob(header: &str) -> Result<Option<&str>> {
    let mut parts = header.strip_prefix(':').ok_or_else(git_error)?.split(' ');
    let (Some(old_mode), Some(mode), Some(old_oid), Some(oid), Some(change), None) = (
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
    ) else {
        return Err(git_error());
    };
    if old_mode.len() != 6
        || !old_mode.bytes().all(|b| matches!(b, b'0'..=b'7'))
        || old_oid.len() != oid.len()
        || !object_id(old_oid)
        || !object_id(oid)
    {
        return Err(git_error());
    }
    match (mode, change) {
        ("000000", "D") | ("120000" | "160000", "A" | "M" | "T") => Ok(None),
        ("100644" | "100755", "A" | "M" | "T") => Ok(Some(oid)),
        _ => Err(git_error()),
    }
}

/// Oversized blobs are visited with no reader so the scanner can check the
/// filename and report where the limit applied. Missing objects, invalid paths and
/// truncated history or file sets are errors, never successful partial scans.
#[allow(
    clippy::too_many_arguments,
    reason = "Keep independent scan limits explicit at the call site"
)]
pub fn scan<F>(
    root: &Path,
    mode: Mode,
    max_commits: usize,
    max_files: usize,
    max_bytes: u64,
    max_total_bytes: u64,
    include: impl Fn(&str) -> bool,
    mut visit: F,
) -> Result<()>
where
    F: FnMut(&str, Option<&str>, Option<&mut dyn Read>) -> Result<()>,
{
    let repo = Repository::open(root)?;
    let mut changes = repo.changes(mode, max_commits)?;
    let mut blobs = Pipe::start(
        command(&repo.git, &repo.root, false)
            .args(["cat-file", "--batch-command"])
            .stdin(Stdio::piped()),
    )?;
    let mut commit = None;
    let mut remaining = max_total_bytes;
    let (mut commits, mut files) = (0, 0);
    while let Some(header) = field(&mut changes.out, 0, 160)? {
        if mode == Mode::History && object_id(&header) {
            commits += 1;
            if commits > max_commits {
                return Err(Error::new(
                    "History exceeds the commit limit. Raise the limit to scan all of HEAD.",
                    "تجاوز السجل حد الالتزامات. ارفع الحد لفحص سجل HEAD بالكامل.",
                ));
            }
            commit = Some(header);
            continue;
        }
        if mode == Mode::History && commit.is_none() {
            return Err(git_error());
        }
        let oid = changed_blob(header.strip_prefix('\n').unwrap_or(&header))?;
        let path = field(&mut changes.out, 0, 4096)?.ok_or_else(git_error)?;
        if !valid_path(&path) {
            return Err(Error::new(
                "Git returned an unsafe or unsupported file name.",
                "أعاد Git اسم ملف غير آمن أو غير مدعوم.",
            ));
        }
        // Count every path record, including exclusions and deleted paths.
        files += 1;
        if files > max_files {
            return Err(Error::new(
                "Git changes exceed the file limit. Raise the limit to finish scanning.",
                "تجاوزت تغييرات Git حد الملفات. ارفع الحد لإكمال الفحص.",
            ));
        }
        let Some(oid) = oid else { continue };
        if !include(&path) {
            continue;
        }
        let size = blobs.request("info", oid)?;
        if size > max_bytes {
            visit(&path, commit.as_deref(), None)?;
            continue;
        }
        remaining = remaining.checked_sub(size).ok_or_else(|| {
            Error::new(
                "Git blobs exceed the total byte limit. Raise the limit to finish scanning.",
                "تجاوز حجم كائنات Git الحد الإجمالي للبايتات. ارفع الحد لإكمال الفحص.",
            )
        })?;
        if blobs.request("contents", oid)? != size {
            return Err(git_error());
        }
        let mut body = (&mut blobs.out).take(size);
        visit(&path, commit.as_deref(), Some(&mut body))?;
        // A visitor may stop at the first binary marker. Drain this blob only.
        io::copy(&mut body, &mut io::sink()).map_err(|_| git_error())?;
        let mut terminator = [0];
        if body.limit() != 0
            || blobs.out.read_exact(&mut terminator).is_err()
            || terminator[0] != b'\n'
        {
            return Err(git_error());
        }
    }
    changes.finish()?;
    blobs.finish()?;
    Ok(())
}

const NAME: &str = "pre-commit";
const HOOK: &str = "#!/bin/sh\n# Managed by RustGuard\nexec rustguard scan --staged\n";

fn hooks(root: &Path, create: bool) -> Result<Option<Dir>> {
    let repo = Repository::open(root)?;
    // Exit 1 means unset. Never interpret a configured path as a write target.
    if command(&repo.git, &repo.root, true)
        .args(["config", "--get", "core.hooksPath"])
        .status()
        .map_err(|_| hook_error())?
        .code()
        != Some(1)
    {
        return Err(hook_error());
    }
    let git = storage::root_dir(&repo.root)?
        .open_dir_nofollow(".git")
        .map_err(|_| hook_error())?;
    match git.symlink_metadata("hooks") {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            if !create {
                return Ok(None);
            }
            git.create_dir("hooks").map_err(|_| hook_error())?;
        }
        Ok(m) if m.is_dir() && !storage::linked(&m) => {}
        _ => return Err(hook_error()),
    }
    git.open_dir_nofollow("hooks")
        .map(Some)
        .map_err(|_| hook_error())
}

fn managed(dir: &Dir) -> Result<bool> {
    match storage::read_optional(dir, NAME, HOOK.len() as u64, hook_error())?.as_deref() {
        Some(HOOK) => Ok(true),
        None => Ok(false),
        _ => Err(hook_error()),
    }
}

pub fn install(root: &Path) -> Result<()> {
    let dir = hooks(root, true)?.ok_or_else(hook_error)?;
    if managed(&dir)? {
        #[cfg(unix)]
        {
            use cap_std::fs::PermissionsExt;
            let meta = dir.symlink_metadata(NAME).map_err(|_| hook_error())?;
            if meta.permissions().mode() & 0o100 == 0 {
                return Err(hook_error());
            }
        }
        return Ok(());
    }
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true).follow(FollowSymlinks::No);
    let mut file = dir
        .open_with(NAME, &opts)
        .map_err(|_| hook_error())?
        .into_std();
    file.write_all(HOOK.as_bytes()).map_err(|_| hook_error())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(0o755))
            .map_err(|_| hook_error())?;
    }
    Ok(())
}

pub fn uninstall(root: &Path) -> Result<()> {
    if let Some(dir) = hooks(root, false)?
        && managed(&dir)?
    {
        dir.remove_file(NAME).map_err(|_| hook_error())?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bad_records_and_unsafe_paths_fail_closed() {
        assert!(field(&mut &b"abcdef\0"[..], 0, 5).is_err());
        assert!(field(&mut &b"abc"[..], 0, 5).is_err());
        assert!(field(&mut &b"\xff\0"[..], 0, 5).is_err());
        assert_eq!(
            field(&mut &b"abc\0"[..], 0, 3).unwrap().as_deref(),
            Some("abc")
        );
        for path in [
            "", "/root", "C:/root", "../a", "a//b", "x/./y", "x\\y", ".Git/a", "x\ny",
        ] {
            assert!(!valid_path(path));
        }
        assert!(valid_path("src/فحص واحد.txt"));
    }

    #[test]
    fn raw_diff_parser_accepts_only_complete_object_ids_and_resolved_changes() {
        for width in [40, 64] {
            let old = "0".repeat(width);
            let id = "b".repeat(width);
            let record = format!(":000000 100755 {old} {id}");
            assert_eq!(
                changed_blob(&format!("{record} A")).unwrap(),
                Some(id.as_str())
            );
            assert!(changed_blob(&format!("{record} U")).is_err());
            assert!(changed_blob(&format!("{record} R100")).is_err());
            assert!(changed_blob(&format!("{record} A extra")).is_err());
            assert!(changed_blob(&format!(":000000 100755 {old} HEAD A")).is_err());
        }
    }
}
