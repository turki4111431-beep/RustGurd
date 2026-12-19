//! Real Git plumbing over tiny, local fixtures. No remote, user templates,
//! global configuration or existing repositories are needed.
use std::fs;
use std::path::Path;
use std::process::Command;

use rustguard::error::Result;
use rustguard::git::{self, Mode};
use tempfile::TempDir;

fn isolated(root: &Path, program: &str) -> Command {
    let mut cmd = Command::new(program);
    for (name, _) in std::env::vars_os() {
        if name
            .to_string_lossy()
            .to_ascii_uppercase()
            .starts_with("GIT_")
        {
            cmd.env_remove(name);
        }
    }
    cmd.current_dir(root)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_ALLOW_PROTOCOL", "")
        .env("GIT_TERMINAL_PROMPT", "0");
    cmd
}

fn git(root: &Path, args: &[&str]) -> String {
    let output = isolated(root, "git")
        .args([
            "--no-lazy-fetch",
            "-c",
            "user.name=Fixture",
            "-c",
            "user.email=fixture@example.invalid",
            "-c",
            "core.hooksPath=/dev/null",
        ])
        .args(args)
        .output()
        .expect("Git 2.45+ must be installed for Git integration tests");
    assert!(
        output.status.success(),
        "fixture command failed: git {}",
        args[0]
    );
    String::from_utf8(output.stdout).unwrap().trim().to_owned()
}

fn cli(root: &Path) -> Command {
    isolated(root, env!("CARGO_BIN_EXE_rustguard"))
}

fn repo() -> TempDir {
    let dir = tempfile::tempdir().unwrap();
    git(
        dir.path(),
        &["init", "--template=", "--initial-branch=main"],
    );
    dir
}

fn stage(root: &Path, name: &str, contents: impl AsRef<[u8]>) {
    fs::write(root.join(name), contents).unwrap();
    git(root, &["add", "-f", "--", name]);
}

fn commit(root: &Path) -> String {
    git(root, &["commit", "--allow-empty", "-m", "fixture"]);
    git(root, &["rev-parse", "HEAD"])
}

type Blob = (String, Option<String>, Vec<u8>);

fn read(root: &Path, mode: Mode, commits: usize) -> Result<Vec<Blob>> {
    let mut records = Vec::new();
    git::scan(
        root,
        mode,
        commits,
        50,
        65536,
        65536,
        |_| true,
        |name, id, input| {
            let mut bytes = Vec::new();
            input.unwrap().read_to_end(&mut bytes).unwrap();
            records.push((name.to_owned(), id.map(str::to_owned), bytes));
            Ok(())
        },
    )?;
    Ok(records)
}

#[test]
fn index_reads_include_forced_adds_and_renames_but_exclude_deletions() {
    let dir = repo();
    let root = dir.path();
    let name = "--ملف عربي.txt";
    fs::write(root.join(".gitignore"), "*.txt\n").unwrap();
    stage(root, name, b"first");
    fs::write(root.join(name), "unstaged").unwrap();
    assert_eq!(
        read(root, Mode::Staged, 0).unwrap(),
        [(name.to_owned(), None, b"first".to_vec())]
    );
    commit(root);
    assert!(read(root, Mode::Staged, 0).unwrap().is_empty());
    stage(root, name, b"second");
    fs::write(root.join(name), "unstaged again").unwrap();
    assert_eq!(read(root, Mode::Staged, 0).unwrap()[0].2, b"second");
    git(root, &["mv", "--", name, "renamed"]);
    assert_eq!(
        read(root, Mode::Staged, 0).unwrap(),
        [("renamed".into(), None, b"second".to_vec())]
    );
    commit(root);
    git(root, &["rm", "-f", "renamed"]);
    assert!(read(root, Mode::Staged, 0).unwrap().is_empty());
}

#[test]
fn pre_commit_relative_index_and_temporary_index_scan_the_right_snapshot() {
    let dir = repo();
    let root = dir.path();
    let marker = format!("ghp_{}", "X8yZ".repeat(9));
    stage(root, "tracked.txt", &marker);
    fs::copy(root.join(".git/index"), root.join(".git/partial")).unwrap();
    let scan = |index| {
        let out = cli(root)
            .args(["scan", "--staged"])
            .env("GIT_INDEX_FILE", index)
            .output()
            .unwrap();
        for stream in [&out.stdout, &out.stderr] {
            assert!(!String::from_utf8_lossy(stream).contains(&marker));
        }
        out.status.code()
    };
    fs::write(root.join("tracked.txt"), "clean working copy").unwrap();
    assert_eq!(scan(".git/index"), Some(1));
    stage(root, "tracked.txt", "clean index");
    assert_eq!(scan(".git/index"), Some(0));
    assert_eq!(scan(".git/partial"), Some(1));
    fs::copy(root.join(".git/index"), root.join("outside-index")).unwrap();
    assert_eq!(scan("outside-index"), Some(2));
}

#[test]
fn history_includes_deleted_files_and_merge_only_changes_with_commit_ids() {
    let dir = repo();
    let root = dir.path();
    stage(root, "first", "root");
    let first = commit(root);
    git(root, &["switch", "-c", "side"]);
    stage(root, "short-lived", "only on side");
    let side = commit(root);
    git(root, &["rm", "short-lived"]);
    commit(root);
    git(root, &["switch", "main"]);
    commit(root);
    git(root, &["merge", "--no-ff", "--no-commit", "side"]);
    stage(root, "merge", "merge only");
    let merge = commit(root);
    let records = read(root, Mode::History, 5).unwrap();
    assert_eq!(records.len(), 3);
    assert!(records.contains(&("short-lived".into(), Some(side), b"only on side".to_vec())));
    assert!(records.contains(&("first".into(), Some(first), b"root".to_vec())));
    assert!(records.contains(&("merge".into(), Some(merge.clone()), b"merge only".to_vec())));
    assert!(read(root, Mode::History, 4).is_err());
    fs::write(root.join(".git/shallow"), format!("{merge}\n")).unwrap();
    assert!(read(root, Mode::History, 5).is_err());
}

#[test]
fn bounded_readers_drain_early_returns_and_enforce_byte_and_file_limits() {
    let dir = repo();
    let root = dir.path();
    stage(root, "a", vec![0; 32_768]);
    stage(root, "b", vec![0; 32_769]);
    stage(root, "c", "next");
    let run = |files, total| {
        let mut names = Vec::new();
        let mut skipped = 0;
        git::scan(
            root,
            Mode::Staged,
            0,
            files,
            32_768,
            total,
            |_| true,
            |name, _, input| {
                let Some(input) = input else {
                    skipped += 1;
                    return Ok(());
                };
                names.push(name.to_owned());
                if name == "c" {
                    let mut data = String::new();
                    input.read_to_string(&mut data).unwrap();
                    assert_eq!(data, "next");
                }
                Ok(())
            },
        )?;
        Ok::<_, rustguard::error::Error>((names, skipped))
    };
    assert_eq!(run(3, 32_772).unwrap(), (vec!["a".into(), "c".into()], 1));
    assert!(run(2, 32_772).is_err());
    assert!(run(3, 32_771).is_err());
}

#[test]
fn missing_blobs_fail_closed_unless_excluded_or_non_regular() {
    let dir = repo();
    let root = dir.path();
    let oid = "a".repeat(40);
    for (mode, name) in [
        ("100644", "missing"),
        ("120000", "link"),
        ("160000", "module"),
    ] {
        git(
            root,
            &[
                "update-index",
                "--add",
                "--cacheinfo",
                &format!("{mode},{oid},{name}"),
            ],
        );
    }
    assert!(read(root, Mode::Staged, 0).is_err());
    git::scan(
        root,
        Mode::Staged,
        0,
        10,
        100,
        100,
        |name| name != "missing",
        |_, _, _| panic!("unexpected blob"),
    )
    .unwrap();
}

#[test]
fn repository_config_cannot_activate_file_conversions_or_fsmonitor() {
    let dir = repo();
    let root = dir.path();
    stage(
        root,
        ".gitattributes",
        "*.txt filter=fixture diff=fixture\n",
    );
    stage(root, "file.txt", "original");
    commit(root);
    stage(root, "file.txt", "changed");
    for key in [
        "core.fsmonitor",
        "core.pager",
        "diff.external",
        "diff.fixture.textconv",
        "diff.fixture.command",
        "filter.fixture.clean",
        "filter.fixture.smudge",
    ] {
        git(root, &["config", key, "echo unexpected > unexpected.txt"]);
    }
    assert_eq!(read(root, Mode::Staged, 0).unwrap()[0].2, b"changed");
    assert_eq!(read(root, Mode::History, 1).unwrap().len(), 2);
    assert!(!root.join("unexpected.txt").exists());
}

fn hook(root: &Path, action: &str) -> bool {
    cli(root)
        .args(["hook", action])
        .output()
        .unwrap()
        .status
        .success()
}

#[test]
fn hooks_are_idempotent_and_preserve_user_files_and_config() {
    let dir = repo();
    let root = dir.path();
    let path = root.join(".git/hooks/pre-commit");
    assert!(hook(root, "uninstall"));
    assert!(hook(root, "install"));
    assert!(hook(root, "install"));
    let mut owned = fs::read(&path).unwrap();
    assert!(owned.ends_with(b"exec rustguard scan --staged\n"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_ne!(path.metadata().unwrap().permissions().mode() & 0o100, 0);
    }
    assert!(hook(root, "uninstall"));
    assert!(!path.exists());
    owned[0] = b' ';
    fs::write(&path, &owned).unwrap();
    assert!(!hook(root, "install"));
    assert!(!hook(root, "uninstall"));
    assert_eq!(fs::read(&path).unwrap(), owned);
    fs::remove_file(&path).unwrap();
    git(root, &["config", "core.hooksPath", "tools"]);
    assert!(!hook(root, "install"));
    assert!(!path.exists());
    assert!(!root.join("tools").exists());
}

#[test]
fn git_top_level_is_required() {
    let dir = repo();
    let child = dir.path().join("child");
    fs::create_dir(&child).unwrap();
    assert!(read(&child, Mode::Staged, 0).is_err());
    assert!(!hook(&child, "install"));
    assert!(!dir.path().join(".git/hooks/pre-commit").exists());
}

#[test]
fn replacement_refs_do_not_change_the_scanned_contents() {
    let dir = repo();
    let root = dir.path();
    stage(root, "tracked", "original");
    let original = git(root, &["rev-parse", ":tracked"]);
    fs::write(root.join("alternate"), "replacement").unwrap();
    let replacement = git(root, &["hash-object", "-w", "alternate"]);
    git(root, &["replace", &original, &replacement]);
    assert_eq!(read(root, Mode::Staged, 0).unwrap()[0].2, b"original");
    commit(root);
    assert_eq!(read(root, Mode::History, 1).unwrap()[0].2, b"original");
}

#[test]
fn sha256_repository_works_for_staged_and_history_scans() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    git(root, &["init", "--template=", "--object-format=sha256"]);
    stage(root, "test", "payload");
    assert_eq!(read(root, Mode::Staged, 0).unwrap()[0].2, b"payload");
    let id = commit(root);
    assert_eq!(id.len(), 64);
    assert_eq!(
        read(root, Mode::History, 1).unwrap()[0].1.as_ref(),
        Some(&id)
    );
}

#[test]
fn path_lookup_ignores_project_and_calling_directory_entries() {
    let repo = repo();
    let caller = tempfile::tempdir().unwrap();
    let name = if cfg!(windows) { "git.exe" } else { "git" };
    let mut paths = Vec::new();
    for dir in [repo.path(), caller.path()] {
        let bin = dir.join("bin");
        fs::create_dir(&bin).unwrap();
        fs::write(bin.join(name), b"").unwrap();
        paths.push(bin);
    }
    paths.extend(std::env::split_paths(&std::env::var_os("PATH").unwrap()));
    let result = cli(caller.path())
        .args(["scan", "--staged", "--root"])
        .arg(repo.path())
        .env("PATH", std::env::join_paths(paths).unwrap())
        .output()
        .unwrap();
    assert!(result.status.success());
}

#[cfg(unix)]
#[test]
fn hooks_do_not_follow_symlinks_at_any_component() {
    use std::os::unix::fs::symlink;
    let dir = repo();
    let root = dir.path();
    let other = tempfile::tempdir().unwrap();
    let hooks = root.join(".git/hooks");
    symlink(other.path(), &hooks).unwrap();
    assert!(!hook(root, "install"));
    assert!(!other.path().join("pre-commit").exists());
    fs::remove_file(&hooks).unwrap();
    fs::create_dir(&hooks).unwrap();
    let target = other.path().join("user");
    fs::write(&target, "original").unwrap();
    symlink(&target, hooks.join("pre-commit")).unwrap();
    assert!(!hook(root, "install"));
    assert!(!hook(root, "uninstall"));
    assert_eq!(fs::read(&target).unwrap(), b"original");
    assert!(hooks.join("pre-commit").is_symlink());
    symlink(root.join(".git"), other.path().join(".git")).unwrap();
    assert!(!hook(other.path(), "install"));
    assert!(read(other.path(), Mode::Staged, 0).is_err());
}
