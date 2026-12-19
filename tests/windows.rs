//! Windows junctions do not necessarily report themselves as Unix-like symlinks.
#![cfg(windows)]

use serde_json::Value;
use std::{env, fs, path::PathBuf, process::Command};

#[test]
fn directory_junction_is_skipped_and_cannot_be_a_scan_root() {
    let tmp = tempfile::tempdir().unwrap();
    let base = tmp.path();
    fs::create_dir(base.join("project")).unwrap();
    fs::create_dir(base.join("outside")).unwrap();
    fs::write(base.join("outside/file"), format!("ghp_{}", "K".repeat(36))).unwrap();
    let shell = PathBuf::from(env::var_os("SystemRoot").unwrap())
        .join(r"System32\WindowsPowerShell\v1.0\powershell.exe");
    // All arguments are fixed literals. No user path is interpreted as a command.
    let made = Command::new(shell)
        .current_dir(base)
        .args(["-NoProfile", "-NonInteractive", "-Command",
            "New-Item -ItemType Junction -Path 'project/link' -Target (Resolve-Path -LiteralPath 'outside').Path -ErrorAction Stop | Out-Null"])
        .output()
        .unwrap();
    assert!(
        made.status.success(),
        "junction setup failed: {}",
        String::from_utf8_lossy(&made.stderr)
    );
    let run = |folder| {
        Command::new(env!("CARGO_BIN_EXE_rustguard"))
            .current_dir(base)
            .args(["scan", folder, "--format", "json"])
            .output()
            .unwrap()
    };
    let result = run("project");
    assert!(result.status.success());
    let report: Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(report["summary"]["stats"]["links"], 1);
    assert_eq!(report["summary"]["total"], 0);
    assert_eq!(run(r"project\link").status.code(), Some(2));
    fs::remove_dir(base.join("project/link")).unwrap();
    assert!(base.join("outside/file").is_file());
}
