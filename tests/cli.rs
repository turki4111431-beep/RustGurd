//! Black-box CLI tests using temporary, synthetic projects. The generated
//! credentials belong to no accounts and must not appear in either stream.
use std::fs;
use std::path::Path;
use std::process::{Command, Output};

use serde_json::Value;
use tempfile::{TempDir, tempdir};

const PROGRAM: &str = env!("CARGO_BIN_EXE_rustguard");

fn fixture() -> TempDir {
    tempdir().unwrap()
}

fn put(root: &Path, name: &str, data: impl AsRef<[u8]>) {
    let file = root.join(name);
    fs::create_dir_all(file.parent().unwrap()).unwrap();
    fs::write(file, data).unwrap();
}

fn invoke(root: &Path, args: &[&str], code: i32) -> Output {
    let output = Command::new(PROGRAM)
        .current_dir(root)
        .args(args)
        .env("CI", "1")
        .env_remove("RUSTGUARD_LANG")
        .env_remove("RUSTSEC_ADVISORY_DB")
        .output()
        .unwrap();
    assert_eq!(
        output.status.code(),
        Some(code),
        "command failed, stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    output
}

fn decoded(data: &[u8]) -> &str {
    std::str::from_utf8(data).unwrap()
}

fn json(root: &Path, args: &[&str], code: i32) -> Value {
    let output = invoke(root, &[args, &["--format", "json"]].concat(), code);
    serde_json::from_slice(&output.stdout).unwrap()
}

fn synthetic(letter: &str) -> String {
    format!("ghp_{}", letter.repeat(36))
}

fn assert_private(output: &Output, secrets: &[&str]) {
    for value in secrets {
        assert!(!decoded(&output.stdout).contains(value));
        assert!(!decoded(&output.stderr).contains(value));
    }
}

#[test]
fn command_grammar_help_init_doctor_and_errors() {
    let dir = fixture();
    let root = dir.path();
    assert!(decoded(&invoke(root, &["--version"], 0).stdout).contains(env!("CARGO_PKG_VERSION")));
    assert!(decoded(&invoke(root, &["--help"], 0).stdout).contains("Security Diff"));
    assert!(decoded(&invoke(root, &["scan", "--lang", "ar", "--help"], 0).stdout).contains("افحص"));
    invoke(root, &["scan", "--history", "--staged"], 2);
    invoke(root, &["baseline", "compare"], 2);
    invoke(root, &["init"], 0);
    let before = fs::read(root.join(".rustguard.toml")).unwrap();
    invoke(root, &["init"], 2);
    assert_eq!(before, fs::read(root.join(".rustguard.toml")).unwrap());
    assert!(decoded(&invoke(root, &["doctor"], 0).stdout).contains("Policy"));
    invoke(root, &["scan"], 0);
    invoke(root, &["audit"], 2);
    let sensitive = synthetic("P");
    assert_private(
        &invoke(root, &["scan", "--format", &sensitive], 2),
        &[&sensitive],
    );
    put(root, ".rustguard.toml", format!("unknown = '{sensitive}'"));
    assert_private(&invoke(root, &["scan"], 2), &[&sensitive]);
    invoke(root, &["scan", "--no-config"], 1);
}

#[test]
fn all_formats_redact_source_paths_headers_and_private_keys() {
    let dir = fixture();
    let root = dir.path();
    let key = synthetic("B");
    let password = concat!("Synthetic-", "long-phrase!9");
    let body = "synthetic-private-block-body";
    let header = "synthetic-header-data";
    let begin = ["-----BEGIN", "PRIVATE KEY-----"].join(" ");
    put(
        root,
        &format!("{key}.txt"),
        format!(
            "{key}\nDB_PASSWORD='{password}'\nAuthorization: Bearer {header}\n{begin}\n{body}\n-----END PRIVATE KEY-----\n"
        ),
    );
    for format in ["human", "json", "sarif"] {
        for lang in ["en", "ar"] {
            let out = invoke(root, &["scan", "--format", format, "--lang", lang], 1);
            assert_private(&out, &[&key, password, body, header, &begin]);
            assert!(out.stderr.is_empty());
            assert!(decoded(&out.stdout).contains("private-key"));
        }
    }
    invoke(root, &["baseline", "create", "--incremental"], 0);
    let saved = fs::read_to_string(root.join(".rustguard-baseline.json")).unwrap();
    for text in [key.as_str(), password, body, header, ".txt", &begin] {
        assert!(!saved.contains(text));
    }
}

#[test]
fn gitignore_nested_negation_exclusions_hidden_files_and_unicode() {
    let dir = fixture();
    let root = dir.path();
    put(root, ".gitignore", "*.local\n/dist/\nsub/*.rst\n");
    put(root, "sub/.gitignore", "!keep.rst\nsecret.txt\n");
    put(root, ".rustguard.toml", "exclude = ['vendor/', '*.tmp']");
    for path in [
        "a.local",
        "dist/test",
        "sub/a.rst",
        "sub/secret.txt",
        "vendor/lib.rs",
        "sub/a.tmp",
        "sub/keep.rst",
        ".hidden/ملف سري.txt",
        ".git/config",
    ] {
        put(root, path, synthetic("Y"));
    }
    let report = json(root, &["scan"], 1);
    assert_eq!(report["summary"]["total"], 2);
    assert_eq!(report["findings"][0]["path"], ".hidden/ملف سري.txt");
    assert_eq!(report["findings"][1]["path"], "sub/keep.rst");
    let everything = json(root, &["scan", "--no-ignore"], 1);
    assert_eq!(everything["summary"]["total"], 6);
    let out = invoke(root, &["scan", "--format", "sarif"], 1);
    let sarif: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(sarif["version"], "2.1.0");
    let result = &sarif["runs"][0]["results"][0];
    assert_eq!(result["level"], "error");
    assert_eq!(result["ruleId"], "github-token");
    assert!(
        result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
            .as_str()
            .unwrap()
            .contains("%20")
    );
    assert_eq!(
        result["partialFingerprints"]["rustguard/v1"],
        report["findings"][0]["fingerprint"]
    );
}

#[test]
fn security_diff_classifies_rotation_line_shift_and_deleted_file() {
    let dir = fixture();
    let root = dir.path();
    let a = synthetic("A");
    let b = synthetic("B");
    put(root, "keep", format!("{a}\n{a}\n"));
    put(root, "rotate", &a);
    put(root, "gone", &a);
    invoke(root, &["baseline", "create"], 0);
    invoke(root, &["baseline", "create"], 2);
    let unchanged = json(root, &["baseline", "compare"], 0);
    assert_eq!(unchanged["summary"]["existing"], 3);
    put(root, "keep", format!("\n\n{a}"));
    put(root, "rotate", &b);
    fs::remove_file(root.join("gone")).unwrap();
    let changed = json(root, &["baseline", "compare"], 1);
    assert_eq!(changed["summary"]["new"], 1);
    assert_eq!(changed["summary"]["existing"], 1);
    assert_eq!(changed["summary"]["resolved"], 2);
    assert_eq!(changed["findings"][0]["line"], 3);
    assert_eq!(changed["findings"][0]["state"], "existing");
    assert_eq!(changed["findings"][1]["state"], "new");
    assert_eq!(changed["resolved"].as_array().unwrap().len(), 2);
    invoke(root, &["baseline", "compare", "--fail-on", "critical"], 0);
    let sarif: Value = serde_json::from_slice(
        &invoke(root, &["baseline", "compare", "--format", "sarif"], 1).stdout,
    )
    .unwrap();
    assert_eq!(sarif["runs"][0]["results"][0]["baselineState"], "unchanged");
    assert_eq!(sarif["runs"][0]["results"][1]["baselineState"], "new");
    assert_eq!(
        sarif["runs"][0]["properties"]["resolved"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    invoke(root, &["baseline", "create", "--force"], 0);
    invoke(root, &["baseline", "compare"], 0);
}

#[test]
fn incremental_cache_requires_the_same_bytes_path_and_policy() {
    let dir = fixture();
    let root = dir.path();
    put(root, "one", "a".repeat(40));
    put(root, "two", "b".repeat(40));
    invoke(root, &["baseline", "create", "--incremental"], 0);
    let args = ["baseline", "compare", "--incremental"];
    assert_eq!(json(root, &args, 0)["summary"]["stats"]["reused"], 2);
    put(root, "two", synthetic("C"));
    assert_eq!(json(root, &args, 1)["summary"]["stats"]["reused"], 1);
    fs::rename(root.join("one"), root.join(".env")).unwrap();
    assert_eq!(json(root, &args, 1)["summary"]["stats"]["reused"], 0);
    fs::rename(root.join(".env"), root.join("one")).unwrap();
    put(
        root,
        ".rustguard.toml",
        "[[rules]]\nid='local-demo'\npattern='a{40}'\nseverity='critical'",
    );
    let changed = json(root, &args, 1);
    assert_eq!(changed["summary"]["stats"]["reused"], 0);
    assert_eq!(changed["summary"]["new"], 2);
}

#[test]
fn private_key_identity_covers_body_and_normalizes_line_ends() {
    let dir = fixture();
    let root = dir.path();
    let block = |body| {
        format!(
            "{} {}\n{body}\n-----END PRIVATE KEY-----\n",
            "-----BEGIN", "PRIVATE KEY-----"
        )
    };
    put(root, "material", block("synthetic-key-one"));
    invoke(root, &["baseline", "create"], 0);
    put(
        root,
        "material",
        block("synthetic-key-one").replace('\n', "\r\n"),
    );
    invoke(root, &["baseline", "compare"], 0);
    put(root, "material", block("synthetic-key-two"));
    let diff = json(root, &["baseline", "compare", "--fail-on", "critical"], 1);
    assert_eq!(diff["summary"]["new"], 1);
    assert_eq!(diff["summary"]["resolved"], 1);
}

#[test]
fn malformed_files_limits_and_binary_handling_do_not_silently_clear_a_baseline() {
    let dir = fixture();
    let root = dir.path();
    let key = synthetic("Z");
    put(root, "first", &key);
    invoke(root, &["baseline", "create"], 0);
    let before = fs::read(root.join(".rustguard-baseline.json")).unwrap();
    put(
        root,
        ".rustguard.toml",
        "max_file_bytes=8192\nmax_line_bytes=1024",
    );
    put(root, "first", "d".repeat(8193));
    put(root, "invalid", [0xff, b'\n']);
    put(root, "blob", format!("\0{key}"));
    put(root, "long", format!("{}\n{key}", "w".repeat(2048)));
    let output = json(root, &["baseline", "compare"], 2);
    let stats = &output["summary"]["stats"];
    for field in ["oversized", "long_lines", "invalid_utf8", "binary"] {
        assert_eq!(stats[field], 1);
    }
    assert_eq!(output["summary"]["complete"], false);
    assert_eq!(stats["diagnostics"].as_array().unwrap().len(), 3);
    assert_eq!(output["resolved"], serde_json::json!([]));
    assert_eq!(output["findings"][0]["line"], 2);
    invoke(root, &["baseline", "create", "--force"], 2);
    assert_eq!(
        before,
        fs::read(root.join(".rustguard-baseline.json")).unwrap()
    );
    put(root, ".rustguard-baseline.json", format!("invalid {key}"));
    assert_private(&invoke(root, &["baseline", "compare"], 2), &[&key]);
}

#[test]
fn streaming_multi_megabyte_file_and_hard_budgets() {
    let dir = fixture();
    let root = dir.path();
    let data = format!(
        "{}{key}",
        format!("{}\n", "p".repeat(4095)).repeat(512),
        key = synthetic("A")
    );
    put(root, "big", &data);
    let output = json(root, &["scan"], 1);
    assert_eq!(output["findings"][0]["line"], 513);
    put(root, ".rustguard.toml", "max_total_bytes=1024");
    invoke(root, &["scan"], 2);
    put(root, ".rustguard.toml", "max_files=1");
    invoke(root, &["scan"], 2);
    put(root, ".rustguard.toml", "max_findings=1");
    put(
        root,
        "big",
        format!("{}\n{}", synthetic("A"), synthetic("B")),
    );
    invoke(root, &["scan"], 2);
}

#[test]
fn custom_rule_suppression_and_no_clobber_reports() {
    let dir = fixture();
    let output_dir = fixture();
    let root = dir.path();
    let cfg = "[[rules]]\nid='review-token'\npattern='DEMO_[A-Z]{12}'\nseverity='medium'";
    put(root, ".rustguard.toml", cfg);
    let value = format!("DEMO_{}", "A".repeat(12));
    put(root, "app", &value);
    let findings = json(root, &["scan"], 0);
    assert_eq!(findings["findings"][0]["rule"], "review-token");
    let fp = findings["findings"][0]["fingerprint"].as_str().unwrap();
    let path = output_dir.path().join("output.json");
    let args = [
        "scan",
        "--format",
        "json",
        "--fail-on",
        "medium",
        "--output",
        path.to_str().unwrap(),
    ];
    assert!(invoke(root, &args, 1).stdout.is_empty());
    let saved = fs::read_to_string(&path).unwrap();
    assert!(!saved.contains(&value));
    invoke(root, &args, 2);
    assert_eq!(fs::read_to_string(path).unwrap(), saved);
    put(root, ".rustguard.toml", format!("suppress=['{fp}']\n{cfg}"));
    let after = json(root, &["scan", "--fail-on", "low"], 0);
    assert_eq!(after["summary"]["stats"]["suppressed"], 1);
    assert_eq!(after["summary"]["total"], 0);
    put(root, ".rustguard.toml", format!("{cfg}\n{cfg}"));
    invoke(root, &["scan"], 2);
}

#[test]
fn arabic_config_and_cli_override_use_stable_json_keys() {
    let dir = fixture();
    let root = dir.path();
    put(root, ".rustguard.toml", "language='ar'\nfail_on='medium'");
    put(root, ".env", "PASSWORD=\n");
    let arabic = json(root, &["scan"], 1);
    let english = json(root, &["--lang", "en", "scan"], 1);
    let finding = &arabic["findings"][0];
    assert_eq!(finding["severity"], "medium");
    assert!(finding["why"].as_str().unwrap().contains("الملف"));
    assert_ne!(
        finding["remediation"],
        english["findings"][0]["remediation"]
    );
    assert!(decoded(&invoke(root, &["scan"], 1).stdout).contains("النتائج"));
    assert!(
        decoded(&invoke(root, &["--lang", "ar", "baseline", "compare"], 2).stderr)
            .contains("الأساس")
    );
}

#[test]
fn offline_audit_cli_covers_vulnerable_and_patched_versions() {
    let dir = fixture();
    let root = dir.path();
    let delim = "\u{60}".repeat(3);
    put(
        root,
        "db/crates/fixture-demo/RUSTSEC-2003-9999.md",
        format!(
            "{delim}toml\nid = 'RUSTSEC-2003-9999'\npackage = 'fixture-demo'\ndate = '2003-03-03'\n[versions]\npatched = ['>= 1.3.0']\n{delim}\n\n# Synthetic\n\nFor local tests.\n"
        ),
    );
    let lock = |v| {
        format!(
            "version = 4\n[[package]]\nname = 'fixture-demo'\nversion = '{v}'\nsource = 'registry+https://github.com/rust-lang/crates.io-index'\n"
        )
    };
    put(root, "Cargo.lock", lock("1.2.3"));
    let report = json(root, &["audit", "--db", "db"], 1);
    assert_eq!(report["findings"][0]["rule"], "RUSTSEC-2003-9999");
    put(root, "Cargo.lock", lock("1.3.0"));
    invoke(root, &["audit", "--db", "db"], 0);
    invoke(root, &["audit", "--db", "missing"], 2);
}

#[cfg(unix)]
#[test]
fn links_cannot_escape_through_files_directories_or_control_files() {
    use std::os::unix::fs::symlink;
    let dir = fixture();
    let other = fixture();
    let root = dir.path();
    put(other.path(), "outside", synthetic("X"));
    symlink(other.path(), root.join("folder")).unwrap();
    symlink(other.path().join("outside"), root.join("file")).unwrap();
    let output = json(root, &["scan"], 0);
    assert_eq!(output["summary"]["stats"]["links"], 2);
    assert_eq!(output["summary"]["total"], 0);
    symlink(other.path().join("outside"), root.join(".rustguard.toml")).unwrap();
    invoke(root, &["scan"], 2);
    fs::remove_file(root.join(".rustguard.toml")).unwrap();
    symlink(other.path().join("outside"), root.join(".gitignore")).unwrap();
    invoke(root, &["scan"], 2);
    invoke(root, &["scan", "--no-ignore"], 0);
    symlink(
        other.path().join("outside"),
        root.join(".rustguard-baseline.json"),
    )
    .unwrap();
    invoke(root, &["baseline", "create", "--force"], 2);
    assert_eq!(
        fs::read_to_string(other.path().join("outside")).unwrap(),
        synthetic("X")
    );
}
