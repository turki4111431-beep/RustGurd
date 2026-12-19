//! Repeatable synthetic filesystem workloads. Run with cargo bench --bench scan --locked.
use std::fs;
use std::path::Path;
use std::time::Instant;

use rustguard::config::Config;
use rustguard::engine::{Cache, Scanner};
use tempfile::tempdir;

fn measure(label: &str, root: &Path, scanner: &Scanner<'_>, cache: Cache<'_>, expected: usize) {
    let mut samples = Vec::new();
    let mut files = 0;
    let mut reused = 0;
    for round in 0..6 {
        let start = Instant::now();
        let scan = scanner.local(root, false, cache, |_| {}).unwrap();
        let elapsed = start.elapsed();
        assert_eq!(scan.report.findings.len(), expected);
        assert!(!scan.report.stats.incomplete());
        files = scan.report.stats.files;
        reused = scan.report.stats.reused;
        if round > 0 {
            samples.push(elapsed.as_secs_f64() * 1000.0);
        }
    }
    samples.sort_by(f64::total_cmp);
    println!(
        "{label}: files={files}, reused={reused}, findings={expected}, median_ms={:.2}, min_ms={:.2}, max_ms={:.2}",
        samples[2], samples[0], samples[4]
    );
}

fn main() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    let config = Config::default();
    let start = Instant::now();
    let scanner = Scanner::new(&config).unwrap();
    println!(
        "{}-{}, scanner initialization {:.2} ms",
        std::env::consts::ARCH,
        std::env::consts::OS,
        start.elapsed().as_secs_f64() * 1000.0
    );
    let source = "pub fn sum(a: usize, b: usize) -> usize { a + b }\n".repeat(80);
    let mut bytes = 0;
    for folder in 0..40 {
        let folder_path = root.join(format!("crate-{folder}"));
        fs::create_dir(&folder_path).unwrap();
        for file in 0..25 {
            let mut text = source.clone();
            if folder % 4 == 0 && file == 0 {
                text.push_str(&format!("// ghp_{}\n", "B".repeat(36)));
            }
            bytes += text.len();
            fs::write(folder_path.join(format!("module-{file}.rs")), text).unwrap();
        }
    }
    println!("source workload bytes={bytes}");
    measure("source", root, &scanner, Cache::Off, 10);
    let old = scanner.local(root, false, Cache::Record, |_| {}).unwrap();
    assert_eq!(old.clean_files.len(), 990);
    measure(
        "unchanged",
        root,
        &scanner,
        Cache::Reuse(&old.clean_files),
        10,
    );
    let large = tempdir().unwrap();
    let log = "0.00 INFO build completed successfully\n".repeat(64000);
    for index in 0..8 {
        fs::write(large.path().join(format!("{index}.log")), &log).unwrap();
    }
    println!("log workload bytes={}", log.len() * 8);
    measure("logs", large.path(), &scanner, Cache::Off, 0);
}
