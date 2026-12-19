mod cli;

use std::io::{self, IsTerminal, Write};
use std::process::ExitCode;
use std::time::Instant;

use cli::{BaselineCommand, Cli, Command, HookCommand, Output};
use rustguard::{
    audit,
    baseline::{self, Baseline},
    config::Config,
    engine::{Cache, Scanner},
    error::{Error, Result, WRITE},
    git,
    language::Language,
    model::{Report, Stats},
    report,
};

fn main() -> ExitCode {
    // Third-party parsers may include input text in panics. Never relay it.
    std::panic::set_hook(Box::new(|_| {
        eprintln!("RustGuard internal error / خطأ داخلي في RustGuard")
    }));
    std::panic::catch_unwind(execute).unwrap_or(ExitCode::from(2))
}

fn execute() -> ExitCode {
    let cli = match cli::arguments() {
        Ok(cli) => cli,
        Err(code) => return ExitCode::from(code),
    };
    let mut lang = cli.lang.unwrap_or_default();
    match run(cli, &mut lang) {
        Ok(code) => ExitCode::from(code),
        Err(error) => {
            let _ = writeln!(io::stderr(), "RustGuard  |  {}", error.message(lang));
            ExitCode::from(2)
        }
    }
}

fn message(text: &str) -> Result<u8> {
    writeln!(io::stdout(), "{text}").map_err(|_| WRITE)?;
    Ok(0)
}

fn run(mut cli: Cli, language: &mut Language) -> Result<u8> {
    if let Command::Scan {
        path: Some(path), ..
    } = &cli.command
    {
        cli.root.clone_from(path);
    }
    let root = &cli.root;
    match cli.command {
        Command::Init => {
            Config::init(root)?;
            return message(language.pick("Created .rustguard.toml", "تم إنشاء .rustguard.toml"));
        }
        Command::Hook(HookCommand::Install) => {
            git::install(root)?;
            return message(language.pick(
                "RustGuard hook installed. Keep rustguard on PATH.",
                "تم تثبيت خطاف RustGuard. أبقِ rustguard ضمن PATH.",
            ));
        }
        Command::Hook(HookCommand::Uninstall) => {
            git::uninstall(root)?;
            return message(
                language.pick("RustGuard hook is absent.", "خطاف RustGuard غير موجود الآن."),
            );
        }
        _ => {}
    }
    let mut config = if cli.no_config {
        Config::default()
    } else {
        Config::load(root)?
    };
    *language = cli.lang.unwrap_or(config.language);
    let lang = *language;
    let show = !cli.quiet && io::stderr().is_terminal() && std::env::var_os("CI").is_none();
    let start = Instant::now();
    let mut last = start;
    let mut progress = |files| {
        if show && last.elapsed().as_millis() > 250 {
            let _ = writeln!(
                io::stderr(),
                "{}  {files}",
                lang.pick("Files checked", "الملفات المفحوصة")
            );
            last = Instant::now();
        }
    };
    if show && !matches!(cli.command, Command::Doctor) {
        let _ = writeln!(
            io::stderr(),
            "RustGuard  |  {}",
            lang.pick("Checking local data…", "جارٍ فحص البيانات المحلية…")
        );
    }
    let (report, output): (Report, Output) = match cli.command {
        Command::Scan {
            staged,
            history,
            no_ignore,
            entropy,
            output,
            ..
        } => {
            config.entropy |= entropy;
            let scanner = Scanner::new(&config)?;
            let scan = if staged || history {
                scanner.git(
                    root,
                    if staged {
                        git::Mode::Staged
                    } else {
                        git::Mode::History
                    },
                    &mut progress,
                )?
            } else {
                scanner.local(root, no_ignore, Cache::Off, &mut progress)?
            };
            (scan.report, output)
        }
        Command::Baseline(BaselineCommand::Create {
            force,
            incremental,
            no_ignore,
        }) => {
            let cache = if incremental {
                Cache::Record
            } else {
                Cache::Off
            };
            let scan = Scanner::new(&config)?.local(root, no_ignore, cache, &mut progress)?;
            if scan.report.stats.incomplete() {
                report::write(&scan.report, lang, report::Format::Human, None)?;
            }
            Baseline::save(root, &scan.report, scan.clean_files, force)?;
            return message(&format!(
                "{}  |  {} {}",
                lang.pick(
                    "Saved .rustguard-baseline.json",
                    "تم حفظ .rustguard-baseline.json"
                ),
                lang.pick("Findings", "النتائج"),
                scan.report.findings.len()
            ));
        }
        Command::Baseline(BaselineCommand::Compare {
            baseline,
            incremental,
            no_ignore,
            output,
        }) => {
            let previous = Baseline::load(&baseline.unwrap_or_else(|| root.join(baseline::NAME)))?;
            let cache = if incremental {
                Cache::Reuse(&previous.clean_files)
            } else {
                Cache::Off
            };
            let mut scan = Scanner::new(&config)?.local(root, no_ignore, cache, &mut progress)?;
            previous.compare(&mut scan.report)?;
            (scan.report, output)
        }
        Command::Audit { db, output } => {
            let findings = audit::audit(root, &db)?;
            (
                Report {
                    findings,
                    stats: Stats {
                        files: 1,
                        ..Stats::default()
                    },
                    ..Report::default()
                },
                output,
            )
        }
        Command::Doctor => {
            Scanner::new(&config)?;
            let status = |yes| {
                if yes {
                    lang.pick("available", "متاح")
                } else {
                    lang.pick("unavailable", "غير متاح")
                }
            };
            return message(&format!(
                "RustGuard {}  {}-{}\n{}  OK\nGit  {}\nCargo.lock  {}\n{}",
                env!("CARGO_PKG_VERSION"),
                std::env::consts::ARCH,
                std::env::consts::OS,
                lang.pick("Policy", "السياسة"),
                status(git::available_at(root)),
                status(
                    root.join("Cargo.lock")
                        .symlink_metadata()
                        .is_ok_and(|m| m.is_file())
                ),
                lang.pick(
                    "Offline. Audit requires a local RustSec database.",
                    "وضع محلي. التدقيق يحتاج إلى قاعدة RustSec محلية."
                )
            ));
        }
        Command::Init | Command::Hook(_) => unreachable!(),
    };
    if show {
        let _ = writeln!(
            io::stderr(),
            "{}  {} ms",
            lang.pick("Finished", "انتهى الفحص"),
            start.elapsed().as_millis()
        );
    }
    report::write(&report, lang, output.format, output.output.as_deref())?;
    if report.stats.incomplete() {
        return Err(Error::new(
            "Incomplete scan. Inspect the report for size limits or malformed text. No resolutions inferred.",
            "الفحص غير مكتمل. راجع حدود الحجم أو النص غير الصالح في التقرير. لم تُستنتج نتائج محلولة.",
        ));
    }
    Ok(u8::from(
        report.failing(output.fail_on.unwrap_or(config.fail_on)),
    ))
}
