//! Command grammar, independent of filesystem state and scanner implementation.
use std::ffi::OsString;
use std::path::PathBuf;

use clap::{Args, CommandFactory, FromArgMatches, Parser, Subcommand, error::ErrorKind};

use rustguard::{language::Language, model::Severity, report::Format};

#[derive(Parser)]
#[command(
    name = "rustguard",
    version,
    about = "Check local code for secrets and vulnerable Rust dependencies",
    after_help = "Try rustguard scan, rustguard baseline compare --help, or rustguard --lang ar --help.\nExit 0 passed, 1 findings at or above the threshold, 2 error or incomplete scan.",
    disable_help_subcommand = true
)]
pub struct Cli {
    /// Project directory. Use the top level for Git commands
    #[arg(long, global = true, default_value = ".")]
    pub root: PathBuf,
    /// Report and message language
    #[arg(long, global = true, env = "RUSTGUARD_LANG", hide_env_values = true)]
    pub lang: Option<Language>,
    /// Use built-in policy without reading .rustguard.toml
    #[arg(long, global = true)]
    pub no_config: bool,
    /// Disable interactive progress on stderr
    #[arg(short, long, global = true)]
    pub quiet: bool,
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Subcommand)]
pub enum Command {
    /// Scan the local tree, staged blobs or reachable commit history
    Scan {
        /// Local project directory (overrides --root)
        path: Option<PathBuf>,
        /// Read the Git index for staged changes
        #[arg(long, conflicts_with_all = ["history","no_ignore"])]
        staged: bool,
        /// Inspect changed blobs in commits reachable from HEAD
        #[arg(long, conflicts_with = "no_ignore")]
        history: bool,
        /// Include files hidden by .gitignore
        #[arg(long)]
        no_ignore: bool,
        /// Enable entropy detection with the configured thresholds
        #[arg(long)]
        entropy: bool,
        #[command(flatten)]
        output: Output,
    },
    /// Check Cargo.lock against a local RustSec database
    Audit {
        /// Trusted directory containing the advisory database's crates/ tree
        #[arg(long, env = "RUSTSEC_ADVISORY_DB", hide_env_values = true)]
        db: PathBuf,
        #[command(flatten)]
        output: Output,
    },
    /// Use Security Diff to separate new, existing and resolved findings
    #[command(subcommand)]
    Baseline(BaselineCommand),
    /// Write a starter .rustguard.toml without overwriting existing files
    Init,
    /// Manage RustGuard's pre-commit hook
    #[command(subcommand)]
    Hook(HookCommand),
    /// Validate policy and show local Git and lockfile availability
    Doctor,
}

#[derive(Subcommand)]
pub enum BaselineCommand {
    /// Save the local scan to .rustguard-baseline.json
    Create {
        /// Replace a previously reviewed baseline
        #[arg(long)]
        force: bool,
        /// Also save digests of clean files for faster comparisons
        #[arg(long)]
        incremental: bool,
        /// Include files hidden by .gitignore
        #[arg(long)]
        no_ignore: bool,
    },
    /// Scan the tree and apply the threshold only to new findings
    Compare {
        /// Read a trusted baseline from this location instead of the project root
        #[arg(long)]
        baseline: Option<PathBuf>,
        /// Reuse matching clean file digests from a trusted baseline
        #[arg(long)]
        incremental: bool,
        /// Include files hidden by .gitignore
        #[arg(long)]
        no_ignore: bool,
        #[command(flatten)]
        output: Output,
    },
}

#[derive(Subcommand)]
pub enum HookCommand {
    /// Install a staged scan without overwriting unrelated hooks
    Install,
    /// Remove the unmodified RustGuard hook
    Uninstall,
}

#[derive(Args)]
pub struct Output {
    /// Report format
    #[arg(short, long, default_value = "human")]
    pub format: Format,
    /// Write to a new file instead of stdout
    #[arg(short, long)]
    pub output: Option<PathBuf>,
    /// Minimum severity that fails the check (default high)
    #[arg(long)]
    pub fail_on: Option<Severity>,
}

fn arabic_help(mut command: clap::Command) -> clap::Command {
    let help = match command.get_name() {
        "scan" => {
            "rustguard scan [PATH] [--staged | --history] [--no-ignore] [--entropy]\nافحص ملفات المشروع أو الملفات المجهزة للالتزام أو سجل Git. يفعّل --entropy فحص العشوائية."
        }
        "audit" => {
            "rustguard audit --db PATH\nافحص Cargo.lock محليًا. حدّد مسار قاعدة RustSec عبر --db أو RUSTSEC_ADVISORY_DB."
        }
        "baseline" => {
            "rustguard baseline create | compare\nاحفظ بصمات النتائج أو قارنها بالفحص الحالي."
        }
        "create" => {
            "rustguard baseline create [--force] [--incremental] [--no-ignore]\nاحفظ البصمات واستخدم --force للاستبدال بعد المراجعة و--incremental لحفظ بصمات الملفات النظيفة."
        }
        "compare" => {
            "rustguard baseline compare [--baseline PATH] [--incremental] [--no-ignore]\nقارن بالنتائج المحفوظة. تُطبّق عتبة الفشل على النتائج الجديدة فقط."
        }
        "hook" => {
            "rustguard hook install | uninstall\nثبّت فحص الملفات المجهزة قبل الالتزام أو أزله."
        }
        "install" => "rustguard hook install\nثبّت فحص الملفات المجهزة قبل الالتزام.",
        "uninstall" => "rustguard hook uninstall\nأزل خطاف RustGuard غير المعدّل.",
        "init" => "rustguard init\nأنشئ ملف الإعدادات .rustguard.toml.",
        "doctor" => "rustguard doctor\nتحقّق من الإعدادات وتوفّر Git وملف القفل.",
        _ => {
            "RustGuard  •  فحص محلي للأسرار والتبعيات\n\nrustguard scan [PATH]             فحص المشروع\nrustguard scan --staged           فحص التغييرات المجهزة\nrustguard scan --history          فحص سجل Git\nrustguard audit --db PATH         تدقيق التبعيات باستخدام RustSec\nrustguard baseline create         حفظ خط الأساس\nrustguard baseline compare        مقارنة النتائج\nrustguard init                    إنشاء الإعدادات\nrustguard hook install | uninstall إدارة خطاف الالتزام\nrustguard doctor                  فحص البيئة"
        }
    };
    let reports = if matches!(
        command.get_name(),
        "rustguard" | "scan" | "audit" | "compare"
    ) {
        "\n\nخيارات التقارير\n  --format human|json|sarif       صيغة التقرير\n  --output PATH                   الحفظ في ملف جديد\n  --fail-on low|medium|high|critical  أدنى درجة تؤدي إلى الفشل"
    } else {
        ""
    };
    command = command.override_help(format!("{help}{reports}\n\n--root PATH    مسار المشروع\n--lang en|ar   اللغة\n--no-config    تجاهل إعدادات المشروع\n--quiet        إخفاء التقدم\n--help         المساعدة\n\nرموز الخروج  0 نجاح، 1 نتائج عند العتبة أو أعلى، 2 خطأ أو فحص غير مكتمل\n"));
    command.mut_subcommands(arabic_help)
}

pub fn arguments() -> std::result::Result<Cli, u8> {
    let args: Vec<OsString> = std::env::args_os().collect();
    let mut arabic = std::env::var_os("RUSTGUARD_LANG").is_some_and(|s| s == "ar");
    for (i, arg) in args.iter().enumerate() {
        if arg == "--lang" {
            arabic = args.get(i + 1).is_some_and(|v| v == "ar");
        } else if let Some(value) = arg.to_str().and_then(|a| a.strip_prefix("--lang=")) {
            arabic = value == "ar";
        }
    }
    let mut command = Cli::command();
    if arabic {
        command = arabic_help(command);
    }
    let parsed = command
        .try_get_matches_from_mut(&args)
        .and_then(|mut matches| Cli::from_arg_matches_mut(&mut matches));
    match parsed {
        Ok(cli) => Ok(cli),
        Err(err)
            if matches!(
                err.kind(),
                ErrorKind::DisplayHelp | ErrorKind::DisplayVersion
            ) =>
        {
            let _ = err.print();
            Err(0)
        }
        Err(_) => {
            // Clap parse errors may quote an entire user-supplied value.
            if arabic {
                eprintln!(
                    "أمر أو خيار غير صالح أو مفقود. راجع rustguard --lang ar --help. يتطلب التدقيق --db PATH."
                );
            } else {
                eprintln!(
                    "Invalid or missing command or option. See rustguard --help or <command> --help. Audit requires --db PATH."
                );
            }
            Err(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn valid_command_grammar() {
        Cli::command().debug_assert();
        arabic_help(Cli::command()).debug_assert();
    }
}
