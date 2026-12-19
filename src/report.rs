//! Render only safe metadata. Stream results individually to bound SARIF expansion.
use std::collections::BTreeSet;
use std::io::{self, Write};
use std::path::Path;

use clap::ValueEnum;
use serde_json::{Value, json};

use crate::error::{Result, WRITE};
use crate::language::Language;
use crate::model::{Finding, Problem, Report, Severity, State};
use crate::storage;

#[derive(Clone, Copy, Debug, Default, ValueEnum)]
pub enum Format {
    #[default]
    Human,
    Json,
    Sarif,
}

pub fn write(report: &Report, lang: Language, format: Format, path: Option<&Path>) -> Result<()> {
    let render = |out: &mut dyn Write| {
        match format {
            Format::Human => human(report, lang, out),
            Format::Json => json_report(report, lang, out),
            Format::Sarif => sarif(report, lang, out),
        }
        .and_then(|_| out.flush())
        .map_err(|_| WRITE)
    };
    match path {
        Some(file) => storage::write_atomic(file, false, render),
        None => render(&mut io::BufWriter::new(io::stdout().lock())),
    }
}

fn counts(report: &Report) -> (usize, usize) {
    let new = report
        .findings
        .iter()
        .filter(|f| f.state == State::New)
        .count();
    let existing = report
        .findings
        .iter()
        .filter(|f| f.state == State::Existing)
        .count();
    (new, existing)
}

fn human(report: &Report, lang: Language, out: &mut dyn Write) -> io::Result<()> {
    let stats = &report.stats;
    let total = report.findings.len();
    writeln!(
        out,
        "RustGuard {}  |  {} {}  |  {} {}",
        env!("CARGO_PKG_VERSION"),
        lang.pick("Files", "الملفات"),
        stats.files,
        lang.pick("Findings", "النتائج"),
        total
    )?;
    if report.compared {
        let (new, existing) = counts(report);
        writeln!(
            out,
            "Security Diff  |  {} {new}  |  {} {existing}  |  {} {}",
            lang.pick("New", "جديدة"),
            lang.pick("Existing", "سابقة"),
            lang.pick("Resolved", "محلولة"),
            report.resolved.len()
        )?;
    }
    for f in &report.findings {
        let state = match f.state {
            State::New => lang.pick("NEW ", "جديدة "),
            State::Existing => lang.pick("EXISTING ", "سابقة "),
            State::Current => "",
        };
        let id = &f.identity;
        write!(
            out,
            "\n[{state}{}] {}  {}:{}",
            id.severity.label(lang),
            id.rule,
            f.path,
            f.line
        )?;
        if let Some(commit) = &f.commit {
            write!(out, "  @{commit}")?;
        }
        writeln!(
            out,
            "\n  {}\n  {}\n  {}  {}",
            lang.text(&f.why),
            lang.text(&f.fix),
            lang.pick("Fingerprint", "البصمة"),
            id.fingerprint
        )?;
    }
    for id in &report.resolved {
        writeln!(
            out,
            "[{}] {}  {}",
            lang.pick("RESOLVED", "محلولة"),
            id.rule,
            id.fingerprint
        )?;
    }
    if stats.binary + stats.links + stats.excluded + stats.suppressed + stats.reused > 0 {
        writeln!(
            out,
            "\n{} {}  |  {} {}  |  {} {}  |  {} {}  |  {} {}",
            lang.pick("Binary", "ثنائية"),
            stats.binary,
            lang.pick("Links/special", "روابط أو خاصة"),
            stats.links,
            lang.pick("Excluded", "مستبعدة"),
            stats.excluded,
            lang.pick("Suppressed", "مخفية"),
            stats.suppressed,
            lang.pick("Reused", "من الذاكرة المؤقتة"),
            stats.reused
        )?;
    }
    if stats.incomplete() {
        writeln!(
            out,
            "{} {}  |  {} {}  |  {} {}",
            lang.pick(
                "Incomplete scan. Oversized files",
                "الفحص غير مكتمل. ملفات كبيرة"
            ),
            stats.oversized,
            lang.pick("Long lines", "أسطر طويلة"),
            stats.long_lines,
            lang.pick("Invalid text lines", "أسطر غير صالحة"),
            stats.invalid_utf8
        )?;
        for example in &stats.diagnostics {
            let issue = match example.problem {
                Problem::FileTooLarge => {
                    lang.pick("Exceeds max_file_bytes", "تجاوز max_file_bytes")
                }
                Problem::LineTooLong => lang.pick("Exceeds max_line_bytes", "تجاوز max_line_bytes"),
                Problem::InvalidText => lang.pick("Invalid text", "نص غير صالح"),
            };
            write!(out, "  {issue}  {}", example.path)?;
            if let Some(n) = example.line {
                write!(out, ":{n}")?;
            }
            if let Some(commit) = &example.commit {
                write!(out, "  @{commit}")?;
            }
            writeln!(out)?;
        }
    }
    Ok(())
}

fn summary(report: &Report) -> Value {
    let (new, existing) = counts(report);
    json!({
        "stats": report.stats, "complete": !report.stats.incomplete(), "compared": report.compared,
        "total": report.findings.len(), "new": new, "existing": existing,
        "resolved": report.resolved.len()
    })
}

fn items(
    out: &mut dyn Write,
    report: &Report,
    render: impl Fn(&Finding) -> Value,
) -> io::Result<()> {
    for (index, f) in report.findings.iter().enumerate() {
        if index != 0 {
            out.write_all(b",")?;
        }
        serde_json::to_writer(&mut *out, &render(f))?;
    }
    Ok(())
}

fn json_report(report: &Report, lang: Language, out: &mut dyn Write) -> io::Result<()> {
    write!(
        out,
        "{{\"version\":\"{}\",\"summary\":{},\"findings\":[",
        env!("CARGO_PKG_VERSION"),
        summary(report)
    )?;
    items(out, report, |f| {
        json!({
            "rule":f.identity.rule, "severity":f.identity.severity, "fingerprint":f.identity.fingerprint,
            "path":f.path, "line":f.line, "commit":f.commit, "state":f.state,
            "why":lang.text(&f.why), "remediation":lang.text(&f.fix)
        })
    })?;
    out.write_all(b"],\"resolved\":")?;
    serde_json::to_writer(&mut *out, &report.resolved)?;
    out.write_all(b"}\n")
}

fn uri(path: &str) -> String {
    use std::fmt::Write;
    let mut uri = String::with_capacity(path.len());
    for b in path.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~/".contains(&b) {
            uri.push(char::from(b));
        } else {
            write!(&mut uri, "%{b:02X}").expect("String writes are infallible");
        }
    }
    uri
}

fn sarif(report: &Report, lang: Language, out: &mut dyn Write) -> io::Result<()> {
    let rule_ids: BTreeSet<_> = report.findings.iter().map(|f| &f.identity.rule).collect();
    let rules: Vec<_> = rule_ids.into_iter().map(|id| json!({"id": id})).collect();
    let tool =
        json!({"driver":{"name":"RustGuard","version":env!("CARGO_PKG_VERSION"),"rules":rules}});
    out.write_all(br#"{"$schema":"https://json.schemastore.org/sarif-2.1.0.json","version":"2.1.0","runs":[{"tool":"#)?;
    serde_json::to_writer(&mut *out, &tool)?;
    let properties = json!({"summary":summary(report),"resolved":report.resolved});
    write!(out, ",\"properties\":{properties},\"results\":[")?;
    items(out, report, |f| {
        let level = match f.identity.severity {
            Severity::Low => "note",
            Severity::Medium => "warning",
            Severity::High | Severity::Critical => "error",
        };
        let mut result = json!({
            "ruleId": f.identity.rule, "level":level,
            "message":{"text": format!("{} {}",lang.text(&f.why),lang.text(&f.fix))},
            "locations":[{"physicalLocation":{
                "artifactLocation":{"uri":uri(&f.path)}, "region":{"startLine":f.line}
            }}],
            "partialFingerprints":{"rustguard/v1":f.identity.fingerprint},
            "properties":{"severity":f.identity.severity,"commit":f.commit}
        });
        match f.state {
            State::Current => (),
            State::Existing => result["baselineState"] = json!("unchanged"),
            State::New => result["baselineState"] = json!("new"),
        }
        result
    })?;
    out.write_all(b"]}]}\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn relative_urls_preserve_separators_and_escape_reserved_chars() {
        assert_eq!(uri("a b/س#%.rs"), "a%20b/%D8%B3%23%25.rs");
    }
}
