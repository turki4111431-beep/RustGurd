#![cfg_attr(target_os = "windows", windows_subsystem = "windows")]
use eframe::egui;
use rustguard::{
    audit,
    config::Config,
    engine::{Cache, Scanner},
    git,
    language::Language,
    model::{Report, Severity, Stats},
    report,
};
use std::{path::PathBuf, sync::mpsc, time::Instant};

#[derive(Clone, Copy, PartialEq, Debug)]
enum Mode {
    Local,
    Staged,
    History,
    Audit,
}
type Outcome = Result<(Report, u128), String>;
struct App {
    root: String,
    db: String,
    mode: Mode,
    entropy: bool,
    no_ignore: bool,
    filter: Option<Severity>,
    result: Option<Report>,
    pending: Option<mpsc::Receiver<Outcome>>,
    status: String,
    export: report::Format,
}
impl Default for App {
    fn default() -> Self {
        Self {
            root: String::new(),
            db: String::new(),
            mode: Mode::Local,
            entropy: false,
            no_ignore: false,
            filter: None,
            result: None,
            pending: None,
            status: "Select a project folder to begin.".into(),
            export: report::Format::Json,
        }
    }
}
impl App {
    fn start(&mut self, ctx: &egui::Context) {
        let root = PathBuf::from(&self.root);
        let db = PathBuf::from(&self.db);
        let (mode, entropy, no_ignore) = (self.mode, self.entropy, self.no_ignore);
        let (tx, rx) = mpsc::channel();
        let ctx = ctx.clone();
        self.result = None;
        self.filter = None;
        self.pending = Some(rx);
        self.status = "Scanning local data...".into();
        std::thread::spawn(move || {
            let start = Instant::now();
            let outcome = std::panic::catch_unwind(|| -> rustguard::error::Result<Report> {
                if mode == Mode::Audit {
                    return Ok(Report {
                        findings: audit::audit(&root, &db)?,
                        stats: Stats {
                            files: 1,
                            ..Default::default()
                        },
                        ..Default::default()
                    });
                }
                let mut config = Config::load(&root)?;
                config.entropy |= entropy;
                let scanner = Scanner::new(&config)?;
                let scan = match mode {
                    Mode::Local => scanner.local(&root, no_ignore, Cache::Off, |_| {})?,
                    Mode::Staged => scanner.git(&root, git::Mode::Staged, |_| {})?,
                    Mode::History => scanner.git(&root, git::Mode::History, |_| {})?,
                    Mode::Audit => unreachable!(),
                };
                Ok(scan.report)
            })
            .map_err(|_| "Internal scan error.".to_owned())
            .and_then(|r| r.map_err(|e| e.message(Language::En).to_owned()))
            .map(|r| (r, start.elapsed().as_millis()));
            let _ = tx.send(outcome);
            ctx.request_repaint();
        });
    }
}
impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _: &mut eframe::Frame) {
        if let Some(rx) = &self.pending {
            match rx.try_recv() {
                Ok(outcome) => {
                    self.pending = None;
                    match outcome {
                        Ok((r, ms)) => {
                            self.status = format!(
                                "{} in {ms} ms",
                                if r.stats.incomplete() {
                                    "Incomplete scan — review diagnostics"
                                } else {
                                    "Scan finished"
                                }
                            );
                            self.result = Some(r);
                        }
                        Err(e) => self.status = e,
                    }
                }
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.pending = None;
                    self.status = "Scan worker stopped unexpectedly.".into();
                }
                Err(mpsc::TryRecvError::Empty) => {}
            }
        }
        egui::TopBottomPanel::top("header").show(ctx, |ui| {
            ui.add_space(10.0);
            ui.horizontal(|ui| {
                ui.heading("RustGuard");
                ui.label("LOCAL SECURITY WORKSPACE");
            });
            ui.label("Offline analysis • Secret detection • RustSec");
            ui.add_space(10.0);
        });
        egui::SidePanel::left("settings")
            .default_width(310.0)
            .show(ctx, |ui| {
                ui.heading("Scan configuration");
                ui.add_enabled_ui(self.pending.is_none(), |ui| {
                    let previous_inputs = (
                        self.root.clone(),
                        self.db.clone(),
                        self.mode,
                        self.entropy,
                        self.no_ignore,
                    );
                    ui.label("Project folder");
                    ui.text_edit_singleline(&mut self.root);
                    if ui.button("Browse project...").clicked()
                        && let Some(p) = rfd::FileDialog::new().pick_folder()
                    {
                        self.root = p.to_string_lossy().into_owned();
                    }
                    ui.separator();
                    ui.radio_value(&mut self.mode, Mode::Local, "Local secrets");
                    ui.radio_value(&mut self.mode, Mode::Staged, "Git staged changes");
                    ui.radio_value(&mut self.mode, Mode::History, "Git history");
                    ui.radio_value(&mut self.mode, Mode::Audit, "Rust dependency audit");
                    if self.mode == Mode::Audit {
                        ui.label("Local RustSec advisory database");
                        ui.text_edit_singleline(&mut self.db);
                        if ui.button("Browse database...").clicked()
                            && let Some(p) = rfd::FileDialog::new().pick_folder()
                        {
                            self.db = p.to_string_lossy().into_owned();
                        }
                    } else {
                        ui.checkbox(&mut self.entropy, "Enable entropy detection");
                        if self.mode == Mode::Local {
                            ui.checkbox(&mut self.no_ignore, "Include gitignored files");
                        }
                    }
                    let current_inputs = (
                        self.root.as_str(),
                        self.db.as_str(),
                        self.mode,
                        self.entropy,
                        self.no_ignore,
                    );
                    if current_inputs
                        != (
                            previous_inputs.0.as_str(),
                            previous_inputs.1.as_str(),
                            previous_inputs.2,
                            previous_inputs.3,
                            previous_inputs.4,
                        )
                    {
                        self.result = None;
                        self.status = if self.root.trim().is_empty() {
                            "Select a project folder to begin."
                        } else if self.mode == Mode::Audit && self.db.trim().is_empty() {
                            "Select a local RustSec advisory database."
                        } else {
                            "Ready to scan."
                        }
                        .into();
                    }
                    ui.add_space(10.0);
                    let ready = !self.root.trim().is_empty()
                        && (self.mode != Mode::Audit || !self.db.trim().is_empty());
                    if ui
                        .add_enabled(ready, egui::Button::new("Run scan"))
                        .clicked()
                    {
                        self.start(ctx);
                    }
                });
                if self.pending.is_some() {
                    ui.spinner();
                }
                ui.label(&self.status);
                ui.separator();
                if ui.button("Toggle light / dark").clicked() {
                    ctx.set_visuals(if ctx.style().visuals.dark_mode {
                        egui::Visuals::light()
                    } else {
                        egui::Visuals::dark()
                    });
                }
            });
        egui::CentralPanel::default().show(ctx, |ui| {
            ui.heading("Scan results");
            let Some(r) = &self.result else {
                ui.label("No report available.");
                return;
            };
            ui.horizontal_wrapped(|ui| {
                ui.label(format!("Files: {}", r.stats.files));
                ui.label(format!("Findings: {}", r.findings.len()));
                for s in [
                    Severity::Critical,
                    Severity::High,
                    Severity::Medium,
                    Severity::Low,
                ] {
                    ui.label(format!(
                        "{}: {}",
                        s.label(Language::En),
                        r.findings
                            .iter()
                            .filter(|f| f.identity.severity == s)
                            .count()
                    ));
                }
            });
            ui.label(format!(
                "Excluded: {} | Binary: {} | Links: {} | Suppressed: {}",
                r.stats.excluded, r.stats.binary, r.stats.links, r.stats.suppressed
            ));
            if r.stats.incomplete() {
                ui.colored_label(
                    egui::Color32::YELLOW,
                    "Incomplete scan: results do not establish that the project is clean.",
                );
            }
            ui.horizontal_wrapped(|ui| {
                ui.selectable_value(&mut self.filter, None, "All");
                for s in [
                    Severity::Critical,
                    Severity::High,
                    Severity::Medium,
                    Severity::Low,
                ] {
                    ui.selectable_value(&mut self.filter, Some(s), s.label(Language::En));
                }
            });
            ui.horizontal(|ui| {
                egui::ComboBox::from_id_salt("format")
                    .selected_text(format!("{:?}", self.export))
                    .show_ui(ui, |ui| {
                        for f in [
                            report::Format::Json,
                            report::Format::Sarif,
                            report::Format::Human,
                        ] {
                            if ui
                                .selectable_label(
                                    std::mem::discriminant(&self.export)
                                        == std::mem::discriminant(&f),
                                    format!("{f:?}"),
                                )
                                .clicked()
                            {
                                self.export = f;
                            }
                        }
                    });
                if ui.button("Export report...").clicked() {
                    let ext = match self.export {
                        report::Format::Json => "json",
                        report::Format::Sarif => "sarif",
                        report::Format::Human => "txt",
                    };
                    if let Some(p) = rfd::FileDialog::new()
                        .set_file_name(format!("rustguard-report.{ext}"))
                        .save_file()
                    {
                        self.status = match report::write(r, Language::En, self.export, Some(&p)) {
                            Ok(()) => "Report saved.".into(),
                            Err(e) => e.message(Language::En).into(),
                        };
                    }
                }
            });
            ui.separator();
            egui::ScrollArea::vertical().show(ui, |ui| {
                if r.findings.is_empty() {
                    ui.label("No findings detected within the scanned scope.");
                }
                for (i, f) in r.findings.iter().enumerate() {
                    if self.filter.is_some_and(|s| s != f.identity.severity) {
                        continue;
                    }
                    ui.push_id(i, |ui| {
                        ui.collapsing(
                            format!(
                                "[{}] {} — {}:{}",
                                f.identity.severity.label(Language::En),
                                f.identity.rule,
                                f.path,
                                f.line
                            ),
                            |ui| {
                                ui.label(Language::En.text(&f.why));
                                ui.label(Language::En.text(&f.fix));
                                if let Some(c) = &f.commit {
                                    ui.label(format!("Commit: {c}"));
                                }
                                ui.label(format!("Fingerprint: {}", f.identity.fingerprint));
                            },
                        );
                    });
                }
                for d in &r.stats.diagnostics {
                    ui.label(format!(
                        "Diagnostic: {:?} — {} {:?}",
                        d.problem, d.path, d.line
                    ));
                }
            });
        });
    }
}
fn main() -> eframe::Result {
    std::panic::set_hook(Box::new(|_| {}));
    eframe::run_native(
        "RustGuard",
        eframe::NativeOptions {
            viewport: egui::ViewportBuilder::default().with_inner_size([1100.0, 720.0]),
            ..Default::default()
        },
        Box::new(|cc| {
            cc.egui_ctx.set_visuals(egui::Visuals::dark());
            Ok(Box::new(App::default()))
        }),
    )
}
