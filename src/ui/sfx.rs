//! The small window of a self-extracting archive: where to unpack, an
//! optional password, progress, and "Open folder" at the end.

use super::theme::{self, pal_ctx, semibold, Icon};
use super::widgets;
use crate::extract::{self, Choice, Collision, ExtractOptions, FolderMode, Prompt};
use crate::formats::{self, OpenOptions};
use crate::model::{ArcError, Control, Entry};
use crate::safety::Concern;
use eframe::egui::{self, vec2, Frame, Margin, RichText};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{channel, Receiver};

struct SfxPrompt {
    password: Option<String>,
    trust: bool,
    replace: bool,
}

impl Prompt for SfxPrompt {
    fn password(&self, _: &Path, wrong: bool) -> Option<String> {
        if wrong {
            None
        } else {
            self.password.clone()
        }
    }
    fn collision(&self, _: &Path, _: &Entry) -> (Choice, bool) {
        (if self.replace { Choice::Overwrite } else { Choice::Rename }, true)
    }
    fn risks(&self, _: &[Concern]) -> bool {
        self.trust
    }
}

enum Phase {
    Ready,
    Running(Control, Receiver<Result<extract::Report, ArcError>>),
    Done(Result<extract::Report, String>),
}

struct SfxApp {
    exe: PathBuf,
    name: String,
    dest: String,
    password: String,
    needs_password: bool,
    concerns: Vec<Concern>,
    trust: bool,
    replace: bool,
    summary: String,
    phase: Phase,
    logo: Option<egui::TextureHandle>,
}

pub fn run(exe: PathBuf, icon: egui::IconData) -> eframe::Result<()> {
    let viewport = egui::ViewportBuilder::default()
        .with_title("Self-extracting archive")
        .with_inner_size([560.0, 380.0])
        .with_resizable(false)
        .with_icon(icon.clone());
    eframe::run_native(
        "ArchiveForge self-extractor",
        eframe::NativeOptions { viewport, ..Default::default() },
        Box::new(move |cc| {
            theme::install(&cc.egui_ctx);
            let logo = (icon.width > 0).then(|| {
                let image = egui::ColorImage::from_rgba_unmultiplied([icon.width as usize, icon.height as usize], &icon.rgba);
                cc.egui_ctx.load_texture("logo", image, egui::TextureOptions::LINEAR)
            });
            let stem = crate::extract::archive_stem(&exe);
            let dir = exe.parent().map(Path::to_path_buf).unwrap_or_default();
            let mut app = SfxApp {
                name: crate::util::file_name(&exe),
                dest: dir.join(&stem).display().to_string(),
                exe: exe.clone(),
                password: String::new(),
                needs_password: false,
                concerns: Vec::new(),
                trust: false,
                replace: false,
                summary: String::new(),
                phase: Phase::Ready,
                logo,
            };
            match formats::open(&exe, &OpenOptions::default()) {
                Ok(r) => {
                    let info = r.info();
                    app.needs_password = info.any_encrypted();
                    app.concerns = crate::safety::assess(info, &crate::safety::Limits::default(), None)
                        .into_iter()
                        .filter(|c| c.needs_consent())
                        .collect();
                    app.summary = format!("{} files, {}", info.file_count(), crate::util::human_size(info.total_size()));
                }
                Err(ArcError::NeedPassword) => {
                    app.needs_password = true;
                    app.summary = "The names are encrypted.".into();
                }
                Err(e) => app.phase = Phase::Done(Err(e.to_string())),
            }
            Ok(Box::new(app))
        }),
    )
}

impl SfxApp {
    fn start(&mut self, ctx: &egui::Context) {
        let exe = self.exe.clone();
        let pw = (!self.password.is_empty()).then(|| self.password.clone());
        let mut o = ExtractOptions::new(PathBuf::from(self.dest.trim()));
        o.folder = FolderMode::Never;
        o.collision = Collision::Ask;
        o.password = pw.clone();
        let prompt = SfxPrompt {
            password: pw.clone(),
            trust: self.trust,
            replace: self.replace,
        };
        let ctl = Control::new();
        let c2 = ctl.clone();
        let (tx, rx) = channel();
        let ctx2 = ctx.clone();
        std::thread::spawn(move || {
            let r = formats::open(&exe, &OpenOptions { password: pw, codepage: None })
                .and_then(|mut r| extract::extract(r.as_mut(), &o, &prompt, &c2));
            let _ = tx.send(r);
            ctx2.request_repaint();
        });
        self.phase = Phase::Running(ctl, rx);
    }
}

impl eframe::App for SfxApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        if let Phase::Running(_, rx) = &self.phase {
            if let Ok(r) = rx.try_recv() {
                self.phase = Phase::Done(r.map_err(|e| e.to_string()));
            }
        }
        let p = pal_ctx(ctx);
        let mut start = false;
        let mut close = false;
        egui::CentralPanel::default()
            .frame(Frame::new().fill(p.bg).inner_margin(Margin::same(24)))
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    if let Some(l) = &self.logo {
                        ui.image((l.id(), vec2(40.0, 40.0)));
                    }
                    ui.vertical(|ui| {
                        ui.spacing_mut().item_spacing.y = 2.0;
                        let (r, _) = ui.allocate_exact_size(vec2(440.0, 24.0), egui::Sense::hover());
                        widgets::text_in(ui, r, &self.name, semibold(18.0), p.text);
                        ui.label(RichText::new(&self.summary).color(p.muted));
                    });
                });
                ui.add_space(12.0);
                match &self.phase {
                    Phase::Ready => {
                        ui.label(RichText::new("Unpack to").font(semibold(13.5)));
                        ui.horizontal(|ui| {
                            widgets::text_field(ui, &mut self.dest, "Folder", 400.0);
                            if widgets::ghost_button(ui, "Browse").clicked() {
                                if let Some(f) = rfd::FileDialog::new().pick_folder() {
                                    self.dest = f.display().to_string();
                                }
                            }
                        });
                        if self.needs_password {
                            ui.add_space(6.0);
                            ui.label(RichText::new("Password").font(semibold(13.5)));
                            ui.add(egui::TextEdit::singleline(&mut self.password).password(true).desired_width(300.0));
                        }
                        widgets::checkbox(ui, &mut self.replace, "Replace files that already exist");
                        for c in &self.concerns {
                            widgets::note_card(ui, Icon::WARNING, p.warn, &c.text());
                        }
                        if !self.concerns.is_empty() {
                            widgets::checkbox(ui, &mut self.trust, "I trust this archive; unpack it anyway");
                        }
                        ui.add_space(10.0);
                        let ok = !self.dest.trim().is_empty()
                            && (!self.needs_password || !self.password.is_empty())
                            && (self.concerns.is_empty() || self.trust);
                        widgets::button_row(ui, |ui| {
                            if widgets::primary_button(ui, "Unpack", ok).clicked() {
                                start = true;
                            }
                            if widgets::ghost_button(ui, "Cancel").clicked() {
                                close = true;
                            }
                        });
                    }
                    Phase::Running(ctl, _) => {
                        ui.label(RichText::new("Unpacking…").font(semibold(14.0)));
                        ui.add(egui::ProgressBar::new(ctl.fraction()).desired_width(500.0));
                        let (r, _) = ui.allocate_exact_size(vec2(500.0, 18.0), egui::Sense::hover());
                        widgets::text_in(ui, r, &ctl.current(), super::theme::regular(12.5), p.muted);
                        ctx.request_repaint_after(std::time::Duration::from_millis(100));
                        if widgets::ghost_button(ui, "Cancel").clicked() {
                            ctl.cancel();
                        }
                    }
                    Phase::Done(r) => {
                        match r {
                            Ok(rep) => {
                                widgets::note_card(ui, Icon::DONE, p.ok, &format!("Unpacked {}.", rep.summary()));
                                ui.add_space(10.0);
                                widgets::button_row(ui, |ui| {
                                    if widgets::primary_button(ui, "Open folder", true).clicked() {
                                        let _ = crate::sys::open(&rep.dest.to_string_lossy());
                                        close = true;
                                    }
                                    if widgets::ghost_button(ui, "Close").clicked() {
                                        close = true;
                                    }
                                });
                            }
                            Err(e) => {
                                widgets::note_card(ui, Icon::ERROR, p.danger, e);
                                ui.add_space(10.0);
                                widgets::button_row(ui, |ui| {
                                    if widgets::ghost_button(ui, "Close").clicked() {
                                        close = true;
                                    }
                                });
                            }
                        }
                    }
                }
                ui.with_layout(egui::Layout::bottom_up(egui::Align::Min), |ui| {
                    ui.label(RichText::new("Made with ArchiveForge · zheer.dev").size(11.5).color(p.faint));
                });
            });
        if start {
            self.start(ctx);
        }
        if close {
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        }
    }
}
