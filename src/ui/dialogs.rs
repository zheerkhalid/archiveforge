//! Dialogs: the questions jobs ask (password, an existing file, a risky
//! archive), and the Extract, Add and Convert dialogs.

use super::app::{App, Tab};
use super::theme::{pal, pal_ctx, regular, semibold, Icon};
use super::widgets;
use crate::create::CreateOptions;
use crate::extract::{Choice, Collision, FolderMode};
use crate::jobs::{Ask, JobKind};
use crate::model::{Entry, Format};
use crate::safety::Concern;
use crate::settings::Settings;
use crate::util::{human_size, local_date_text};
use eframe::egui::{self, vec2, RichText, Sense, Ui};
use std::path::PathBuf;
use std::sync::mpsc::Sender;

pub enum AskState {
    Password {
        archive: PathBuf,
        wrong: bool,
        reply: Sender<Option<String>>,
        text: String,
        show: bool,
        remember: bool,
    },
    Collision {
        target: PathBuf,
        entry: Entry,
        reply: Sender<(Choice, bool)>,
        all: bool,
    },
    Risks {
        concerns: Vec<Concern>,
        reply: Sender<bool>,
    },
}

impl AskState {
    pub fn password(archive: PathBuf, wrong: bool, reply: Sender<Option<String>>) -> AskState {
        AskState::Password {
            archive,
            wrong,
            reply,
            text: String::new(),
            show: false,
            remember: false,
        }
    }
    pub fn collision(target: PathBuf, entry: Entry, reply: Sender<(Choice, bool)>) -> AskState {
        AskState::Collision {
            target,
            entry,
            reply,
            all: true,
        }
    }
}

impl From<Ask> for AskState {
    fn from(a: Ask) -> AskState {
        match a {
            Ask::Password { archive, wrong, reply } => AskState::password(archive, wrong, reply),
            Ask::Collision { target, entry, reply } => AskState::collision(target, entry, reply),
            Ask::Risks { concerns, reply } => AskState::Risks { concerns, reply },
        }
    }
}

/// Extract one or more archives to a chosen folder.
pub struct ExtractDlg {
    pub archives: Vec<PathBuf>,
    pub dest: String,
    /// Each archive into a folder next to it (batch).
    pub next_to_each: bool,
    pub folder: FolderMode,
    pub collision: Collision,
    pub open_after: bool,
    pub delete_after: bool,
    pub only: Option<Vec<usize>>,
    pub base: Option<String>,
    pub password: Option<String>,
}

impl ExtractDlg {
    pub fn new(archives: Vec<PathBuf>, s: &Settings) -> ExtractDlg {
        let next = archives.first().and_then(|a| a.parent()).map(|p| p.to_path_buf());
        // Next to the archive by default; Browse picks another place.
        let dest = next.or_else(|| s.last_dest.clone()).map(|p| p.display().to_string()).unwrap_or_default();
        ExtractDlg {
            next_to_each: archives.len() > 1,
            archives,
            dest,
            folder: s.folder_mode,
            collision: s.collision,
            open_after: s.open_folder_after,
            delete_after: s.delete_after,
            only: None,
            base: None,
            password: None,
        }
    }
}

/// Add dropped / chosen files to the open archive.
pub struct AddDlg {
    pub archive: PathBuf,
    pub base: String,
    pub paths: Vec<PathBuf>,
    pub password: Option<String>,
}

/// Convert an archive to another format.
pub struct ConvertDlg {
    pub src: PathBuf,
    pub password: Option<String>,
    pub format: Format,
    pub level: u32,
    pub new_password: String,
    pub delete_after: bool,
}

impl ConvertDlg {
    pub fn new(src: PathBuf, password: Option<String>, s: &Settings) -> ConvertDlg {
        ConvertDlg {
            src,
            password,
            format: Format::SevenZ,
            level: s.create.level,
            new_password: String::new(),
            delete_after: false,
        }
    }
    fn target(&self) -> PathBuf {
        let o = CreateOptions {
            format: self.format,
            ..Default::default()
        };
        crate::convert::target_for(&self.src, &o)
    }
}

fn file_card(ui: &mut Ui, title: &str, size: Option<u64>, when: Option<i64>) {
    let p = pal(ui);
    widgets::card(ui, |ui| {
        ui.label(RichText::new(title).font(semibold(13.5)).color(p.muted));
        ui.label(
            RichText::new(format!(
                "{}{}",
                size.map(human_size).unwrap_or_else(|| "size unknown".into()),
                when.map(|w| format!(" · {}", local_date_text(w))).unwrap_or_default()
            ))
            .color(p.text),
        );
    });
}

impl App {
    pub(super) fn ask_dialog(&mut self, ctx: &egui::Context) {
        let Some(ask) = &mut self.ask else { return };
        let p = pal_ctx(ctx);
        let mut done = false;
        let mut remember: Option<(String, PathBuf)> = None;
        let demo = self.demo;
        let offer_remember = self.settings.remember_passwords || demo;
        match ask {
            AskState::Password { archive, wrong, reply, text, show, remember: keep } => {
                let name = crate::util::file_name(archive);
                let mut answer: Option<Option<String>> = None;
                let m = egui::Modal::new(egui::Id::new("ask-password")).frame(widgets::modal_frame(&p)).show(ctx, |ui| {
                    ui.set_width(440.0);
                    widgets::dialog_title(ui, &Icon::LOCK.with("Password needed"), &name);
                    ui.add_space(6.0);
                    if *wrong {
                        widgets::note_card(ui, Icon::WARNING, p.danger, "That password did not work. Check Caps Lock and the keyboard language, and try again.");
                        ui.add_space(6.0);
                    } else {
                        widgets::para(ui, "This archive is encrypted. Enter its password.");
                    }
                    ui.add_space(4.0);
                    let r = ui
                        .horizontal(|ui| {
                            let r = ui.add(
                                egui::TextEdit::singleline(text)
                                    .password(!*show)
                                    .hint_text("Password")
                                    .desired_width(330.0)
                                    .font(regular(15.0)),
                            );
                            if widgets::icon_button(ui, if *show { Icon::HIDE } else { Icon::VIEW }, if *show { "Hide" } else { "Show" }).clicked() {
                                *show = !*show;
                            }
                            r
                        })
                        .inner;
                    if !r.has_focus() && text.is_empty() {
                        r.request_focus();
                    }
                    let enter = r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                    ui.add_space(4.0);
                    if offer_remember {
                        widgets::checkbox(ui, keep, "Remember this password (encrypted for your Windows account)");
                    }
                    ui.add_space(12.0);
                    widgets::button_row(ui, |ui| {
                        if widgets::primary_button(ui, "OK", !text.is_empty()).clicked() || (enter && !text.is_empty()) {
                            answer = Some(Some(text.clone()));
                        }
                        if widgets::ghost_button(ui, "Cancel").clicked() {
                            answer = Some(None);
                        }
                    });
                });
                if m.should_close() {
                    answer = Some(None);
                }
                if let Some(a) = answer {
                    if *keep {
                        if let Some(pw) = &a {
                            remember = Some((pw.clone(), archive.clone()));
                        }
                    }
                    let _ = reply.send(a);
                    done = true;
                }
            }
            AskState::Collision { target, entry, reply, all } => {
                let mut answer: Option<Choice> = None;
                let existing = std::fs::metadata(&*target).ok();
                let m = egui::Modal::new(egui::Id::new("ask-collision")).frame(widgets::modal_frame(&p)).show(ctx, |ui| {
                    ui.set_width(520.0);
                    widgets::dialog_title(ui, "This file already exists", &crate::util::file_name(target));
                    ui.add_space(6.0);
                    ui.columns(2, |c| {
                        let (size, when) = match &existing {
                            Some(m) if !demo => (Some(m.len()), m.modified().ok().map(crate::util::unix_of)),
                            _ => (Some(17_904), Some(1_741_000_000)),
                        };
                        file_card(&mut c[0], "Already there", size, when);
                        file_card(&mut c[1], "From the archive", entry.size, entry.modified);
                    });
                    ui.add_space(8.0);
                    widgets::checkbox(ui, all, "Do the same for the other files that exist");
                    ui.add_space(12.0);
                    widgets::button_row(ui, |ui| {
                        if widgets::primary_button(ui, "Replace", true).clicked() {
                            answer = Some(Choice::Overwrite);
                        }
                        if widgets::ghost_button(ui, "Keep both").on_hover_text("The new one gets a number: name (2).ext").clicked() {
                            answer = Some(Choice::Rename);
                        }
                        if widgets::ghost_button(ui, "Skip").clicked() {
                            answer = Some(Choice::Skip);
                        }
                        if widgets::ghost_button(ui, "Stop").clicked() {
                            answer = Some(Choice::Cancel);
                        }
                    });
                });
                if m.should_close() {
                    answer = Some(Choice::Skip);
                }
                if let Some(a) = answer {
                    let _ = reply.send((a, *all));
                    done = true;
                }
            }
            AskState::Risks { concerns, reply } => {
                let mut answer: Option<bool> = None;
                let m = egui::Modal::new(egui::Id::new("ask-risks")).frame(widgets::modal_frame(&p)).show(ctx, |ui| {
                    ui.set_width(500.0);
                    widgets::dialog_title(ui, &Icon::SHIELD.with("This archive looks unusual"), "");
                    ui.add_space(6.0);
                    for c in concerns.iter() {
                        let color = if c.needs_consent() { p.warn } else { p.info };
                        widgets::note_card(ui, Icon::WARNING, color, &c.text());
                        ui.add_space(4.0);
                    }
                    ui.add_space(4.0);
                    widgets::para(ui, "Archives built to fill a disk (\"zip bombs\") look like this. Extract only if you trust where it came from. The limits can be changed in Settings.");
                    ui.add_space(12.0);
                    widgets::button_row(ui, |ui| {
                        if widgets::primary_button(ui, "Don't extract", true).clicked() {
                            answer = Some(false);
                        }
                        if widgets::ghost_button(ui, "Extract anyway").clicked() {
                            answer = Some(true);
                        }
                    });
                });
                if m.should_close() {
                    answer = Some(false);
                }
                if let Some(a) = answer {
                    let _ = reply.send(a);
                    done = true;
                }
            }
        }
        if done {
            self.ask = None;
        }
        if let Some((pw, archive)) = remember {
            self.remember_password(&pw, &archive);
        }
    }

    pub(super) fn extract_dialog(&mut self, ctx: &egui::Context) {
        let Some(d) = &mut self.extract_dlg else { return };
        let p = pal_ctx(ctx);
        let mut go = false;
        let mut cancel = false;
        let mut browse = false;
        let m = egui::Modal::new(egui::Id::new("extract-dlg")).frame(widgets::modal_frame(&p)).show(ctx, |ui| {
            ui.set_width(560.0);
            let subtitle = if d.archives.len() == 1 {
                crate::util::file_name(&d.archives[0])
            } else {
                format!("{} archives", d.archives.len())
            };
            let title = if d.only.is_some() { "Extract the selected items" } else { "Extract" };
            widgets::dialog_title(ui, &Icon::DOWNLOAD.with(title), &subtitle);
            ui.add_space(8.0);
            if d.archives.len() > 1 {
                if widgets::radio(ui, d.next_to_each, "Next to each archive") {
                    d.next_to_each = true;
                }
                if widgets::radio(ui, !d.next_to_each, "All into one folder") {
                    d.next_to_each = false;
                }
                ui.add_space(4.0);
            }
            if !d.next_to_each || d.archives.len() == 1 {
                ui.label(RichText::new("Destination").font(semibold(13.5)));
                ui.horizontal(|ui| {
                    widgets::text_field(ui, &mut d.dest, "Folder", 430.0);
                    if widgets::ghost_button(ui, &Icon::FOLDER_OPEN.with("Browse")).clicked() {
                        browse = true;
                    }
                });
                ui.add_space(6.0);
            }
            ui.label(RichText::new("Folder for the files").font(semibold(13.5)));
            let opts = ["Smart (only when needed)", "Always a new folder", "Straight in"];
            let cur = match d.folder {
                FolderMode::Smart => 0,
                FolderMode::Always => 1,
                FolderMode::Never => 2,
            };
            if let Some(i) = widgets::segmented(ui, &opts, cur) {
                d.folder = [FolderMode::Smart, FolderMode::Always, FolderMode::Never][i];
            }
            ui.add_space(6.0);
            ui.label(RichText::new("When a file already exists").font(semibold(13.5)));
            let opts = ["Ask", "Replace", "Replace older", "Keep both", "Skip"];
            let all = [Collision::Ask, Collision::Overwrite, Collision::OverwriteOlder, Collision::Rename, Collision::Skip];
            let cur = all.iter().position(|c| *c == d.collision).unwrap_or(0);
            if let Some(i) = widgets::segmented(ui, &opts, cur) {
                d.collision = all[i];
            }
            ui.add_space(6.0);
            widgets::checkbox(ui, &mut d.open_after, "Open the folder when done");
            if d.only.is_none() {
                widgets::checkbox(ui, &mut d.delete_after, "Move the archive to the Recycle Bin after a clean extraction");
            }
            ui.add_space(12.0);
            widgets::button_row(ui, |ui| {
                let ok = d.next_to_each && d.archives.len() > 1 || !d.dest.trim().is_empty();
                if widgets::primary_button(ui, "Extract", ok).clicked() {
                    go = true;
                }
                if widgets::ghost_button(ui, "Cancel").clicked() {
                    cancel = true;
                }
            });
        });
        if m.should_close() {
            cancel = true;
        }
        if browse && !self.demo {
            if let Some(f) = rfd::FileDialog::new().set_title("Extract to").pick_folder() {
                if let Some(d) = &mut self.extract_dlg {
                    d.dest = f.display().to_string();
                }
            }
        }
        if cancel {
            self.extract_dlg = None;
            return;
        }
        if go {
            let d = self.extract_dlg.take().unwrap();
            if !d.next_to_each || d.archives.len() == 1 {
                self.settings.last_dest = Some(PathBuf::from(d.dest.trim()));
            }
            for a in &d.archives {
                let dest = if d.next_to_each && d.archives.len() > 1 {
                    a.parent().map(|p| p.to_path_buf()).unwrap_or_default()
                } else {
                    PathBuf::from(d.dest.trim())
                };
                let mut o = self.extract_options(&dest);
                o.folder = d.folder;
                o.collision = d.collision;
                o.only = d.only.clone();
                o.base = d.base.clone();
                o.password = d.password.clone();
                self.push_job(JobKind::Extract {
                    archive: a.clone(),
                    opts: o,
                    delete_after: d.delete_after && d.only.is_none(),
                    open_after: d.open_after,
                });
            }
        }
    }

    pub(super) fn add_dialog(&mut self, ctx: &egui::Context) {
        let Some(d) = &self.add_dlg else { return };
        let p = pal_ctx(ctx);
        let mut choice: Option<&str> = None;
        let archives = super::app::archives_only(&d.paths);
        let m = egui::Modal::new(egui::Id::new("add-dlg")).frame(widgets::modal_frame(&p)).show(ctx, |ui| {
            ui.set_width(480.0);
            widgets::dialog_title(ui, &Icon::ADD.with("Add to the archive?"), &crate::util::file_name(&d.archive));
            ui.add_space(6.0);
            let n = d.paths.len();
            let place = if d.base.is_empty() { "at the top of the archive".to_string() } else { format!("into \"{}\"", d.base) };
            widgets::para(ui, &format!("{n} item{} will be added {place}. Items with the same name are replaced.", if n == 1 { "" } else { "s" }));
            ui.add_space(4.0);
            for path in d.paths.iter().take(5) {
                let (r, _) = ui.allocate_exact_size(vec2(ui.available_width(), 20.0), Sense::hover());
                widgets::text_in(ui, r, &format!("•  {}", crate::util::file_name(path)), regular(13.0), p.muted);
            }
            if d.paths.len() > 5 {
                ui.label(RichText::new(format!("…and {} more", d.paths.len() - 5)).color(p.faint));
            }
            ui.add_space(12.0);
            widgets::button_row(ui, |ui| {
                if widgets::primary_button(ui, "Add", true).clicked() {
                    choice = Some("add");
                }
                if !archives.is_empty() && widgets::ghost_button(ui, "Open them instead").clicked() {
                    choice = Some("open");
                }
                if widgets::ghost_button(ui, "Cancel").clicked() {
                    choice = Some("cancel");
                }
            });
        });
        if m.should_close() {
            choice = Some("cancel");
        }
        match choice {
            Some("add") => {
                let d = self.add_dlg.take().unwrap();
                let opts = CreateOptions {
                    password: None,
                    ..self.settings.create.clone()
                };
                self.push_job(JobKind::Change {
                    archive: d.archive,
                    inputs: d.paths,
                    base: (!d.base.is_empty()).then_some(d.base),
                    remove: Vec::new(),
                    opts,
                    password: d.password,
                });
            }
            Some("open") => {
                let d = self.add_dlg.take().unwrap();
                self.handle_verb("open", d.paths);
            }
            Some(_) => self.add_dlg = None,
            None => {}
        }
    }

    pub(super) fn convert_dialog(&mut self, ctx: &egui::Context) {
        let Some(d) = &mut self.convert_dlg else { return };
        let p = pal_ctx(ctx);
        let mut go = false;
        let mut cancel = false;
        let m = egui::Modal::new(egui::Id::new("convert-dlg")).frame(widgets::modal_frame(&p)).show(ctx, |ui| {
            ui.set_width(520.0);
            widgets::dialog_title(ui, &Icon::REFRESH.with("Convert"), &crate::util::file_name(&d.src));
            ui.add_space(8.0);
            ui.label(RichText::new("New format").font(semibold(13.5)));
            let fmts = [Format::Zip, Format::SevenZ, Format::TarGz, Format::TarXz, Format::TarZst];
            let labels: Vec<&str> = fmts.iter().map(|f| f.label()).collect();
            let cur = fmts.iter().position(|f| *f == d.format).unwrap_or(1);
            if let Some(i) = widgets::segmented(ui, &labels, cur) {
                d.format = fmts[i];
            }
            ui.add_space(6.0);
            ui.label(RichText::new(format!("Compression level: {}", d.level)).font(semibold(13.5)));
            ui.spacing_mut().slider_width = 420.0;
            ui.add(egui::Slider::new(&mut d.level, 0..=9).show_value(false));
            if d.format.supports_password() {
                ui.add_space(6.0);
                ui.label(RichText::new("Password for the new archive (optional)").font(semibold(13.5)));
                ui.add(egui::TextEdit::singleline(&mut d.new_password).password(true).desired_width(300.0));
            }
            ui.add_space(6.0);
            widgets::checkbox(ui, &mut d.delete_after, "Move the original to the Recycle Bin afterwards");
            ui.add_space(6.0);
            let (r, _) = ui.allocate_exact_size(vec2(ui.available_width(), 20.0), Sense::hover());
            widgets::text_in(ui, r, &format!("Saved as {}", d.target().display()), regular(12.5), p.muted);
            ui.add_space(12.0);
            widgets::button_row(ui, |ui| {
                if widgets::primary_button(ui, "Convert", true).clicked() {
                    go = true;
                }
                if widgets::ghost_button(ui, "Cancel").clicked() {
                    cancel = true;
                }
            });
        });
        if m.should_close() {
            cancel = true;
        }
        if cancel {
            self.convert_dlg = None;
        } else if go {
            let d = self.convert_dlg.take().unwrap();
            let target = d.target();
            let opts = CreateOptions {
                format: d.format,
                level: d.level,
                password: (!d.new_password.is_empty()).then(|| d.new_password.clone()),
                split: None,
                sfx: false,
                excludes: Vec::new(),
                ..self.settings.create.clone()
            };
            self.push_job(JobKind::Convert {
                src: d.src,
                target,
                opts,
                password: d.password,
                delete_after: d.delete_after,
            });
            let _ = Tab::Queue;
        }
    }
}
