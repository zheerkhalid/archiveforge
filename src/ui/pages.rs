//! The pages: Home, Create, Queue, Tools, Passwords and Settings.

use super::app::{App, Msg, Tab};
use super::theme::{pal, regular, semibold, Icon};
use super::widgets;
use crate::context_menu::{self, Integration, MenuStatus, RealRegistry};
use crate::create::{CreateOptions, SevenMethod, Solid, ZipMethod, SPLIT_PRESETS};
use crate::extract::{Collision, FolderMode};
use crate::jobs::{JobKind, JobResult, JobState, JobView};
use crate::model::{Control, Format};
use crate::settings::{Settings, ThemeChoice};
use crate::util::{human_duration, human_size};
use eframe::egui::{self, vec2, Align, CornerRadius, Layout, RichText, Sense, Stroke, Ui};
use std::path::PathBuf;

/// The Create page's form.
pub struct CreateForm {
    pub inputs: Vec<PathBuf>,
    pub target: String,
    /// Set by hand: no longer follows the inputs and format.
    pub target_edited: bool,
    pub opts: CreateOptions,
    pub password: String,
    pub confirm: String,
    pub show_password: bool,
    /// 0: one file, 1..=presets, last: custom.
    pub split_choice: usize,
    pub custom_split: String,
    pub excludes: String,
    pub email: bool,
}

impl CreateForm {
    pub fn new(s: &Settings) -> CreateForm {
        CreateForm {
            inputs: Vec::new(),
            target: String::new(),
            target_edited: false,
            opts: CreateOptions {
                password: None,
                split: None,
                sfx: false,
                ..s.create.clone()
            },
            password: String::new(),
            confirm: String::new(),
            show_password: false,
            split_choice: 0,
            custom_split: human_size(s.custom_split).replace(' ', ""),
            excludes: s.create.excludes.join(", "),
            email: false,
        }
    }

    pub fn add_inputs(&mut self, paths: Vec<PathBuf>) {
        for p in paths {
            if !self.inputs.contains(&p) {
                self.inputs.push(p);
            }
        }
        self.suggest_target();
    }

    pub fn suggest_target(&mut self) {
        if self.target_edited || self.inputs.is_empty() {
            if self.inputs.is_empty() && !self.target_edited {
                self.target.clear();
            }
            return;
        }
        let mut t = crate::create::suggest_name(&self.inputs, self.opts.format);
        if self.opts.sfx {
            t = t.with_extension("exe");
        }
        self.target = t.display().to_string();
    }

    fn split(&self) -> Result<Option<u64>, String> {
        match self.split_choice {
            0 => Ok(None),
            i if i <= SPLIT_PRESETS.len() => Ok(Some(SPLIT_PRESETS[i - 1].1)),
            _ => crate::util::parse_size(&self.custom_split)
                .filter(|s| *s >= 64 * 1024)
                .map(Some)
                .ok_or_else(|| "Type a part size such as 50 MB or 1.5 GB (at least 64 KB).".to_string()),
        }
    }

    /// Why Create cannot run yet, if it cannot.
    fn problem(&self) -> Option<String> {
        if self.inputs.is_empty() {
            return Some("Add files or folders to pack.".into());
        }
        if self.target.trim().is_empty() {
            return Some("Choose where to save the archive.".into());
        }
        if !self.password.is_empty() && self.password != self.confirm {
            return Some("The two passwords are different.".into());
        }
        if let Err(e) = self.split() {
            return Some(e);
        }
        if self.opts.format.single_stream() && (self.inputs.len() != 1 || self.inputs[0].is_dir()) {
            return Some(format!(
                ".{} holds a single file; choose tar.{} for folders or several files.",
                self.opts.format.extension(),
                self.opts.format.extension()
            ));
        }
        None
    }
}

fn section(ui: &mut Ui, title: &str) {
    ui.add_space(4.0);
    ui.label(RichText::new(title).font(semibold(14.0)));
    ui.add_space(2.0);
}

impl App {
    // ----------------------------------------------------------------------------------
    // Home
    // ----------------------------------------------------------------------------------

    pub(super) fn home_page(&mut self, ui: &mut Ui) {
        let p = pal(ui);
        App::page_header(ui, "ArchiveForge", "Open, extract and create archives, safely.", |_| {});
        ui.add_space(6.0);
        let mut act: Option<&str> = None;
        ui.columns(3, |c| {
            let tiles: [(Icon, &str, &str, &str); 3] = [
                (Icon::FOLDER_OPEN, "Open an archive", "Browse it like a folder, preview files, take out what you need.", "open"),
                (Icon::ADD, "Create an archive", "zip, 7z or tar, with a password, split into parts or self-extracting.", "create"),
                (Icon::DOWNLOAD, "Extract several", "Pick many archives and unpack each next to itself.", "batch"),
            ];
            for (ui, (icon, title, text, key)) in c.iter_mut().zip(tiles) {
                let (rect, resp) = ui.allocate_exact_size(vec2(ui.available_width(), 132.0), Sense::click());
                let fill = if resp.hovered() { p.hover } else { p.card };
                ui.painter().rect(rect, CornerRadius::same(12), fill, Stroke::new(1.0_f32, p.border), egui::StrokeKind::Inside);
                ui.painter().text(rect.left_top() + vec2(20.0, 30.0), egui::Align2::LEFT_CENTER, icon.glyph(), regular(24.0), p.accent);
                ui.painter().text(rect.left_top() + vec2(20.0, 66.0), egui::Align2::LEFT_CENTER, title, semibold(16.0), p.text);
                let g = ui.painter().layout(text.to_string(), regular(13.0), p.muted, rect.width() - 40.0);
                ui.painter().galley(rect.left_top() + vec2(20.0, 82.0), g, p.muted);
                if resp.clicked() {
                    act = Some(key);
                }
            }
        });
        ui.add_space(14.0);
        ui.columns(2, |c| {
            widgets::card(&mut c[0], |ui| {
                ui.label(RichText::new("Recent archives").font(semibold(15.0)));
                ui.add_space(4.0);
                let recent: Vec<PathBuf> = if self.demo {
                    vec![
                        PathBuf::from(r"C:\Users\Demo\Downloads\Project Atlas.zip"),
                        PathBuf::from(r"C:\Users\Demo\Downloads\Dataset 2024.tar.zst"),
                        PathBuf::from(r"C:\Users\Demo\Downloads\وێنەکانی هاوین.rar"),
                    ]
                } else {
                    self.settings.recent.clone()
                };
                if recent.is_empty() {
                    widgets::para(ui, "Archives you open appear here. You can also drop an archive anywhere on this window.");
                }
                for path in recent.iter().take(8) {
                    let (rect, resp) = ui.allocate_exact_size(vec2(ui.available_width(), 30.0), Sense::click());
                    if resp.hovered() {
                        ui.painter().rect_filled(rect, CornerRadius::same(6), p.hover);
                    }
                    ui.painter().text(rect.left_center() + vec2(14.0, 0.0), egui::Align2::CENTER_CENTER, Icon::ZIP.glyph(), regular(14.0), p.accent);
                    let r = egui::Rect::from_min_max(rect.left_top() + vec2(32.0, 0.0), rect.right_bottom() - vec2(6.0, 0.0));
                    widgets::text_in(ui, r, &crate::util::file_name(path), regular(14.0), p.text);
                    if resp.on_hover_text(path.display().to_string()).clicked() {
                        if self.demo {
                            self.browser = Some(super::browse::Browser::new(crate::demo::archive(), None));
                            self.tab = Tab::Browse;
                        } else if path.exists() {
                            self.open_archive(path.clone());
                        } else {
                            self.toast(format!("\"{}\" is no longer there.", path.display()), true);
                        }
                    }
                }
            });
            widgets::card(&mut c[1], |ui| {
                ui.label(RichText::new("Reads and writes").font(semibold(15.0)));
                ui.add_space(4.0);
                let lines = [
                    ("Open", "zip, 7z, RAR 4/5, tar, gz, bz2, xz, zst, lz4, cab, ISO, split parts (.001, .z01, .part1.rar) and self-extracting .exe"),
                    ("Create", "zip (AES-256), 7z (AES-256, hidden names), tar with gz / bz2 / xz / zst / lz4, and single-file gz / bz2 / xz / zst / lz4"),
                    ("Safety", "Blocks paths that leave the destination, never creates links, checks for zip bombs, keeps the \"downloaded from the internet\" mark"),
                ];
                for (k, v) in lines {
                    ui.horizontal_top(|ui| {
                        let (r, _) = ui.allocate_exact_size(vec2(56.0, 18.0), Sense::hover());
                        ui.painter().text(r.left_center(), egui::Align2::LEFT_CENTER, k, semibold(13.0), p.accent);
                        ui.add(egui::Label::new(RichText::new(v).size(13.0).color(p.muted)).wrap());
                    });
                    ui.add_space(4.0);
                }
            });
        });
        match act {
            Some("open") => self.pick_archive(),
            Some("create") => self.tab = Tab::Create,
            Some("batch") => self.batch_extract(),
            _ => {}
        }
    }

    pub(super) fn batch_extract(&mut self) {
        if self.demo {
            self.demo_toast();
            return;
        }
        if let Some(files) = rfd::FileDialog::new()
            .set_title("Choose archives to extract")
            .add_filter("Archives", super::app::ARCHIVE_EXTENSIONS)
            .pick_files()
        {
            let arcs = super::app::archives_only(&files);
            if arcs.is_empty() {
                self.toast("None of those files is an archive ArchiveForge can open.", true);
            } else {
                self.extract_dlg = Some(super::dialogs::ExtractDlg::new(arcs, &self.settings));
            }
        }
    }

    // ----------------------------------------------------------------------------------
    // Create
    // ----------------------------------------------------------------------------------

    pub(super) fn create_page(&mut self, ui: &mut Ui) {
        let p = pal(ui);
        let mut start = false;
        let mut pick_files = false;
        let mut pick_folder = false;
        let mut pick_target = false;
        App::page_header(ui, "Create an archive", "Add files and folders, choose a format, and pack.", |_| {});
        egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
            let f = &mut self.create;
            ui.columns(2, |c| {
                // Left: what goes in, and where it goes.
                widgets::card(&mut c[0], |ui| {
                    ui.horizontal(|ui| {
                        ui.label(RichText::new("Items").font(semibold(15.0)));
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if widgets::ghost_button(ui, &Icon::FOLDER.with("Folder")).clicked() {
                                pick_folder = true;
                            }
                            if widgets::ghost_button(ui, &Icon::ADD.with("Files")).clicked() {
                                pick_files = true;
                            }
                        });
                    });
                    ui.add_space(4.0);
                    if f.inputs.is_empty() {
                        widgets::para(ui, "Add files and folders, or drop them on this window.");
                    }
                    let mut remove = None;
                    for (i, path) in f.inputs.iter().enumerate() {
                        let (rect, resp) = ui.allocate_exact_size(vec2(ui.available_width(), 28.0), Sense::hover());
                        if resp.hovered() {
                            ui.painter().rect_filled(rect, CornerRadius::same(6), p.hover);
                        }
                        let icon = if path.is_dir() || path.extension().is_none() { Icon::FOLDER } else { Icon::PAGE };
                        ui.painter().text(rect.left_center() + vec2(12.0, 0.0), egui::Align2::CENTER_CENTER, icon.glyph(), regular(14.0), p.accent);
                        let r = egui::Rect::from_min_max(rect.left_top() + vec2(28.0, 0.0), rect.right_bottom() - vec2(34.0, 0.0));
                        widgets::text_in(ui, r, &path.display().to_string(), regular(13.5), p.text);
                        let x = egui::Rect::from_center_size(rect.right_center() - vec2(16.0, 0.0), vec2(24.0, 24.0));
                        if ui.put(x, egui::Button::new(RichText::new(Icon::CLOSE.glyph()).size(11.0).color(p.muted)).frame(false)).on_hover_text("Remove from the list").clicked() {
                            remove = Some(i);
                        }
                    }
                    if let Some(i) = remove {
                        f.inputs.remove(i);
                        f.suggest_target();
                    }
                    ui.add_space(10.0);
                    section(ui, "Save as");
                    ui.horizontal(|ui| {
                        let w = ui.available_width() - 104.0;
                        if widgets::text_field(ui, &mut f.target, "Archive file", w).changed() {
                            f.target_edited = true;
                        }
                        if widgets::ghost_button(ui, "Browse").clicked() {
                            pick_target = true;
                        }
                    });
                    ui.add_space(8.0);
                    section(ui, "Leave out");
                    let w = ui.available_width();
                    widgets::text_field(ui, &mut f.excludes, "Patterns, e.g. *.tmp, node_modules/, .git/", w);
                    ui.add_space(2.0);
                    widgets::checkbox(ui, &mut f.opts.skip_hidden, "Leave out hidden and system files");
                    widgets::checkbox(ui, &mut f.opts.keep_dates, "Store file dates");
                });

                // Right: format and options.
                widgets::card(&mut c[1], |ui| {
                    ui.label(RichText::new("Format").font(semibold(15.0)));
                    ui.add_space(4.0);
                    let main = [Format::Zip, Format::SevenZ, Format::TarGz, Format::TarXz, Format::TarZst];
                    let labels = ["zip", "7z", "tar.gz", "tar.xz", "tar.zst"];
                    let cur = main.iter().position(|x| *x == f.opts.format).unwrap_or(usize::MAX);
                    let mut changed = false;
                    if let Some(i) = widgets::segmented(ui, &labels, cur) {
                        f.opts.format = main[i];
                        changed = true;
                    }
                    ui.horizontal(|ui| {
                        ui.label(RichText::new("More:").color(p.muted));
                        egui::ComboBox::from_id_salt("more-formats")
                            .selected_text(if cur == usize::MAX { f.opts.format.label().to_string() } else { "Other formats".into() })
                            .show_ui(ui, |ui| {
                                for fm in [Format::Tar, Format::TarBz2, Format::TarLz4, Format::Gz, Format::Bz2, Format::Xz, Format::Zst, Format::Lz4] {
                                    if ui.selectable_label(f.opts.format == fm, fm.label()).clicked() {
                                        f.opts.format = fm;
                                        changed = true;
                                    }
                                }
                            });
                    });
                    if changed {
                        if !f.opts.format.supports_password() {
                            f.password.clear();
                            f.confirm.clear();
                        }
                        if !matches!(f.opts.format, Format::Zip | Format::SevenZ) {
                            f.opts.sfx = false;
                        }
                        if !f.target_edited {
                            f.suggest_target();
                        } else if let Some(stem) = strip_archive_ext(&f.target) {
                            f.target = format!("{stem}.{}", if f.opts.sfx { "exe" } else { f.opts.format.extension() });
                        }
                    }
                    ui.add_space(8.0);
                    ui.horizontal(|ui| {
                        ui.label(RichText::new("Compression").font(semibold(14.0)));
                        ui.label(RichText::new(level_name(f.opts.level)).color(p.muted));
                    });
                    ui.spacing_mut().slider_width = (ui.available_width() - 20.0).min(420.0);
                    ui.add(egui::Slider::new(&mut f.opts.level, 0..=9).show_value(false));
                    if f.opts.format == Format::Zip {
                        ui.horizontal(|ui| {
                            ui.label(RichText::new("Method").color(p.muted));
                            egui::ComboBox::from_id_salt("zip-method").selected_text(f.opts.zip_method.label()).show_ui(ui, |ui| {
                                for m in ZipMethod::ALL {
                                    ui.selectable_value(&mut f.opts.zip_method, m, m.label());
                                }
                            });
                        });
                    }
                    if f.opts.format == Format::SevenZ {
                        ui.horizontal(|ui| {
                            ui.label(RichText::new("Method").color(p.muted));
                            egui::ComboBox::from_id_salt("7z-method").selected_text(f.opts.sevenz_method.label()).show_ui(ui, |ui| {
                                for m in SevenMethod::ALL {
                                    ui.selectable_value(&mut f.opts.sevenz_method, m, m.label());
                                }
                            });
                        });
                        ui.horizontal(|ui| {
                            ui.label(RichText::new("Solid").color(p.muted));
                            let opts = ["Off", "64 MB blocks", "Whole archive"];
                            let cur = match f.opts.solid {
                                Solid::Off => 0,
                                Solid::Block(_) => 1,
                                Solid::Whole => 2,
                            };
                            if let Some(i) = widgets::segmented(ui, &opts, cur) {
                                f.opts.solid = [Solid::Off, Solid::Block(64 * 1024 * 1024), Solid::Whole][i];
                            }
                        })
                        .response
                        .on_hover_text("Solid packs similar files together for a smaller archive; taking out one file then reads the files before it.");
                    }
                    ui.horizontal(|ui| {
                        ui.label(RichText::new("Threads").color(p.muted));
                        let max = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(8);
                        let label = if f.opts.threads == 0 { format!("All ({max})") } else { f.opts.threads.to_string() };
                        egui::ComboBox::from_id_salt("threads").selected_text(label).show_ui(ui, |ui| {
                            ui.selectable_value(&mut f.opts.threads, 0, format!("All ({max})"));
                            for n in 1..=max.min(32) {
                                ui.selectable_value(&mut f.opts.threads, n, n.to_string());
                            }
                        });
                    });

                    ui.add_space(8.0);
                    section(ui, "Password");
                    if f.opts.format.supports_password() {
                        ui.horizontal(|ui| {
                            ui.add(egui::TextEdit::singleline(&mut f.password).password(!f.show_password).hint_text("No password").desired_width(220.0));
                            ui.add(egui::TextEdit::singleline(&mut f.confirm).password(!f.show_password).hint_text("Again").desired_width(160.0));
                            if widgets::icon_button(ui, if f.show_password { Icon::HIDE } else { Icon::VIEW }, "Show or hide").clicked() {
                                f.show_password = !f.show_password;
                            }
                        });
                        if f.opts.format == Format::SevenZ {
                            widgets::checkbox_enabled(ui, &mut f.opts.encrypt_names, "Hide file names too", !f.password.is_empty());
                        }
                        if !f.password.is_empty() {
                            ui.label(RichText::new("AES-256. Keep the password safe: there is no way to recover it.").size(12.5).color(p.muted));
                        }
                    } else {
                        ui.label(RichText::new("Only zip and 7z archives can have a password.").color(p.muted));
                    }

                    ui.add_space(8.0);
                    section(ui, "Split into parts");
                    let mut names = vec!["One file".to_string()];
                    names.extend(SPLIT_PRESETS.iter().map(|(n, _)| n.to_string()));
                    names.push("Custom size".into());
                    egui::ComboBox::from_id_salt("split").selected_text(names[f.split_choice.min(names.len() - 1)].clone()).width(260.0).show_ui(ui, |ui| {
                        for (i, n) in names.iter().enumerate() {
                            ui.selectable_value(&mut f.split_choice, i, n);
                        }
                    });
                    if f.split_choice == names.len() - 1 {
                        ui.add(egui::TextEdit::singleline(&mut f.custom_split).hint_text("e.g. 250 MB").desired_width(140.0));
                    }
                    if f.split_choice > 0 {
                        f.opts.sfx = false;
                        ui.label(RichText::new("Parts are named .001, .002, … and open from any part.").size(12.5).color(p.muted));
                    }
                    ui.add_space(6.0);
                    let sfx_ok = matches!(f.opts.format, Format::Zip | Format::SevenZ) && f.split_choice == 0;
                    let before = f.opts.sfx;
                    widgets::checkbox_enabled(ui, &mut f.opts.sfx, "Self-extracting program (.exe)", sfx_ok);
                    if before != f.opts.sfx {
                        if let Some(stem) = strip_archive_ext(&f.target) {
                            f.target = format!("{stem}.{}", if f.opts.sfx { "exe" } else { f.opts.format.extension() });
                        }
                    }
                    if f.opts.sfx {
                        ui.label(RichText::new("Opens on any Windows PC without ArchiveForge and asks where to unpack.").size(12.5).color(p.muted));
                    }
                    widgets::checkbox_enabled(ui, &mut f.email, "Email it when done", f.split_choice == 0);
                });
            });
            ui.add_space(12.0);
            let problem = self.create.problem();
            widgets::row(ui, 40.0, |ui| {
                if widgets::primary_button(ui, &Icon::ZIP.with("Create archive"), problem.is_none()).clicked() {
                    start = true;
                }
                if let Some(pr) = &problem {
                    ui.label(RichText::new(pr).color(p.muted));
                } else if let Ok(Some(s)) = self.create.split() {
                    ui.label(RichText::new(format!("Parts of {}", human_size(s))).color(p.muted));
                }
            });
        });
        if pick_files && !self.demo {
            if let Some(files) = rfd::FileDialog::new().set_title("Add files").pick_files() {
                self.create.add_inputs(files);
            }
        }
        if pick_folder && !self.demo {
            if let Some(d) = rfd::FileDialog::new().set_title("Add a folder").pick_folder() {
                self.create.add_inputs(vec![d]);
            }
        }
        if (pick_files || pick_folder || pick_target) && self.demo {
            self.demo_toast();
        }
        if pick_target && !self.demo {
            let ext = if self.create.opts.sfx { "exe" } else { self.create.opts.format.extension() };
            let mut d = rfd::FileDialog::new().set_title("Save the archive as").add_filter(self.create.opts.format.label(), &[ext]);
            let current = PathBuf::from(&self.create.target);
            if let Some(parent) = current.parent().filter(|p| p.is_dir()) {
                d = d.set_directory(parent);
            }
            if let Some(name) = current.file_name() {
                d = d.set_file_name(name.to_string_lossy());
            }
            if let Some(t) = d.save_file() {
                self.create.target = t.display().to_string();
                self.create.target_edited = true;
            }
        }
        if start {
            self.start_create();
        }
    }

    fn start_create(&mut self) {
        let f = &self.create;
        let mut opts = f.opts.clone();
        opts.password = (!f.password.is_empty()).then(|| f.password.clone());
        opts.split = f.split().ok().flatten();
        opts.excludes = f.excludes.split([',', ';', '\n']).map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect();
        if let Err(e) = crate::create::Excludes::new(&opts.excludes) {
            self.toast(e.to_string(), true);
            return;
        }
        // A bare name goes next to the first item, not into the folder the
        // program happens to run in.
        let mut target = PathBuf::from(f.target.trim());
        if target.is_relative() {
            if let Some(dir) = f.inputs.first().and_then(|p| p.parent()) {
                target = dir.join(target);
            }
        }
        let d = super::dialogs::ExistsDlg {
            target,
            inputs: f.inputs.clone(),
            email: f.email && opts.split.is_none(),
            opts,
        };
        if !self.demo && super::dialogs::ExistsDlg::in_the_way(&d.target, d.opts.split.is_some()) {
            self.exists_dlg = Some(d);
            return;
        }
        self.push_created(JobKind::Create { target: d.target, inputs: d.inputs, opts: d.opts, email: d.email });
    }

    /// Queues what the Create page made and empties its form.
    pub(super) fn push_created(&mut self, kind: JobKind) {
        if let JobKind::Create { opts, .. } | JobKind::Change { opts, .. } = &kind {
            let opts = opts.clone();
            self.remember_create_defaults(&opts);
        }
        self.push_job(kind);
        if !self.demo {
            self.create.inputs.clear();
            self.create.target.clear();
            self.create.target_edited = false;
            self.create.password.clear();
            self.create.confirm.clear();
        }
    }

    fn remember_create_defaults(&mut self, opts: &CreateOptions) {
        let mut keep = opts.clone();
        keep.password = None;
        keep.split = None;
        keep.sfx = false;
        self.settings.create = keep;
        if let Ok(Some(s)) = self.create.split() {
            if self.create.split_choice > SPLIT_PRESETS.len() {
                self.settings.custom_split = s;
            }
        }
    }

    // ----------------------------------------------------------------------------------
    // Queue
    // ----------------------------------------------------------------------------------

    pub(super) fn queue_page(&mut self, ui: &mut Ui) {
        let p = pal(ui);
        let jobs = self.jobs_view();
        let any_done = jobs.iter().any(|j| j.state.finished());
        let mut clear = false;
        App::page_header(ui, "Queue", "Jobs run one after another. Pause or cancel any time.", |ui| {
            if any_done && widgets::ghost_button(ui, "Clear finished").clicked() {
                clear = true;
            }
        });
        if clear {
            if self.demo {
                self.demo_jobs.retain(|j| !j.state.finished());
            } else {
                self.queue.clear_finished();
            }
        }
        if jobs.is_empty() {
            widgets::empty_state(ui, Icon::QUEUE, p.faint, "Nothing in the queue", "Extracting, creating, testing and converting show their progress here.");
            return;
        }
        egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
            for j in jobs.iter().rev() {
                self.job_card(ui, j);
                ui.add_space(8.0);
            }
        });
    }

    fn job_card(&mut self, ui: &mut Ui, j: &JobView) {
        let p = pal(ui);
        let mut act: Option<&str> = None;
        widgets::card(ui, |ui| {
            ui.horizontal(|ui| {
                let (icon, color) = match &j.state {
                    JobState::Queued => (Icon::CLOCK, p.faint),
                    JobState::Running => (if j.paused { Icon::PAUSE } else { Icon::PLAY }, p.accent),
                    JobState::Done if j.is_problem() => (Icon::WARNING, p.warn),
                    JobState::Done => (Icon::DONE, p.ok),
                    JobState::Failed(_) => (Icon::ERROR, p.danger),
                    JobState::Cancelled => (Icon::STOP, p.faint),
                };
                ui.label(RichText::new(icon.glyph()).size(18.0).color(color));
                ui.vertical(|ui| {
                    ui.spacing_mut().item_spacing.y = 2.0;
                    let (r, _) = ui.allocate_exact_size(vec2((ui.available_width() - 260.0).max(200.0), 22.0), Sense::hover());
                    widgets::text_in(ui, r, &j.title, semibold(15.0), p.text);
                    let line = match &j.state {
                        JobState::Running if j.paused => "Paused".to_string(),
                        JobState::Running => {
                            let mut s = format!("{} of {}", human_size(j.done), human_size(j.total));
                            if j.speed > 0.0 {
                                s += &format!(" · {}/s", human_size(j.speed as u64));
                            }
                            if let Some(eta) = j.eta {
                                s += &format!(" · {} left", human_duration(eta));
                            }
                            s
                        }
                        _ => j.outcome(),
                    };
                    let (r, _) = ui.allocate_exact_size(vec2((ui.available_width() - 260.0).max(200.0), 18.0), Sense::hover());
                    widgets::text_in(ui, r, &line, regular(13.0), if j.is_problem() { p.warn } else { p.muted });
                });
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| match &j.state {
                    JobState::Queued => {
                        if widgets::icon_button(ui, Icon::CLOSE, "Remove from the queue").clicked() {
                            act = Some("cancel");
                        }
                    }
                    JobState::Running => {
                        if widgets::icon_button(ui, Icon::STOP, "Cancel").clicked() {
                            act = Some("cancel");
                        }
                        let (icon, tip) = if j.paused { (Icon::PLAY, "Resume") } else { (Icon::PAUSE, "Pause") };
                        if widgets::icon_button(ui, icon, tip).clicked() {
                            act = Some("pause");
                        }
                    }
                    JobState::Done => {
                        if let Some(target) = job_output(j) {
                            if widgets::ghost_button(ui, &Icon::FOLDER_OPEN.with("Show")).clicked() {
                                act = Some("show");
                            }
                            let _ = target;
                        }
                    }
                    _ => {}
                });
            });
            if j.state == JobState::Running {
                ui.add_space(4.0);
                let (rect, _) = ui.allocate_exact_size(vec2(ui.available_width(), 6.0), Sense::hover());
                ui.painter().rect_filled(rect, CornerRadius::same(3), p.hover);
                let mut fill = rect;
                fill.set_width(rect.width() * j.fraction.clamp(0.0, 1.0));
                ui.painter().rect_filled(fill, CornerRadius::same(3), if j.paused { p.faint } else { p.accent });
                if !j.current.is_empty() {
                    let (r, _) = ui.allocate_exact_size(vec2(ui.available_width(), 18.0), Sense::hover());
                    widgets::text_in(ui, r, &j.current, regular(12.5), p.faint);
                }
            }
            // Details of problems.
            if let Some(JobResult::Extracted(r)) = &j.result {
                let list: Vec<String> = r
                    .blocked
                    .iter()
                    .map(|(a, b)| format!("Blocked: {a} ({b})"))
                    .chain(r.links.iter().map(|l| format!("Link not created: {l}")))
                    .chain(r.errors.iter().map(|(a, b)| format!("Failed: {a}: {b}")))
                    .collect();
                problem_list(ui, j.id, &list);
            }
            if let Some(JobResult::Tested(t)) = &j.result {
                let list: Vec<String> = t.failed.iter().map(|(a, b)| format!("{a}: {b}")).collect();
                problem_list(ui, j.id, &list);
            }
            if let Some(JobResult::Repaired(r)) = &j.result {
                let list: Vec<String> = r.lost.iter().map(|(a, b)| format!("Lost: {a} ({b})")).collect();
                problem_list(ui, j.id, &list);
            }
            if let Some(JobResult::Created(c) | JobResult::Changed(c)) = &j.result {
                problem_list(ui, j.id, &c.skipped);
            }
            if let Some(JobResult::Sums(s)) = &j.result {
                for x in s {
                    ui.label(RichText::new(format!("SHA-256 {}", x.sha256)).monospace().size(12.0).color(p.muted));
                }
            }
        });
        match act {
            Some("cancel") => {
                if self.demo {
                    self.demo_toast();
                } else {
                    self.queue.cancel(j.id);
                }
            }
            Some("pause") => {
                if self.demo {
                    if let Some(d) = self.demo_jobs.iter_mut().find(|x| x.id == j.id) {
                        d.paused = !d.paused;
                    }
                } else {
                    self.queue.set_paused(j.id, !j.paused);
                }
            }
            Some("show") => {
                if let Some(t) = job_output(j) {
                    if t.is_dir() {
                        if self.demo {
                            self.demo_toast();
                        } else if let Err(e) = crate::sys::open(&t.to_string_lossy()) {
                            self.toast(e, true);
                        }
                    } else {
                        self.show_in_explorer(&t);
                    }
                }
            }
            _ => {}
        }
    }

    // ----------------------------------------------------------------------------------
    // Tools
    // ----------------------------------------------------------------------------------

    pub(super) fn tools_page(&mut self, ui: &mut Ui) {
        let p = pal(ui);
        App::page_header(ui, "Tools", "Test, convert, repair and check archives and files.", |_| {});
        let mut act: Option<&str> = None;
        egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
            ui.columns(2, |c| {
                let tools: [(usize, Icon, &str, &str, &str); 4] = [
                    (0, Icon::CHECK, "Test archives", "Reads every file and checks its checksum, without writing anything.", "test"),
                    (1, Icon::REFRESH, "Convert", "Turn a zip into a 7z, a RAR into a zip, a tar.gz into a 7z…", "convert"),
                    (0, Icon::REPAIR, "Repair a zip", "Rescues the readable files of a damaged or cut-off zip into a new one. The original is left as it is.", "repair"),
                    (1, Icon::FINGERPRINT, "Checksums", "CRC32, SHA-256 and BLAKE3 of files, to compare with a published value.", "hash"),
                ];
                for (col, icon, title, text, key) in tools {
                    widgets::card(&mut c[col], |ui| {
                        ui.horizontal(|ui| {
                            ui.label(RichText::new(icon.glyph()).size(20.0).color(p.accent));
                            ui.label(RichText::new(title).font(semibold(16.0)));
                        });
                        ui.add(egui::Label::new(RichText::new(text).color(p.muted)).wrap());
                        ui.add_space(4.0);
                        if widgets::ghost_button(ui, "Choose…").clicked() {
                            act = Some(key);
                        }
                    });
                    c[col].add_space(10.0);
                }
                widgets::card(&mut c[0], |ui| {
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(Icon::DOWNLOAD.glyph()).size(20.0).color(p.accent));
                        ui.label(RichText::new("Extract several archives").font(semibold(16.0)));
                    });
                    ui.add(egui::Label::new(RichText::new("Each archive is unpacked next to itself (or all into one folder), one after another in the queue.").color(p.muted)).wrap());
                    ui.add_space(4.0);
                    if widgets::ghost_button(ui, "Choose…").clicked() {
                        act = Some("batch");
                    }
                });
            });
            if !self.sums.is_empty() || self.sums_busy {
                ui.add_space(12.0);
                widgets::card(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.label(RichText::new("Checksums").font(semibold(15.0)));
                        if self.sums_busy {
                            ui.add(egui::Spinner::new().color(p.accent));
                        }
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if !self.sums.is_empty() && widgets::ghost_button(ui, &Icon::COPY.with("Copy SHA-256 list")).clicked() {
                                ui.ctx().copy_text(crate::checksum::report(&self.sums, "sha256"));
                            }
                        });
                    });
                    for s in &self.sums {
                        ui.add_space(4.0);
                        let (r, _) = ui.allocate_exact_size(vec2(ui.available_width(), 20.0), Sense::hover());
                        widgets::text_in(ui, r, &format!("{}  ·  {}", crate::util::file_name(&s.path), human_size(s.size)), semibold(13.5), p.text);
                        for (k, v) in [("CRC32", &s.crc32), ("SHA-256", &s.sha256), ("BLAKE3", &s.blake3)] {
                            ui.horizontal(|ui| {
                                ui.add_sized(vec2(64.0, 18.0), egui::Label::new(RichText::new(k).size(12.5).color(p.muted)));
                                ui.label(RichText::new(v.as_str()).monospace().size(12.0).color(p.text));
                                if ui.small_button(Icon::COPY.glyph()).on_hover_text("Copy").clicked() {
                                    ui.ctx().copy_text(v.clone());
                                }
                            });
                        }
                    }
                });
            }
        });
        if act.is_some() && self.demo {
            self.demo_toast();
            return;
        }
        match act {
            Some("test") => {
                if let Some(files) = rfd::FileDialog::new().set_title("Choose archives to test").add_filter("Archives", super::app::ARCHIVE_EXTENSIONS).pick_files() {
                    for a in super::app::archives_only(&files) {
                        self.push_job(JobKind::Test { archive: a, password: None });
                    }
                }
            }
            Some("convert") => {
                if let Some(f) = rfd::FileDialog::new().set_title("Choose an archive to convert").add_filter("Archives", super::app::ARCHIVE_EXTENSIONS).pick_file() {
                    self.convert_dlg = Some(super::dialogs::ConvertDlg::new(f, None, &self.settings));
                }
            }
            Some("repair") => {
                if let Some(f) = rfd::FileDialog::new().set_title("Choose a damaged zip").add_filter("Zip archives", &["zip", "zipx", "jar", "apk", "docx", "xlsx", "pptx", "odt", "epub"]).pick_file() {
                    let output = crate::repair::output_for(&f);
                    self.push_job(JobKind::Repair { src: f, output });
                }
            }
            Some("hash") => {
                if let Some(files) = rfd::FileDialog::new().set_title("Choose files").pick_files() {
                    self.sums_busy = true;
                    self.spawn(move |send| {
                        let ctl = Control::new();
                        let r: Result<Vec<_>, String> =
                            files.iter().map(|f| crate::checksum::of_file(f, &ctl).map_err(|e| format!("{}: {e}", f.display()))).collect();
                        send(Msg::Sums(r));
                    });
                }
            }
            Some("batch") => self.batch_extract(),
            _ => {}
        }
    }

    // ----------------------------------------------------------------------------------
    // Passwords
    // ----------------------------------------------------------------------------------

    pub(super) fn passwords_page(&mut self, ui: &mut Ui) {
        let p = pal(ui);
        App::page_header(ui, "Passwords", "Remembered archive passwords, encrypted for your Windows account.", |_| {});
        egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
            widgets::card(ui, |ui| {
                toggle_row(ui, &mut self.settings.remember_passwords, "Offer to remember passwords", "A \"Remember\" box appears when a password is asked for. When you tick it, the password is kept once it has worked.");
                ui.add_space(6.0);
                toggle_row(ui, &mut self.settings.try_saved_passwords, "Try saved passwords first", "Encrypted archives are tried with the saved passwords before you are asked.");
                ui.add_space(6.0);
                widgets::note_card(ui, Icon::SHIELD, p.info, "Passwords are protected with Windows Data Protection (DPAPI): only your Windows account on this PC can read them. They are never uploaded.");
            });
            ui.add_space(10.0);
            widgets::card(ui, |ui| {
                ui.label(RichText::new("Saved passwords").font(semibold(15.0)));
                ui.add_space(4.0);
                let items: Vec<(String, i64, u32)> = if self.demo {
                    crate::demo::password_labels()
                } else {
                    self.vault.items.iter().map(|s| (s.label.clone(), s.added, s.uses)).collect()
                };
                if items.is_empty() {
                    widgets::para(ui, "None yet.");
                }
                let mut remove = None;
                let mut reveal = None;
                for (i, (label, added, uses)) in items.iter().enumerate() {
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(Icon::KEY.glyph()).color(p.accent));
                        let (r, _) = ui.allocate_exact_size(vec2(260.0, 22.0), Sense::hover());
                        widgets::text_in(ui, r, &format!("First used for {label}"), regular(14.0), p.text);
                        ui.label(RichText::new(format!("added {} · used {uses}×", crate::util::local_date_text(*added))).size(12.5).color(p.muted));
                        let shown = self.revealed.as_ref().filter(|(k, _)| *k == i).map(|(_, v)| v.clone());
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if widgets::icon_button(ui, Icon::DELETE, "Forget this password").clicked() {
                                remove = Some(i);
                            }
                            if widgets::icon_button(ui, Icon::VIEW, "Show").clicked() {
                                reveal = Some(i);
                            }
                            if let Some(v) = shown {
                                ui.label(RichText::new(v).monospace().color(p.text));
                            }
                        });
                    });
                }
                if let Some(i) = reveal {
                    if self.demo {
                        self.revealed = Some((i, "••••••••".into()));
                    } else if self.revealed.as_ref().map(|(k, _)| *k == i).unwrap_or(false) {
                        self.revealed = None;
                    } else {
                        self.revealed = self.vault.reveal(i).map(|v| (i, v));
                    }
                }
                if let Some(i) = remove {
                    if self.demo {
                        self.demo_toast();
                    } else {
                        self.vault.remove(i);
                        self.revealed = None;
                        if let Err(e) = self.vault.save(&crate::settings::app_dir()) {
                            self.toast(e, true);
                        }
                    }
                }
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    ui.add(egui::TextEdit::singleline(&mut self.new_password).password(true).hint_text("Add a password").desired_width(240.0));
                    if widgets::ghost_button_enabled(ui, "Add", !self.new_password.is_empty()).clicked() {
                        if self.demo {
                            self.demo_toast();
                        } else {
                            let pw = std::mem::take(&mut self.new_password);
                            let dir = crate::settings::app_dir();
                            let mut v = crate::passwords::Vault::load(&dir);
                            match v.remember(&pw, "added by hand").and_then(|_| v.save(&dir)) {
                                Ok(()) => self.vault = v,
                                Err(e) => self.toast(e, true),
                            }
                        }
                    }
                });
            });
        });
    }

    // ----------------------------------------------------------------------------------
    // Settings
    // ----------------------------------------------------------------------------------

    pub(super) fn settings_page(&mut self, ui: &mut Ui) {
        let p = pal(ui);
        App::page_header(ui, "Settings", "Saved for your Windows account.", |_| {});
        let mut menu_change: Option<Integration> = None;
        egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
            ui.columns(2, |c| {
                widgets::card(&mut c[0], |ui| {
                    ui.label(RichText::new("Extracting").font(semibold(15.0)));
                    ui.add_space(4.0);
                    ui.label(RichText::new("Extract here puts the files").color(p.muted));
                    let opts = ["Smart", "In a folder", "Straight in"];
                    let cur = match self.settings.folder_mode {
                        FolderMode::Smart => 0,
                        FolderMode::Always => 1,
                        FolderMode::Never => 2,
                    };
                    if let Some(i) = widgets::segmented(ui, &opts, cur) {
                        self.settings.folder_mode = [FolderMode::Smart, FolderMode::Always, FolderMode::Never][i];
                    }
                    ui.label(RichText::new("Smart makes a folder only when the archive holds several items at its top.").size(12.5).color(p.faint));
                    ui.add_space(6.0);
                    ui.label(RichText::new("When a file already exists").color(p.muted));
                    egui::ComboBox::from_id_salt("collision").selected_text(self.settings.collision.label()).show_ui(ui, |ui| {
                        for c in [Collision::Ask, Collision::Overwrite, Collision::OverwriteOlder, Collision::Rename, Collision::Skip] {
                            ui.selectable_value(&mut self.settings.collision, c, c.label());
                        }
                    });
                    ui.add_space(6.0);
                    widgets::checkbox(ui, &mut self.settings.keep_dates, "Restore file dates");
                    widgets::checkbox(ui, &mut self.settings.open_folder_after, "Open the folder when done");
                    widgets::checkbox(ui, &mut self.settings.delete_after, "Move archives to the Recycle Bin after a clean extraction");
                    widgets::checkbox(ui, &mut self.settings.keep_web_mark, "Mark files from downloaded archives as downloaded");
                    ui.label(RichText::new("Keeps Windows' \"this came from the internet\" protection on files taken out of a downloaded archive.").size(12.5).color(p.faint));
                });
                c[0].add_space(10.0);
                widgets::card(&mut c[0], |ui| {
                    ui.label(RichText::new("Safety limits").font(semibold(15.0)));
                    ui.add_space(2.0);
                    widgets::para(ui, "ArchiveForge asks before extracting an archive that goes past these limits (a sign of a decompression bomb).");
                    let l = &mut self.settings.limits;
                    let mut gb = (l.max_total / (1024 * 1024 * 1024)) as u32;
                    ui.horizontal(|ui| {
                        ui.label("Total size over");
                        if ui.add(egui::DragValue::new(&mut gb).range(1..=4096).suffix(" GB")).changed() {
                            l.max_total = gb as u64 * 1024 * 1024 * 1024;
                        }
                    });
                    ui.horizontal(|ui| {
                        ui.label("Expanding more than");
                        ui.add(egui::DragValue::new(&mut l.max_ratio).range(10.0..=100000.0).suffix("×"));
                    });
                    ui.horizontal(|ui| {
                        ui.label("More items than");
                        ui.add(egui::DragValue::new(&mut l.max_entries).range(1000..=10_000_000));
                    });
                });
                widgets::card(&mut c[1], |ui| {
                    ui.label(RichText::new("Appearance").font(semibold(15.0)));
                    ui.add_space(4.0);
                    let opts = ["System", "Dark", "Light"];
                    let cur = match self.settings.theme {
                        ThemeChoice::System => 0,
                        ThemeChoice::Dark => 1,
                        ThemeChoice::Light => 2,
                    };
                    if let Some(i) = widgets::segmented(ui, &opts, cur) {
                        self.settings.theme = [ThemeChoice::System, ThemeChoice::Dark, ThemeChoice::Light][i];
                        super::theme::apply_choice(ui.ctx(), self.settings.theme);
                    }
                    ui.add_space(6.0);
                    widgets::checkbox(ui, &mut self.settings.notify, "Notify when a job finishes in the background");
                });
                c[1].add_space(10.0);
                widgets::card(&mut c[1], |ui| {
                    ui.label(RichText::new("Explorer").font(semibold(15.0)));
                    ui.add_space(2.0);
                    widgets::para(ui, "An \"ArchiveForge\" submenu when you right-click: Extract here, Extract to a folder, Test on archives; Add to .zip / .7z on any file or folder. Only for your account; nothing else is changed.");
                    let on = self.menu_status != MenuStatus::Off;
                    let mut want = on;
                    toggle_row(ui, &mut want, "Right-click menu", "");
                    if self.menu_status == MenuStatus::OtherCopy {
                        widgets::note_card(ui, Icon::INFO, p.warn, "The menu points to another copy of ArchiveForge. Turn it off and on to use this one.");
                    }
                    let mut email = self.settings_email();
                    let email_before = email;
                    if on {
                        widgets::checkbox(ui, &mut email, "Include \"Compress to .zip and email\"");
                    }
                    let mut open_with = self.open_with;
                    toggle_row(ui, &mut open_with, "Offer ArchiveForge in \"Open with\" for archives", "Your current default program stays the default.");
                    if want != on || email != email_before || open_with != self.open_with {
                        menu_change = Some(Integration { menu: want, email, open_with });
                    }
                });
            });
        });
        if let Some(i) = menu_change {
            if self.demo {
                self.demo_toast();
                return;
            }
            let exe = std::env::current_exe().unwrap_or_default();
            match context_menu::register(&mut RealRegistry, &exe, i) {
                Ok(()) => {
                    self.menu_status = context_menu::status(&RealRegistry, &exe);
                    self.open_with = context_menu::open_with_status(&RealRegistry);
                }
                Err(e) => self.toast(e, true),
            }
        }
    }

    fn settings_email(&self) -> bool {
        if self.demo {
            return false;
        }
        use crate::context_menu::Registry;
        RealRegistry.exists(&format!("{}\\{}\\shell\\04email", context_menu::CLASSES, context_menu::ADD_MENU))
    }
}

fn toggle_row(ui: &mut Ui, value: &mut bool, title: &str, text: &str) {
    let p = pal(ui);
    ui.horizontal(|ui| {
        if widgets::toggle(ui, *value, true).clicked() {
            *value = !*value;
        }
        ui.vertical(|ui| {
            ui.spacing_mut().item_spacing.y = 1.0;
            ui.label(RichText::new(title).font(semibold(14.0)));
            if !text.is_empty() {
                ui.add(egui::Label::new(RichText::new(text).size(12.5).color(p.muted)).wrap());
            }
        });
    });
}

fn problem_list(ui: &mut Ui, id: u64, list: &[String]) {
    if list.is_empty() {
        return;
    }
    let p = pal(ui);
    egui::CollapsingHeader::new(RichText::new(format!("{} detail{}", list.len(), if list.len() == 1 { "" } else { "s" })).color(p.muted))
        .id_salt(("problems", id))
        .show(ui, |ui| {
            for l in list.iter().take(200) {
                let (r, resp) = ui.allocate_exact_size(vec2(ui.available_width(), 18.0), Sense::hover());
                if widgets::text_in(ui, r, l, regular(12.5), p.muted) {
                    resp.on_hover_text(l);
                }
            }
            if list.len() > 200 {
                ui.label(RichText::new(format!("…and {} more", list.len() - 200)).color(p.faint));
            }
        });
}

/// The file or folder a finished job made.
fn job_output(j: &JobView) -> Option<PathBuf> {
    match &j.result {
        Some(JobResult::Extracted(r)) => Some(r.dest.clone()),
        Some(JobResult::Created(c)) => c.files.first().cloned(),
        Some(JobResult::Repaired(r)) => Some(r.output.clone()),
        Some(JobResult::Changed(_)) => j.kind.archive().map(|p| p.to_path_buf()),
        _ => None,
    }
}

fn level_name(l: u32) -> &'static str {
    match l {
        0 => "Store (no compression)",
        1..=2 => "Fastest",
        3..=4 => "Fast",
        5..=6 => "Normal",
        7..=8 => "Maximum",
        _ => "Ultra",
    }
}

/// `C:\x\name.tar.gz` -> `C:\x\name` (for changing the extension).
pub(super) fn strip_archive_ext(target: &str) -> Option<String> {
    let t = target.trim();
    if t.is_empty() {
        return None;
    }
    let lower = t.to_ascii_lowercase();
    for f in Format::ALL.iter().map(|f| f.extension()).chain(["exe"]) {
        let ext = format!(".{f}");
        if lower.ends_with(&ext) {
            return Some(t[..t.len() - ext.len()].to_string());
        }
    }
    Some(t.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extension_swaps() {
        assert_eq!(strip_archive_ext(r"C:\a\b.tar.gz").as_deref(), Some(r"C:\a\b"));
        assert_eq!(strip_archive_ext(r"C:\a\b.7z").as_deref(), Some(r"C:\a\b"));
        assert_eq!(strip_archive_ext("").as_deref(), None);
    }
}
