//! Application state, background work and the window frame (header,
//! navigation rail, about dialog, toasts, drag and drop, screenshots,
//! Explorer hand-over and notifications).

use super::browse::{Browser, Preview};
use super::dialogs::{AddDlg, AskState, ConvertDlg, ExistsDlg, ExtractDlg};
use super::pages::CreateForm;
use super::theme::{self, pal, pal_ctx, regular, semibold, Icon};
use super::{widgets, Options};
use crate::context_menu::{self, MenuStatus, RealRegistry};
use crate::create::CreateOptions;
use crate::extract::{ExtractOptions, FolderMode, Prompt};
use crate::formats;
use crate::jobs::{Ask, AskPrompt, JobKind, JobResult, JobState, JobView, PasswordPolicy, Queue};
use crate::model::{ArchiveInfo, Control, Format};
use crate::passwords::Vault;
use crate::settings::{self, Settings, ThemeChoice};
use crate::{demo, sys};
use eframe::egui::{
    self, vec2, Align, Align2, Color32, CornerRadius, Frame, Key, Layout, Margin, Rect, RichText, Sense, Stroke,
    TextureHandle, Ui,
};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::Arc;
use std::time::{Duration, Instant};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Tab {
    Home,
    Browse,
    Create,
    Queue,
    Tools,
    Passwords,
    Settings,
}

/// Results of background work, delivered to the window thread.
pub enum Msg {
    /// An archive was read (or could not be).
    Opened {
        path: PathBuf,
        /// The code page chosen for its names.
        codepage: Option<u32>,
        result: Result<(ArchiveInfo, Option<String>), String>,
    },
    Preview(usize, Preview),
    /// A file taken out of the archive to open with its program.
    /// Also gives the password that worked.
    OpenTemp {
        archive: PathBuf,
        result: Result<(PathBuf, Option<String>), String>,
    },
    /// Checksums computed on the Tools page.
    Sums(Result<Vec<crate::checksum::Sums>, String>),
}

struct Toast {
    text: String,
    error: bool,
    born: Instant,
}

struct Shot {
    path: PathBuf,
    frames: u32,
    requested: bool,
}

pub struct App {
    pub(super) demo: bool,
    pub(super) settings: Settings,
    saved_settings: Settings,
    pub(super) tab: Tab,
    pub(super) browser: Option<Browser>,
    /// An archive being opened in the background.
    pub(super) opening: Option<PathBuf>,
    pub(super) create: CreateForm,
    pub(super) queue: Queue,
    ask_rx: Receiver<Ask>,
    pub(super) ask_tx: Sender<Ask>,
    pub(super) ask: Option<AskState>,
    pub(super) extract_dlg: Option<ExtractDlg>,
    pub(super) add_dlg: Option<AddDlg>,
    pub(super) convert_dlg: Option<ConvertDlg>,
    pub(super) exists_dlg: Option<ExistsDlg>,
    /// The window was asked to close while jobs run.
    pub(super) close_asked: bool,
    /// Since when the jobs are being stopped for closing.
    pub(super) closing: Option<Instant>,
    pub(super) about_open: bool,
    pub(super) sums: Vec<crate::checksum::Sums>,
    pub(super) sums_busy: bool,
    pub(super) vault: Vault,
    pub(super) revealed: Option<(usize, String)>,
    pub(super) new_password: String,
    pub(super) menu_status: MenuStatus,
    pub(super) open_with: bool,
    pub(super) demo_jobs: Vec<JobView>,
    toasts: Vec<Toast>,
    pub(super) tx: Sender<Msg>,
    rx: Receiver<Msg>,
    pub(super) ctx: egui::Context,
    pub(super) logo: Option<TextureHandle>,
    pub(super) hwnd: isize,
    shot: Option<Shot>,
    last_poll: Instant,
    /// Explorer verbs collected for a moment, so one right-click on forty
    /// files gives one job: (verb, paths, last arrival).
    pending: Vec<(String, Vec<PathBuf>, Instant)>,
    /// Set while a modal drag loop runs (the mouse-up is eaten by it).
    pub(super) release_pointer: bool,
}

fn window_handle(cc: &eframe::CreationContext<'_>) -> isize {
    use raw_window_handle::{HasWindowHandle, RawWindowHandle};
    match cc.window_handle().map(|h| h.as_raw()) {
        Ok(RawWindowHandle::Win32(h)) => h.hwnd.get(),
        _ => 0,
    }
}

/// Starts the window.
pub fn run(options: Options, icon: egui::IconData) -> eframe::Result<()> {
    let viewport = egui::ViewportBuilder::default()
        .with_title(if options.demo { "ArchiveForge (demo)" } else { "ArchiveForge" })
        .with_inner_size([1280.0, 800.0])
        .with_min_inner_size([980.0, 620.0])
        .with_drag_and_drop(true)
        .with_icon(icon.clone());
    let native = eframe::NativeOptions {
        viewport,
        ..Default::default()
    };
    eframe::run_native(
        "ArchiveForge",
        native,
        Box::new(move |cc| Ok(Box::new(App::new(cc, options, icon)))),
    )
}

impl App {
    fn new(cc: &eframe::CreationContext<'_>, options: Options, icon: egui::IconData) -> Self {
        let ctx = &cc.egui_ctx;
        theme::install(ctx);
        let demo = options.demo;
        let live = !demo && options.screenshot.is_none();
        let mut settings = if live { Settings::load(&settings::app_dir()) } else { Settings::default() };
        if options.light {
            settings.theme = ThemeChoice::Light;
        } else if options.screenshot.is_some() {
            settings.theme = ThemeChoice::Dark;
        }
        theme::apply_choice(ctx, settings.theme);
        let logo = (icon.width > 0).then(|| {
            let image = egui::ColorImage::from_rgba_unmultiplied([icon.width as usize, icon.height as usize], &icon.rgba);
            ctx.load_texture("logo", image, egui::TextureOptions::LINEAR)
        });
        let (menu_status, open_with) = if live {
            let exe = std::env::current_exe().unwrap_or_default();
            (context_menu::status(&RealRegistry, &exe), context_menu::open_with_status(&RealRegistry))
        } else {
            (MenuStatus::Off, false)
        };
        let (tx, rx) = channel();
        let (ask_tx, ask_rx) = channel();
        let wake_ctx = ctx.clone();
        let wake: Arc<dyn Fn() + Send + Sync> = Arc::new(move || wake_ctx.request_repaint());
        let queue = Queue::new(ask_tx.clone(), wake);
        if live {
            sys::clean_stale_temp();
        }
        let vault = if live { Vault::load(&settings::app_dir()) } else { Vault::default() };
        let mut app = App {
            demo,
            saved_settings: settings.clone(),
            create: CreateForm::new(&settings),
            settings,
            tab: Tab::Home,
            browser: None,
            opening: None,
            queue,
            ask_rx,
            ask_tx,
            ask: None,
            extract_dlg: None,
            add_dlg: None,
            convert_dlg: None,
            exists_dlg: None,
            close_asked: false,
            closing: None,
            about_open: false,
            sums: Vec::new(),
            sums_busy: false,
            vault,
            revealed: None,
            new_password: String::new(),
            menu_status,
            open_with,
            demo_jobs: Vec::new(),
            toasts: Vec::new(),
            tx,
            rx,
            ctx: ctx.clone(),
            logo,
            hwnd: window_handle(cc),
            shot: options.screenshot.clone().map(|path| Shot {
                path,
                frames: 0,
                requested: false,
            }),
            last_poll: Instant::now(),
            pending: Vec::new(),
            release_pointer: false,
        };
        app.sync_policy();
        if demo {
            app.demo_jobs = demo::jobs();
            app.apply_view(options.view.as_deref().unwrap_or("home"));
        } else {
            for (verb, paths) in options.start {
                // Explorer starts one copy per selected file: wait for the
                // others, so "Add to .zip" on forty files makes one archive.
                if verb == "open" && paths.len() == 1 {
                    app.handle_verb(&verb, paths);
                } else {
                    app.pending.push((verb, paths, Instant::now()));
                }
            }
        }
        app
    }

    /// Opens the view named on the command line (demo and screenshots).
    fn apply_view(&mut self, view: &str) {
        let open_demo = |app: &mut App| {
            app.browser = Some(Browser::new(demo::archive(), None));
            app.tab = Tab::Browse;
        };
        match view {
            "browse" => {
                open_demo(self);
                if let Some(b) = &mut self.browser {
                    b.cwd = "Project Atlas".into();
                }
            }
            "preview" => {
                open_demo(self);
                if let Some(b) = &mut self.browser {
                    b.cwd = "Project Atlas".into();
                    b.select_path("Project Atlas/README.md");
                    b.preview = Preview::Text(14, demo::preview("Project Atlas/README.md").unwrap_or_default());
                }
            }
            "kurdish" => {
                open_demo(self);
                if let Some(b) = &mut self.browser {
                    b.cwd = "Project Atlas/docs".into();
                    b.select_path("Project Atlas/docs/ملخص المشروع.txt");
                    let id = b.info.entries.iter().find(|e| e.path.ends_with("ملخص المشروع.txt")).map(|e| e.id).unwrap_or(0);
                    b.preview = Preview::Text(id, demo::preview("ملخص المشروع.txt").unwrap_or_default());
                }
            }
            "names" => {
                let mut info = demo::archive();
                info.codepage = Some(1256);
                self.browser = Some(Browser::new(info, None));
                self.tab = Tab::Browse;
            }
            "exists" | "closing" => {
                self.apply_view("create");
                if view == "closing" {
                    self.close_asked = true;
                    self.tab = Tab::Queue;
                } else {
                    self.exists_dlg = Some(ExistsDlg {
                        target: PathBuf::from(r"C:\Users\Demo\Documents\Project Atlas.7z"),
                        inputs: Vec::new(),
                        opts: CreateOptions { format: Format::SevenZ, ..Default::default() },
                        email: false,
                    });
                }
            }
            "create" => {
                self.tab = Tab::Create;
                self.create.inputs = vec![
                    PathBuf::from(r"C:\Users\Demo\Documents\Project Atlas"),
                    PathBuf::from(r"C:\Users\Demo\Documents\budget-2025.xlsx"),
                    PathBuf::from(r"C:\Users\Demo\Documents\وێنەکان"),
                ];
                self.create.opts.format = Format::SevenZ;
                self.create.opts.level = 7;
                self.create.password = "correct horse".into();
                self.create.confirm = "correct horse".into();
                self.create.split_choice = 2;
                self.create.excludes = "*.tmp, node_modules/, .git/".into();
                self.create.target = r"C:\Users\Demo\Documents\Project Atlas.7z".into();
            }
            "queue" => self.tab = Tab::Queue,
            "tools" => {
                self.tab = Tab::Tools;
                self.sums = vec![crate::checksum::Sums {
                    path: PathBuf::from(r"C:\Users\Demo\Downloads\Project Atlas.zip"),
                    size: 14_812_330,
                    crc32: "9e4c71d2".into(),
                    sha256: "3f7a1c5e9b0d24f6a8c3e5b7d9f1a2c4e6b8d0f2a4c6e8b0d2f4a6c8e0b2d4f6".into(),
                    blake3: "a1b2c3d4e5f60718293a4b5c6d7e8f9001a2b3c4d5e6f708192a3b4c5d6e7f80".into(),
                }];
            }
            "passwords" => {
                self.tab = Tab::Passwords;
                self.settings.remember_passwords = true;
                self.settings.try_saved_passwords = true;
            }
            "settings" => self.tab = Tab::Settings,
            "about" => self.about_open = true,
            "password" => {
                open_demo(self);
                let (reply, _) = channel();
                self.ask = Some(AskState::password(PathBuf::from(r"C:\Users\Demo\Downloads\Tax documents 2024.7z"), true, reply));
                if let Some(AskState::Password { text, .. }) = &mut self.ask {
                    *text = "hunter2".into();
                }
            }
            "collision" => {
                self.tab = Tab::Queue;
                let (reply, _) = channel();
                let entry = demo::archive().entries[3].clone();
                self.ask = Some(AskState::collision(PathBuf::from(r"C:\Users\Demo\Downloads\Project Atlas\docs\Meeting notes.md"), entry, reply));
            }
            "risk" => {
                self.tab = Tab::Queue;
                let (reply, _) = channel();
                self.ask = Some(AskState::Risks {
                    concerns: vec![
                        crate::safety::Concern::HighRatio { total: 48_000_000_000, ratio: 1142.0 },
                        crate::safety::Concern::Links { count: 2 },
                    ],
                    reply,
                });
            }
            "extract" => {
                open_demo(self);
                self.extract_dlg = Some(ExtractDlg::new(
                    vec![PathBuf::from(r"C:\Users\Demo\Downloads\Project Atlas.zip")],
                    &self.settings,
                ));
            }
            _ => self.tab = Tab::Home,
        }
    }

    // ----------------------------------------------------------------------------------
    // Messages and background work
    // ----------------------------------------------------------------------------------

    pub(super) fn toast(&mut self, text: impl Into<String>, error: bool) {
        self.toasts.push(Toast {
            text: text.into(),
            error,
            born: Instant::now(),
        });
    }

    pub(super) fn demo_toast(&mut self) {
        self.toast("Demo: nothing on this PC is read or changed.", false);
    }

    /// Runs `work` on a background thread; its messages wake the window.
    pub(super) fn spawn(&self, work: impl FnOnce(&dyn Fn(Msg)) + Send + 'static) {
        let tx = self.tx.clone();
        let ctx = self.ctx.clone();
        std::thread::spawn(move || {
            let send = |m: Msg| {
                let _ = tx.send(m);
                ctx.request_repaint();
            };
            work(&send);
        });
    }

    pub(super) fn wake(&self) -> Arc<dyn Fn() + Send + Sync> {
        let c = self.ctx.clone();
        Arc::new(move || c.request_repaint())
    }

    /// The password memory settings handed to jobs.
    pub(super) fn sync_policy(&mut self) {
        let mut p = self.queue.policy.lock().unwrap();
        *p = PasswordPolicy {
            remember: self.settings.remember_passwords && !self.demo,
            try_saved: self.settings.try_saved_passwords && !self.demo,
            dir: settings::app_dir(),
        };
    }

    pub(super) fn saved_passwords(&self) -> Vec<String> {
        if self.settings.try_saved_passwords && !self.demo {
            Vault::load(&settings::app_dir()).passwords()
        } else {
            Vec::new()
        }
    }

    /// Opens an archive for browsing (in the background).
    pub(super) fn open_archive(&mut self, path: PathBuf) {
        self.open_archive_as(path, None, None);
    }

    /// Opens an archive with a known password and a code page for its names.
    pub(super) fn open_archive_as(&mut self, path: PathBuf, password: Option<String>, codepage: Option<u32>) {
        if self.demo {
            self.demo_toast();
            return;
        }
        self.settings.add_recent(&path);
        self.opening = Some(path.clone());
        self.tab = Tab::Browse;
        let prompt = AskPrompt::new(self.ask_tx.clone(), self.wake(), self.saved_passwords(), Control::new());
        let policy = self.queue.policy.lock().unwrap().clone();
        self.spawn(move |send| {
            let result = crate::jobs::open_archive(&path, password, codepage, &prompt)
                .map(|(r, pw)| (r.info().clone(), pw))
                .map_err(|e| e.to_string());
            if let Ok((_, pw)) = &result {
                crate::jobs::remember(&policy, prompt.keep_password(), pw, &path);
            }
            send(Msg::Opened { path, codepage, result });
        });
    }

    /// Reads the saved passwords again (a job may have added one).
    fn reload_vault(&mut self) {
        if !self.demo && (self.settings.remember_passwords || self.settings.try_saved_passwords) {
            self.vault = Vault::load(&settings::app_dir());
        }
    }

    /// A password that worked for the archive being browsed: use it for
    /// previews and dragging too.
    fn learn_password(&mut self, archive: &Path, password: Option<String>) {
        let Some(b) = &mut self.browser else { return };
        if password.is_some() && b.password.is_none() && b.info.path == archive {
            b.password = password;
            b.preview = Preview::None;
            self.request_preview();
        }
    }

    pub(super) fn push_job(&mut self, kind: JobKind) {
        if self.demo {
            self.demo_toast();
            return;
        }
        self.queue.push(kind);
        self.tab = Tab::Queue;
    }

    /// Extract options from the settings.
    pub(super) fn extract_options(&self, dest: &Path) -> ExtractOptions {
        let mut o = ExtractOptions::new(dest);
        o.folder = self.settings.folder_mode;
        o.collision = self.settings.collision;
        o.keep_dates = self.settings.keep_dates;
        o.limits = self.settings.limits;
        o.keep_web_mark = self.settings.keep_web_mark;
        o
    }

    pub(super) fn extract_job(&self, archive: &Path, dest: &Path, folder: FolderMode) -> JobKind {
        let mut o = self.extract_options(dest);
        o.folder = folder;
        JobKind::Extract {
            archive: archive.to_path_buf(),
            opts: o,
            delete_after: self.settings.delete_after,
            open_after: self.settings.open_folder_after,
        }
    }

    /// What Explorer (or a second copy of the program) asked for.
    pub(super) fn handle_verb(&mut self, verb: &str, paths: Vec<PathBuf>) {
        if paths.is_empty() {
            return;
        }
        let parent = |p: &Path| p.parent().map(Path::to_path_buf).unwrap_or_default();
        match verb {
            "extract-here" | "extract-folder" => {
                let mode = if verb == "extract-here" { self.settings.folder_mode } else { FolderMode::Always };
                for a in archives_only(&paths) {
                    let job = self.extract_job(&a, &parent(&a), mode);
                    self.push_job(job);
                }
            }
            "extract-to" => {
                self.extract_dlg = Some(ExtractDlg::new(archives_only(&paths), &self.settings));
            }
            "test" => {
                for a in archives_only(&paths) {
                    self.push_job(JobKind::Test { archive: a, password: None });
                }
            }
            "add-zip" | "add-7z" | "email" => {
                let format = if verb == "add-7z" { Format::SevenZ } else { Format::Zip };
                let mut opts = CreateOptions {
                    format,
                    password: None,
                    split: None,
                    sfx: false,
                    ..self.settings.create.clone()
                };
                opts.excludes.clear();
                let target = if verb == "email" {
                    let name = crate::create::suggest_name(&paths, format);
                    sys::work_dir("email").join(crate::util::file_name(&name))
                } else {
                    let t = crate::create::suggest_name(&paths, format);
                    crate::util::unique_path(&t, |p| p.exists())
                };
                self.push_job(JobKind::Create {
                    target,
                    inputs: paths,
                    opts,
                    email: verb == "email",
                });
            }
            "add-ask" => {
                self.create.inputs = paths;
                self.create.suggest_target();
                self.tab = Tab::Create;
            }
            _ => {
                // Open: archives are browsed; other files go to Create.
                let (arcs, others): (Vec<PathBuf>, Vec<PathBuf>) =
                    paths.into_iter().partition(|p| p.is_file() && formats::detect(p).is_ok());
                if let Some(first) = arcs.first() {
                    self.open_archive(first.clone());
                }
                if arcs.len() > 1 {
                    self.extract_dlg = Some(ExtractDlg::new(arcs, &self.settings));
                }
                if !others.is_empty() {
                    self.create.add_inputs(others);
                    self.tab = Tab::Create;
                }
            }
        }
    }

    fn drain_messages(&mut self) {
        while let Ok(msg) = self.rx.try_recv() {
            match msg {
                Msg::Opened { path, codepage, result } => {
                    if self.opening.as_deref() == Some(path.as_path()) {
                        self.opening = None;
                    }
                    match result {
                        Ok((info, pw)) => {
                            self.reload_vault();
                            for w in &info.warnings {
                                self.toast(w.clone(), false);
                            }
                            let mut b = Browser::new(info, pw);
                            b.codepage = codepage;
                            // Read again after a change: stay in the folder.
                            if let Some(old) = self.browser.as_ref().filter(|o| o.info.path == path) {
                                b.show_folder(&old.cwd);
                            }
                            self.browser = Some(b);
                            self.tab = Tab::Browse;
                        }
                        Err(e) => {
                            self.toast(format!("{}: {e}", crate::util::file_name(&path)), true);
                            if self.browser.is_none() {
                                self.tab = Tab::Home;
                            }
                        }
                    }
                }
                Msg::Preview(id, p) => {
                    if let Some(b) = &mut self.browser {
                        if b.preview_id() == Some(id) {
                            b.preview = p;
                        }
                    }
                }
                Msg::OpenTemp { archive, result } => match result {
                    Ok((p, pw)) => {
                        self.reload_vault();
                        self.learn_password(&archive, pw);
                        if let Err(e) = sys::open(&p.to_string_lossy()) {
                            self.toast(e, true);
                        }
                    }
                    Err(e) => self.toast(e, true),
                },
                Msg::Sums(r) => {
                    self.sums_busy = false;
                    match r {
                        Ok(s) => self.sums = s,
                        Err(e) => self.toast(e, true),
                    }
                }
            }
        }
        if self.ask.is_none() {
            if let Ok(a) = self.ask_rx.try_recv() {
                self.ask = Some(AskState::from(a));
                self.ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
            }
        }
    }

    /// Jobs that ended: notifications when the window is in the background.
    fn finished_jobs(&mut self, ctx: &egui::Context) {
        let ids = self.queue.take_finished();
        if ids.is_empty() {
            return;
        }
        // An archive that was changed is shown again.
        let views = self.queue.snapshot();
        let focused = ctx.input(|i| i.focused);
        self.reload_vault();
        for id in ids {
            let Some(v) = views.iter().find(|v| v.id == id) else { continue };
            if let JobKind::Change { archive, .. } = &v.kind {
                let known = self.browser.as_ref().filter(|b| b.info.path == *archive).map(|b| (b.password.clone(), b.codepage));
                if let (Some((pw, cp)), JobState::Done) = (known, &v.state) {
                    self.open_archive_as(archive.clone(), pw, cp);
                }
            }
            if let (JobKind::Extract { archive, .. }, Some(JobResult::Extracted(r))) = (&v.kind, &v.result) {
                self.learn_password(archive, r.password.clone());
            }
            if v.state == JobState::Cancelled {
                continue;
            }
            if !focused && self.settings.notify && self.hwnd != 0 {
                sys::notify(self.hwnd, &v.title, &v.outcome());
                sys::flash_window(self.hwnd);
            } else if v.is_problem() {
                self.toast(format!("{}: {}", v.title, v.outcome()), true);
            }
        }
    }

    /// Paths handed over by Explorer while the window is open.
    fn poll_handoff(&mut self) {
        if self.demo || self.shot.is_some() {
            return;
        }
        if self.last_poll.elapsed() >= Duration::from_millis(250) {
            self.last_poll = Instant::now();
            let notes = crate::handoff::drain(&settings::app_dir());
            if !notes.is_empty() {
                self.ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
            }
            for (verb, path) in notes {
                match self.pending.iter_mut().find(|(v, _, _)| *v == verb) {
                    Some((_, paths, at)) => {
                        if !paths.contains(&path) {
                            paths.push(path);
                        }
                        *at = Instant::now();
                    }
                    None => self.pending.push((verb, vec![path], Instant::now())),
                }
            }
        }
        // Explorer starts the copies one by one; wait until they stop coming.
        let ready: Vec<(String, Vec<PathBuf>)> = {
            let mut out = Vec::new();
            self.pending.retain(|(v, p, at)| {
                if at.elapsed() > Duration::from_millis(700) {
                    out.push((v.clone(), p.clone()));
                    false
                } else {
                    true
                }
            });
            out
        };
        for (verb, paths) in ready {
            self.handle_verb(&verb, paths);
        }
        if !self.pending.is_empty() {
            self.ctx.request_repaint_after(Duration::from_millis(150));
        }
    }

    fn save_settings_if_changed(&mut self) {
        if self.settings == self.saved_settings {
            return;
        }
        if self.settings.remember_passwords != self.saved_settings.remember_passwords
            || self.settings.try_saved_passwords != self.saved_settings.try_saved_passwords
        {
            self.sync_policy();
        }
        self.saved_settings = self.settings.clone();
        if self.demo || self.shot.is_some() {
            return;
        }
        if let Err(e) = self.settings.save(&settings::app_dir()) {
            self.toast(format!("Settings could not be saved: {e}"), true);
        }
    }

    pub(super) fn modal_open(&self) -> bool {
        self.ask.is_some()
            || self.extract_dlg.is_some()
            || self.add_dlg.is_some()
            || self.convert_dlg.is_some()
            || self.exists_dlg.is_some()
            || self.close_asked
            || self.about_open
    }

    pub(super) fn pick_archive(&mut self) {
        if self.demo {
            self.demo_toast();
            return;
        }
        if let Some(f) = rfd::FileDialog::new()
            .set_title("Open an archive")
            .add_filter("Archives", ARCHIVE_EXTENSIONS)
            .add_filter("All files", &["*"])
            .pick_file()
        {
            self.open_archive(f);
        }
    }

    pub(super) fn show_in_explorer(&mut self, path: &Path) {
        if self.demo {
            self.demo_toast();
            return;
        }
        if let Err(e) = sys::show_in_explorer(path) {
            self.toast(e, true);
        }
    }

    // ----------------------------------------------------------------------------------
    // Screenshots
    // ----------------------------------------------------------------------------------

    fn handle_screenshot(&mut self, ctx: &egui::Context) {
        let Some(shot) = &mut self.shot else { return };
        ctx.request_repaint();
        shot.frames += 1;
        if shot.frames == 1 {
            ctx.set_pixels_per_point(1.0);
        }
        if shot.frames == 3 {
            ctx.send_viewport_cmd(egui::ViewportCommand::InnerSize(vec2(1280.0, 800.0)));
        }
        let image = ctx.input(|i| {
            i.events.iter().find_map(|e| match e {
                egui::Event::Screenshot { image, .. } => Some(image.clone()),
                _ => None,
            })
        });
        if let Some(image) = image {
            let [w, h] = image.size;
            if let Some(parent) = shot.path.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            if let Err(e) = image::save_buffer(&shot.path, image.as_raw(), w as u32, h as u32, image::ColorType::Rgba8) {
                eprintln!("screenshot failed: {e}");
            }
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            self.shot = None;
            return;
        }
        if !shot.requested && shot.frames > 30 {
            shot.requested = true;
            ctx.send_viewport_cmd(egui::ViewportCommand::Screenshot(egui::UserData::default()));
        }
    }

    // ----------------------------------------------------------------------------------
    // Frame: header and navigation
    // ----------------------------------------------------------------------------------

    fn header(&mut self, ctx: &egui::Context) {
        let p = pal_ctx(ctx);
        let running = self.running_jobs();
        egui::TopBottomPanel::top("header")
            .exact_height(64.0)
            .frame(Frame::new().fill(p.rail).inner_margin(Margin::symmetric(18, 0)))
            .show(ctx, |ui| {
                let full = ui.max_rect();
                ui.painter()
                    .hline(full.x_range().expand(18.0), full.bottom(), Stroke::new(1.0_f32, p.border));
                ui.horizontal_centered(|ui| {
                    let (rect, _) = ui.allocate_exact_size(vec2(32.0, 32.0), Sense::hover());
                    if let Some(logo) = &self.logo {
                        ui.painter().image(
                            logo.id(),
                            rect,
                            Rect::from_min_max(egui::pos2(0.0, 0.0), egui::pos2(1.0, 1.0)),
                            Color32::WHITE,
                        );
                    }
                    ui.add_space(2.0);
                    ui.label(RichText::new("ArchiveForge").font(semibold(19.0)));
                    if self.demo {
                        widgets::badge(ui, "DEMO", p.info)
                            .on_hover_text("Invented archives. Nothing on this PC is read or changed.");
                    }
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if widgets::icon_button(ui, Icon::INFO, "About ArchiveForge").clicked() {
                            self.about_open = true;
                        }
                        ui.add_space(6.0);
                        if widgets::ghost_button(ui, &Icon::FOLDER_OPEN.with("Open archive")).clicked() {
                            self.pick_archive();
                        }
                        if running > 0 {
                            ui.add_space(10.0);
                            let text = if running == 1 { "1 job in the queue".to_string() } else { format!("{running} jobs in the queue") };
                            if ui
                                .add(egui::Label::new(RichText::new(text).color(p.muted)).sense(Sense::click()))
                                .clicked()
                            {
                                self.tab = Tab::Queue;
                            }
                            ui.add(egui::Spinner::new().size(16.0).color(p.accent));
                        }
                        if self.opening.is_some() {
                            ui.add_space(10.0);
                            ui.label(RichText::new("Reading the archive…").color(p.muted));
                            ui.add(egui::Spinner::new().size(16.0).color(p.accent));
                        }
                    });
                });
            });
    }

    pub(super) fn jobs_view(&self) -> Vec<JobView> {
        if self.demo {
            self.demo_jobs.clone()
        } else {
            self.queue.snapshot()
        }
    }

    fn running_jobs(&self) -> usize {
        self.jobs_view().iter().filter(|j| !j.state.finished()).count()
    }

    fn rail(&mut self, ctx: &egui::Context) {
        let p = pal_ctx(ctx);
        let jobs = self.running_jobs();
        egui::SidePanel::left("rail")
            .exact_width(196.0)
            .resizable(false)
            .frame(Frame::new().fill(p.rail).inner_margin(Margin::symmetric(10, 14)))
            .show(ctx, |ui| {
                let full = ui.max_rect();
                ui.painter()
                    .vline(full.right() + 10.0, full.y_range().expand(14.0), Stroke::new(1.0_f32, p.border));
                ui.spacing_mut().item_spacing.y = 4.0;
                let browse_label = self
                    .browser
                    .as_ref()
                    .map(|b| crate::util::file_name(&b.info.path))
                    .unwrap_or_else(|| "Browse".into());
                let items: [(Tab, Icon, String, Option<usize>); 7] = [
                    (Tab::Home, Icon::HOME, "Home".into(), None),
                    (Tab::Browse, Icon::ZIP, browse_label, None),
                    (Tab::Create, Icon::ADD, "Create".into(), None),
                    (Tab::Queue, Icon::QUEUE, "Queue".into(), Some(jobs)),
                    (Tab::Tools, Icon::REPAIR, "Tools".into(), None),
                    (Tab::Passwords, Icon::KEY, "Passwords".into(), None),
                    (Tab::Settings, Icon::SETTINGS, "Settings".into(), None),
                ];
                for (tab, icon, label, count) in items {
                    if tab == Tab::Passwords {
                        ui.add_space(8.0);
                        widgets::divider(ui);
                        ui.add_space(8.0);
                    }
                    let active = self.tab == tab;
                    let (rect, resp) = ui.allocate_exact_size(vec2(ui.available_width(), 40.0), Sense::click());
                    if active {
                        ui.painter().rect_filled(rect, CornerRadius::same(9), p.selected);
                        let bar = Rect::from_min_size(rect.left_center() - vec2(0.0, 9.0), vec2(3.0, 18.0));
                        ui.painter().rect_filled(bar, CornerRadius::same(2), p.accent);
                    } else if resp.hovered() {
                        ui.painter().rect_filled(rect, CornerRadius::same(9), p.hover);
                    }
                    let fg = if active { p.text } else { p.muted };
                    ui.painter().text(
                        rect.left_center() + vec2(24.0, 0.0),
                        Align2::CENTER_CENTER,
                        icon.glyph(),
                        regular(16.0),
                        if active { p.accent } else { fg },
                    );
                    let label_rect = Rect::from_min_max(rect.left_top() + vec2(46.0, 0.0), rect.right_bottom() - vec2(30.0, 0.0));
                    widgets::text_in(ui, label_rect, &label, if active { semibold(14.5) } else { regular(14.5) }, fg);
                    if let Some(n) = count.filter(|n| *n > 0) {
                        ui.painter().text(
                            rect.right_center() - vec2(12.0, 1.0),
                            Align2::RIGHT_CENTER,
                            n.to_string(),
                            regular(12.5),
                            p.accent,
                        );
                    }
                    if resp.clicked() {
                        self.tab = tab;
                    }
                }
                ui.with_layout(Layout::bottom_up(Align::Min), |ui| {
                    ui.add_space(2.0);
                    ui.horizontal(|ui| {
                        ui.add_space(12.0);
                        ui.label(
                            RichText::new(format!("Version {}", env!("CARGO_PKG_VERSION")))
                                .size(12.0)
                                .color(p.faint),
                        );
                    });
                    ui.add_space(4.0);
                    ui.horizontal(|ui| {
                        ui.add_space(12.0);
                        let (dot, _) = ui.allocate_exact_size(vec2(8.0, 16.0), Sense::hover());
                        ui.painter().circle_filled(dot.center(), 4.0, p.ok);
                        ui.label(RichText::new("Works offline").size(12.0).color(p.muted));
                    });
                });
            });
    }

    // ----------------------------------------------------------------------------------
    // Keyboard and drag and drop
    // ----------------------------------------------------------------------------------

    fn handle_keys(&mut self, ctx: &egui::Context) {
        let (open, new, escape) = ctx.input(|i| {
            (
                i.modifiers.command && i.key_pressed(Key::O),
                i.modifiers.command && i.key_pressed(Key::N),
                i.key_pressed(Key::Escape),
            )
        });
        if escape {
            if self.about_open {
                self.about_open = false;
            } else if self.extract_dlg.is_some() {
                self.extract_dlg = None;
            } else if self.add_dlg.is_some() {
                self.add_dlg = None;
            } else if self.convert_dlg.is_some() {
                self.convert_dlg = None;
            } else if self.exists_dlg.is_some() {
                self.exists_dlg = None;
            } else if let Some(b) = &mut self.browser {
                if self.tab == Tab::Browse && !b.search.is_empty() {
                    b.search.clear();
                }
            }
            return;
        }
        if self.modal_open() {
            return;
        }
        if open {
            self.pick_archive();
        }
        if new {
            self.tab = Tab::Create;
        }
        if self.tab == Tab::Browse {
            self.browse_keys(ctx);
        }
    }

    fn handle_drop(&mut self, ctx: &egui::Context) {
        let dropped: Vec<PathBuf> =
            ctx.input(|i| i.raw.dropped_files.iter().filter_map(|f| f.path.clone()).collect());
        if !dropped.is_empty() && !self.modal_open() {
            self.dropped(dropped);
        }
        let hovering = ctx.input(|i| !i.raw.hovered_files.is_empty());
        if hovering {
            let p = pal_ctx(ctx);
            let screen = ctx.screen_rect();
            let painter =
                ctx.layer_painter(egui::LayerId::new(egui::Order::Foreground, egui::Id::new("drop-overlay")));
            painter.rect_filled(screen, 0, Color32::from_black_alpha(150));
            let inner = screen.shrink(28.0);
            painter.rect(
                inner,
                CornerRadius::same(20),
                p.accent.gamma_multiply(0.12),
                Stroke::new(2.0_f32, p.accent),
                egui::StrokeKind::Inside,
            );
            let (title, sub) = match (&self.browser, self.tab) {
                (Some(b), Tab::Browse) if crate::update::can_update(b.info.format.unwrap_or(Format::Iso)) => (
                    format!("Drop to add to {}", crate::util::file_name(&b.info.path)),
                    "Or drop archives to open them.".to_string(),
                ),
                _ => (
                    "Drop to open or pack".to_string(),
                    "Archives open for browsing; other files and folders go to Create.".to_string(),
                ),
            };
            painter.text(inner.center() - vec2(0.0, 24.0), Align2::CENTER_CENTER, Icon::DOWNLOAD.glyph(), regular(44.0), p.accent);
            painter.text(inner.center() + vec2(0.0, 26.0), Align2::CENTER_CENTER, title, semibold(24.0), Color32::WHITE);
            painter.text(inner.center() + vec2(0.0, 56.0), Align2::CENTER_CENTER, sub, regular(14.0), Color32::from_gray(220));
        }
    }

    /// Files dropped on the window.
    fn dropped(&mut self, paths: Vec<PathBuf>) {
        if self.demo {
            self.demo_toast();
            return;
        }
        let browsing = self.tab == Tab::Browse
            && self
                .browser
                .as_ref()
                .map(|b| crate::update::can_update(b.info.format.unwrap_or(Format::Iso)) && b.info.volumes.len() <= 1)
                .unwrap_or(false);
        if browsing {
            if let Some(b) = &self.browser {
                self.add_dlg = Some(AddDlg {
                    archive: b.info.path.clone(),
                    base: b.cwd.clone(),
                    paths,
                    password: b.password.clone(),
                    codepage: b.codepage,
                });
            }
            return;
        }
        self.handle_verb("open", paths);
    }

    /// Closing the window in the middle of a job would cut it off and leave
    /// its half-written files behind: ask first, then stop it properly.
    fn guard_close(&mut self, ctx: &egui::Context) {
        let busy = !self.demo && self.queue.busy();
        if let Some(since) = self.closing {
            if !busy || since.elapsed() > Duration::from_secs(15) {
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            } else {
                ctx.request_repaint_after(Duration::from_millis(100));
            }
        }
        if ctx.input(|i| i.viewport().close_requested()) {
            let let_go = self.closing.is_some_and(|s| !busy || s.elapsed() > Duration::from_secs(15));
            if busy && !let_go {
                ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
                self.close_asked = true;
            }
        } else if !self.demo && self.close_asked && !busy && self.closing.is_none() {
            self.close_asked = false;
        }
    }

    // ----------------------------------------------------------------------------------
    // About and toasts
    // ----------------------------------------------------------------------------------

    fn about_dialog(&mut self, ctx: &egui::Context) {
        if !self.about_open {
            return;
        }
        let p = pal_ctx(ctx);
        let mut close = false;
        let modal = egui::Modal::new(egui::Id::new("about"))
            .frame(widgets::modal_frame(&p))
            .show(ctx, |ui| {
                ui.set_width(400.0);
                ui.vertical_centered(|ui| {
                    let (rect, _) = ui.allocate_exact_size(vec2(84.0, 84.0), Sense::hover());
                    if let Some(logo) = &self.logo {
                        ui.painter().image(
                            logo.id(),
                            rect,
                            Rect::from_min_max(egui::pos2(0.0, 0.0), egui::pos2(1.0, 1.0)),
                            Color32::WHITE,
                        );
                    }
                    ui.add_space(6.0);
                    ui.label(RichText::new("ArchiveForge").font(semibold(26.0)));
                    ui.label(RichText::new(format!("Version {}", env!("CARGO_PKG_VERSION"))).color(p.muted));
                    ui.add_space(10.0);
                    ui.add(
                        egui::Label::new(
                            "Open, extract and create archives: zip, 7z, RAR (extract), tar, gz, xz, zst, cab and ISO, with protection against unsafe archives.",
                        )
                        .wrap(),
                    );
                    ui.add_space(10.0);
                    ui.label(RichText::new("Developed by Zheer Khalid").font(semibold(15.0)));
                    ui.add_space(2.0);
                    ui.hyperlink_to(RichText::new("zheer.dev").color(p.accent), "https://zheer.dev");
                    ui.hyperlink_to(
                        RichText::new("github.com/zheerkhalid/archiveforge").color(p.accent),
                        "https://github.com/zheerkhalid/archiveforge",
                    );
                    ui.add_space(10.0);
                    ui.label(
                        RichText::new("Free and open source under the MIT License. RAR extraction uses the UnRAR library by Alexander Roshal (see NOTICE).")
                            .size(12.0)
                            .color(p.faint),
                    );
                    ui.add_space(14.0);
                    if widgets::primary_button(ui, "Close", true).clicked() {
                        close = true;
                    }
                });
            });
        if close || modal.should_close() {
            self.about_open = false;
        }
    }

    fn toasts_ui(&mut self, ctx: &egui::Context) {
        self.toasts
            .retain(|t| t.born.elapsed().as_secs_f32() < if t.error { 9.0 } else { 4.5 });
        if self.toasts.is_empty() {
            return;
        }
        ctx.request_repaint_after(Duration::from_millis(250));
        let p = pal_ctx(ctx);
        egui::Area::new(egui::Id::new("toasts"))
            .anchor(Align2::RIGHT_BOTTOM, vec2(-18.0, -18.0))
            .order(egui::Order::Tooltip)
            .show(ctx, |ui| {
                ui.with_layout(Layout::bottom_up(Align::Max), |ui| {
                    for t in self.toasts.iter().rev().take(4) {
                        let color = if t.error { p.danger } else { p.accent };
                        Frame::new()
                            .fill(p.card)
                            .stroke(Stroke::new(1.0_f32, color.gamma_multiply(0.7)))
                            .corner_radius(CornerRadius::same(10))
                            .inner_margin(Margin::symmetric(14, 10))
                            .show(ui, |ui| {
                                ui.set_max_width(440.0);
                                ui.horizontal(|ui| {
                                    let icon = if t.error { Icon::ERROR } else { Icon::DONE };
                                    ui.label(RichText::new(icon.glyph()).color(color));
                                    ui.add(egui::Label::new(t.text.as_str()).wrap());
                                });
                            });
                    }
                });
            });
    }

    /// The standard page header: title, subtitle and right-aligned actions.
    pub(super) fn page_header(ui: &mut Ui, title: &str, subtitle: &str, actions: impl FnOnce(&mut Ui)) {
        let p = pal(ui);
        ui.allocate_ui_with_layout(vec2(ui.available_width(), 52.0), Layout::left_to_right(Align::Center), |ui| {
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 2.0;
                ui.label(RichText::new(title).font(semibold(24.0)));
                ui.label(RichText::new(subtitle).color(p.muted));
            });
            ui.with_layout(Layout::right_to_left(Align::Center), actions);
        });
        ui.add_space(6.0);
    }
}

/// Extensions offered in "Open archive".
pub const ARCHIVE_EXTENSIONS: &[&str] = &[
    "zip", "7z", "rar", "tar", "gz", "tgz", "bz2", "tbz2", "xz", "txz", "zst", "tzst", "lz4", "cab", "iso", "001",
    "z01", "exe", "jar", "apk", "epub", "zipx",
];

/// The paths that are archives ArchiveForge can read.
pub fn archives_only(paths: &[PathBuf]) -> Vec<PathBuf> {
    paths.iter().filter(|p| p.is_file() && formats::detect(p).is_ok()).cloned().collect()
}

impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        if self.release_pointer {
            // The drag loop swallowed the button release.
            ctx.input_mut(|i| {
                i.pointer = Default::default();
            });
            self.release_pointer = false;
        }
        self.drain_messages();
        self.finished_jobs(ctx);
        self.handle_screenshot(ctx);
        self.poll_handoff();
        self.handle_keys(ctx);

        self.header(ctx);
        self.rail(ctx);
        let p = pal_ctx(ctx);
        match self.tab {
            Tab::Browse if self.browser.is_some() => self.browse_view(ctx),
            tab => {
                egui::CentralPanel::default()
                    .frame(Frame::new().fill(p.bg).inner_margin(Margin::symmetric(24, 18)))
                    .show(ctx, |ui| match tab {
                        Tab::Home | Tab::Browse => self.home_page(ui),
                        Tab::Create => self.create_page(ui),
                        Tab::Queue => self.queue_page(ui),
                        Tab::Tools => self.tools_page(ui),
                        Tab::Passwords => self.passwords_page(ui),
                        Tab::Settings => self.settings_page(ui),
                    });
            }
        }

        self.ask_dialog(ctx);
        self.extract_dialog(ctx);
        self.add_dialog(ctx);
        self.convert_dialog(ctx);
        self.exists_dialog(ctx);
        self.guard_close(ctx);
        self.close_dialog(ctx);
        self.about_dialog(ctx);
        self.handle_drop(ctx);
        self.toasts_ui(ctx);
        self.save_settings_if_changed();
        if self.running_jobs() > 0 && !self.demo {
            ctx.request_repaint_after(Duration::from_millis(200));
        } else if !self.demo {
            ctx.request_repaint_after(Duration::from_millis(500));
        }
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        if !self.demo {
            crate::shell::clean_own_temp();
        }
    }

    fn raw_input_hook(&mut self, _ctx: &egui::Context, raw_input: &mut egui::RawInput) {
        if self.shot.is_some() {
            raw_input.events.retain(|e| {
                !matches!(
                    e,
                    egui::Event::PointerMoved(_)
                        | egui::Event::MouseMoved(_)
                        | egui::Event::PointerButton { .. }
                        | egui::Event::MouseWheel { .. }
                )
            });
            raw_input.events.push(egui::Event::PointerGone);
            raw_input.hovered_files.clear();
            raw_input.dropped_files.clear();
        }
    }
}
