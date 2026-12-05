//! The egui user interface: Home, the archive browser, Create, the job
//! queue, Tools (test, convert, repair, checksums, batch), Passwords and
//! Settings, plus the dialogs jobs need (password, existing files, risky
//! archives).

mod app;
mod bidi;
mod browse;
mod dialogs;
mod pages;
mod sfx;
mod theme;
mod widgets;

use eframe::egui;
use std::path::PathBuf;

/// How the window was started.
#[derive(Clone, Debug, Default)]
pub struct Options {
    /// Invented archives and jobs; nothing on this PC is read or changed.
    pub demo: bool,
    /// Render one frame of the chosen view to this PNG (1280 x 800), then exit.
    pub screenshot: Option<PathBuf>,
    /// The view to open (demo and screenshots): `home`, `browse`, `preview`,
    /// `kurdish`, `create`, `queue`, `tools`, `passwords`, `settings`,
    /// `password`, `collision`, `risk`, `extract`, `about`.
    pub view: Option<String>,
    /// Force the light theme (for screenshots).
    pub light: bool,
    /// What to do at start: (verb, paths). Verbs: `open`, `extract-here`,
    /// `extract-folder`, `extract-to`, `test`, `add-zip`, `add-7z`,
    /// `add-ask`, `email`.
    pub start: Vec<(String, Vec<PathBuf>)>,
}

/// Starts the window.
pub fn run(options: Options, icon: egui::IconData) -> eframe::Result<()> {
    app::run(options, icon)
}

/// The window of a self-extracting archive.
pub fn run_sfx(exe: PathBuf, icon: egui::IconData) -> eframe::Result<()> {
    sfx::run(exe, icon)
}

/// Whether text has right-to-left letters (drawn by Windows, not egui).
pub fn has_rtl(text: &str) -> bool {
    bidi::needs_native(text)
}
