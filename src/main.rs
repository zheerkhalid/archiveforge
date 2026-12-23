#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use archiveforge::context_menu::{self, DryRun, Integration, RealRegistry};
use archiveforge::ui::{self, Options};
use archiveforge::{cli, handoff, settings, sys};
use eframe::egui;
use std::path::PathBuf;

fn main() -> eframe::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let has = |flag: &str| args.iter().any(|a| a == flag);
    let value = |flag: &str| args.iter().position(|a| a == flag).and_then(|i| args.get(i + 1)).cloned();

    // A self-extracting archive made by ArchiveForge: show the small unpack window.
    if args.is_empty() {
        if let Some(me) = archiveforge::sfx::running_as_sfx() {
            return ui::run_sfx(me, window_icon());
        }
    }
    if has("--help") || has("-h") || has("/?") {
        sys::attach_parent_console();
        println!("{}", cli::USAGE);
        return Ok(());
    }
    if let Some(first) = args.first() {
        if cli::is_command(first) {
            sys::attach_parent_console();
            std::process::exit(cli::run(&args));
        }
    }
    if has("--selftest") {
        sys::attach_parent_console();
        let ok = archiveforge::selftest::run(|line| println!("{line}"));
        println!("{}", if ok { "SELFTEST PASSED" } else { "SELFTEST FAILED" });
        std::process::exit(if ok { 0 } else { 1 });
    }
    if has("--register-menu") || has("--unregister-menu") || (has("--open-with") && !has("--menu")) {
        sys::attach_parent_console();
        let exe = std::env::current_exe().unwrap_or_default();
        let what = Integration {
            menu: has("--register-menu"),
            email: has("--email"),
            open_with: has("--open-with"),
        };
        let add = !has("--unregister-menu") && (what.menu || what.open_with);
        let result = if has("--dry-run") {
            let mut reg = DryRun::default();
            let r = if add { context_menu::register(&mut reg, &exe, what) } else { context_menu::unregister(&mut reg) };
            for line in &reg.log {
                println!("{line}");
            }
            r
        } else if add {
            context_menu::register(&mut RealRegistry, &exe, what)
        } else {
            context_menu::unregister(&mut RealRegistry)
        };
        if let Err(e) = &result {
            eprintln!("{e}");
        }
        std::process::exit(if result.is_ok() { 0 } else { 1 });
    }

    // The demo and screenshots: invented archives, nothing on this PC is touched.
    if has("--demo") || has("--screenshot") {
        let options = Options {
            demo: true,
            screenshot: value("--screenshot").map(PathBuf::from),
            view: value("--view").or_else(|| std::env::var("ARCHIVEFORGE_VIEW").ok()),
            light: has("--light"),
            ..Default::default()
        };
        return ui::run(options, window_icon());
    }

    // From Explorer: "--menu <verb> <path>"; or paths dropped on the program.
    let (verb, paths): (String, Vec<PathBuf>) = match value("--menu") {
        Some(v) => (
            v.clone(),
            args.iter()
                .skip_while(|a| *a != "--menu")
                .skip(2)
                .filter(|a| !a.starts_with("--"))
                .map(PathBuf::from)
                .collect(),
        ),
        None => ("open".into(), args.iter().filter(|a| !a.starts_with("--")).map(PathBuf::from).collect()),
    };

    // Full paths: the window that takes them may run in another folder.
    let paths: Vec<PathBuf> = paths.into_iter().map(|p| std::path::absolute(&p).unwrap_or(p)).collect();

    // One window: further copies hand their paths over and exit.
    let Some(_instance) = sys::single_instance("ArchiveForge.Window") else {
        if !paths.is_empty() {
            let _ = handoff::send(&settings::app_dir(), &verb, &paths);
        }
        return Ok(());
    };
    // Copies started at the same moment (several files selected in
    // Explorer) leave their paths in the inbox; collect them with ours.
    let mut start = Vec::new();
    if !paths.is_empty() {
        start.push((verb, paths));
    }
    ui::run(Options { start, ..Default::default() }, window_icon())
}

fn window_icon() -> egui::IconData {
    let bytes = include_bytes!(concat!(env!("OUT_DIR"), "/icon-256.png"));
    match image::load_from_memory(bytes) {
        Ok(img) => {
            let rgba = img.into_rgba8();
            let (width, height) = rgba.dimensions();
            egui::IconData {
                rgba: rgba.into_raw(),
                width,
                height,
            }
        }
        Err(_) => egui::IconData::default(),
    }
}
