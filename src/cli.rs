//! The command line: `ArchiveForge x|a|t|l|c|hash|repair ...`.
//!
//! Nothing here asks questions: passwords come from `-p`, existing files
//! are handled as `--overwrite`/`--rename`/`--skip` say (default: skip),
//! and archives that look like decompression bombs are refused unless
//! `--force` is given.

use crate::checksum;
use crate::create::{self, CreateOptions, Solid};
use crate::extract::{self, Choice, Collision, ExtractOptions, FolderMode, Prompt};
use crate::jobs;
use crate::model::{Control, Entry, EntryKind, Format};
use crate::safety::Concern;
use std::path::{Path, PathBuf};

pub const USAGE: &str = "ArchiveForge - open, extract and create archives

Window:
  ArchiveForge [archive or files...]       open the window (archives open for browsing)
  ArchiveForge --demo                       the window with invented example archives

Commands (also as archiveforge.exe from a terminal):
  x <archive> [options]                     extract
      -o <folder>        where to (default: next to the archive)
      -p <password>      password
      --folder smart|always|never   a folder named after the archive (default smart:
                                    only when the archive holds several items)
      --overwrite | --rename | --skip   when a file already exists (default --skip)
      --force            extract even when the archive looks like a decompression bomb
      --no-dates         do not restore file dates
      --codepage <n>     how to read old names that are not Unicode, e.g. 1256 for
                         Arabic/Kurdish, 866 for Cyrillic (default: detected; also for l)
  a <archive> <files or folders...> [options]   create (or add to an existing zip/7z/tar)
      -f zip|7z|tar|tgz|txz|tbz2|tzst|gz|xz|bz2|zst|lz4   format (default: from the name)
      -l 0-9             compression level (default 5)
      -p <password>      encrypt (zip: AES-256; 7z: AES-256 with hidden file names)
      --split <size>     parts of this size, e.g. 100m, 2g, 4g-fat32
      --solid | --no-solid   7z solid blocks (default solid)
      --threads <n>      threads (default: all)
      --exclude <pattern>    leave out, e.g. *.tmp or node_modules/ (repeatable)
      --sfx              self-extracting .exe
  t <archive> [-p <password>]               test integrity
  l <archive> [-p <password>]               list contents
  c <archive> <new archive> [-l 0-9] [-p <password>]   convert to another format
  hash <files...>                           CRC32, SHA-256 and BLAKE3
  repair <archive.zip> [-o <new.zip>]       rescue what is readable from a damaged zip

Other:
  --selftest            check this PC can run ArchiveForge (writes only to a temporary folder)
  --register-menu [--email] [--open-with] [--dry-run]   add the Explorer menu for this user
  --unregister-menu [--dry-run]            remove it
  --help                this text

Exit codes: 0 fine, 1 error, 2 problems found (test) or some files failed.";

struct Args<'a> {
    list: &'a [String],
}

impl<'a> Args<'a> {
    fn has(&self, flag: &str) -> bool {
        self.list.iter().any(|a| a == flag)
    }
    fn value(&self, flag: &str) -> Option<String> {
        self.list.iter().position(|a| a == flag).and_then(|i| self.list.get(i + 1)).cloned()
    }
    fn values(&self, flag: &str) -> Vec<String> {
        self.list
            .windows(2)
            .filter(|w| w[0] == flag)
            .map(|w| w[1].clone())
            .collect()
    }
    /// Arguments that are not options or option values.
    fn plain(&self) -> Vec<String> {
        let takes = ["-o", "-p", "-f", "-l", "--folder", "--split", "--threads", "--exclude", "--codepage"];
        let mut out = Vec::new();
        let mut skip = false;
        for a in self.list {
            if skip {
                skip = false;
                continue;
            }
            if takes.contains(&a.as_str()) {
                skip = true;
                continue;
            }
            if a.starts_with("--") || (a.starts_with('-') && a.len() == 2) {
                continue;
            }
            out.push(a.clone());
        }
        out
    }
}

/// Is this a command for the command line (not the window)?
pub fn is_command(first: &str) -> bool {
    matches!(first, "x" | "e" | "a" | "t" | "l" | "c" | "hash" | "repair")
}

struct CliPrompt {
    password: Option<String>,
    force: bool,
}

impl Prompt for CliPrompt {
    fn password(&self, archive: &Path, wrong: bool) -> Option<String> {
        if wrong || self.password.is_none() {
            eprintln!(
                "{}: {}",
                archive.display(),
                if wrong { "the password is wrong" } else { "a password is needed (-p)" }
            );
            return None;
        }
        None
    }
    fn collision(&self, _: &Path, _: &Entry) -> (Choice, bool) {
        (Choice::Skip, true)
    }
    fn risks(&self, concerns: &[Concern]) -> bool {
        for c in concerns {
            eprintln!("warning: {}", c.text());
        }
        if !self.force {
            eprintln!("Not extracted. Use --force to extract anyway.");
        }
        self.force
    }
}

pub fn run(argv: &[String]) -> i32 {
    let cmd = argv.first().map(String::as_str).unwrap_or("");
    let args = Args { list: &argv[1..] };
    let plain = args.plain();
    let result = match cmd {
        "x" | "e" => cmd_extract(&args, &plain),
        "a" => cmd_add(&args, &plain),
        "t" => cmd_test(&args, &plain),
        "l" => cmd_list(&args, &plain),
        "c" => cmd_convert(&args, &plain),
        "hash" => cmd_hash(&plain),
        "repair" => cmd_repair(&args, &plain),
        _ => Err(format!("Unknown command \"{cmd}\".\n\n{USAGE}")),
    };
    match result {
        Ok(code) => code,
        Err(e) => {
            eprintln!("{e}");
            1
        }
    }
}

fn progress_printer(ctl: &Control) -> (std::sync::Arc<std::sync::atomic::AtomicBool>, std::thread::JoinHandle<()>) {
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let s2 = stop.clone();
    let c = ctl.clone();
    let h = std::thread::spawn(move || {
        let interactive = std::io::IsTerminal::is_terminal(&std::io::stderr());
        let mut last = String::new();
        while !s2.load(std::sync::atomic::Ordering::Relaxed) {
            std::thread::sleep(std::time::Duration::from_millis(250));
            if !interactive {
                continue;
            }
            let line = format!("{:>3.0}%  {}", c.fraction() * 100.0, c.current());
            if line != last {
                let shown: String = line.chars().take(78).collect();
                eprint!("\r{shown:<79}");
                last = line;
            }
        }
        if interactive && !last.is_empty() {
            eprint!("\r{:<79}\r", "");
        }
    });
    (stop, h)
}

fn with_progress<T>(f: impl FnOnce(&Control) -> T) -> T {
    let ctl = Control::new();
    let (stop, h) = progress_printer(&ctl);
    let r = f(&ctl);
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    let _ = h.join();
    r
}

/// `--codepage 1256`.
fn codepage(args: &Args) -> Result<Option<u32>, String> {
    let Some(v) = args.value("--codepage") else { return Ok(None) };
    let known = |cp: &u32| *cp == 65001 || crate::codepage::CANDIDATES.iter().any(|(c, _)| c == cp);
    v.parse().ok().filter(known).map(Some).ok_or_else(|| {
        let list: Vec<String> = crate::codepage::CANDIDATES.iter().map(|(c, _)| c.to_string()).collect();
        format!("\"{v}\" is not a code page ArchiveForge knows ({}, 65001).", list.join(", "))
    })
}

fn one(plain: &[String], what: &str) -> Result<PathBuf, String> {
    plain.first().map(PathBuf::from).ok_or_else(|| format!("Which {what}?\n\n{USAGE}"))
}

fn cmd_extract(args: &Args, plain: &[String]) -> Result<i32, String> {
    let archive = one(plain, "archive")?;
    let dest = args
        .value("-o")
        .map(PathBuf::from)
        .or_else(|| archive.parent().map(Path::to_path_buf))
        .unwrap_or_default();
    let mut o = ExtractOptions::new(dest);
    o.password = args.value("-p");
    o.collision = if args.has("--overwrite") {
        Collision::Overwrite
    } else if args.has("--rename") {
        Collision::Rename
    } else {
        Collision::Skip
    };
    o.folder = match args.value("--folder").as_deref() {
        Some("always") => FolderMode::Always,
        Some("never") => FolderMode::Never,
        _ => FolderMode::Smart,
    };
    o.keep_dates = !args.has("--no-dates");
    o.codepage = codepage(args)?;
    let prompt = CliPrompt {
        password: o.password.clone(),
        force: args.has("--force"),
    };
    let rep = with_progress(|ctl| {
        let (mut r, pw) = jobs::open_archive(&archive, o.password.clone(), o.codepage, &prompt)?;
        o.password = pw;
        extract::extract(r.as_mut(), &o, &prompt, ctl)
    })
    .map_err(|e| e.to_string())?;
    println!("Extracted {} into {}", rep.summary(), rep.dest.display());
    for (p, why) in &rep.blocked {
        println!("  blocked: {p} ({why})");
    }
    for l in &rep.links {
        println!("  link not created: {l}");
    }
    for (p, e) in &rep.errors {
        println!("  failed: {p}: {e}");
    }
    Ok(if rep.errors.is_empty() && rep.blocked.is_empty() { 0 } else { 2 })
}

/// The format a new archive's name asks for: `x.tar.gz`, but also the short
/// forms `x.tgz`, `x.tbz2`, `x.txz`, `x.tzst`; zip when nothing matches.
pub fn format_from_name(target: &Path) -> Format {
    let name = crate::util::file_name(target).to_ascii_lowercase();
    if let Some(f) = Format::CREATE
        .iter()
        .copied()
        .filter(|f| name.ends_with(&format!(".{}", f.extension())))
        .max_by_key(|f| f.extension().len())
    {
        return f;
    }
    name.rsplit_once('.')
        .and_then(|(_, ext)| Format::parse(ext))
        .filter(|f| f.can_create())
        .unwrap_or(Format::Zip)
}

fn create_options(args: &Args, target: &Path) -> Result<CreateOptions, String> {
    let format = match args.value("-f") {
        Some(f) => Format::parse(&f).ok_or(format!("Unknown format \"{f}\"."))?,
        None => format_from_name(target),
    };
    let mut o = CreateOptions { format, ..CreateOptions::default() };
    if !o.format.can_create() {
        return Err(format!("ArchiveForge cannot create {} archives.", o.format));
    }
    if let Some(l) = args.value("-l") {
        o.level = l.parse::<u32>().ok().filter(|l| *l <= 9).ok_or("The level is 0 to 9.")?;
    }
    o.password = args.value("-p");
    if o.password.is_some() && !o.format.supports_password() {
        return Err(format!("{} archives cannot have a password; use zip or 7z.", o.format));
    }
    if let Some(s) = args.value("--split") {
        let size = if s.eq_ignore_ascii_case("4g-fat32") {
            4 * 1024 * 1024 * 1024 - 1
        } else {
            crate::util::parse_size(&s).ok_or(format!("\"{s}\" is not a size (e.g. 100m, 2g)."))?
        };
        o.split = Some(size);
    }
    if args.has("--no-solid") {
        o.solid = Solid::Off;
    } else if args.has("--solid") {
        o.solid = Solid::Whole;
    }
    if let Some(t) = args.value("--threads") {
        o.threads = t.parse().map_err(|_| "--threads needs a number.")?;
    }
    o.excludes = args.values("--exclude");
    o.sfx = args.has("--sfx");
    Ok(o)
}

fn cmd_add(args: &Args, plain: &[String]) -> Result<i32, String> {
    if plain.len() < 2 {
        return Err(format!("Which archive and which files?\n\n{USAGE}"));
    }
    let target = PathBuf::from(&plain[0]);
    let inputs: Vec<PathBuf> = plain[1..].iter().map(PathBuf::from).collect();
    for i in &inputs {
        if !i.exists() {
            return Err(format!("\"{}\" does not exist.", i.display()));
        }
    }
    let opts = create_options(args, &target)?;
    let prompt = CliPrompt {
        password: opts.password.clone(),
        force: true,
    };
    let existing = target.is_file() && opts.split.is_none() && !opts.sfx;
    let kind = if existing {
        jobs::JobKind::Change {
            archive: target.clone(),
            inputs,
            base: None,
            remove: Vec::new(),
            opts: opts.clone(),
            password: opts.password.clone(),
        }
    } else {
        jobs::JobKind::Create {
            target: target.clone(),
            inputs,
            opts,
            email: false,
        }
    };
    let r = with_progress(|ctl| jobs::run(&kind, &prompt, ctl, &jobs::PasswordPolicy::default())).map_err(|e| e.to_string())?;
    let unreadable = match &r {
        jobs::JobResult::Created(c) | jobs::JobResult::Changed(c) => c.unreadable,
        _ => 0,
    };
    match r {
        jobs::JobResult::Created(c) => {
            for f in &c.files {
                println!("{}  {}", crate::util::human_size(std::fs::metadata(f).map(|m| m.len()).unwrap_or(0)), f.display());
            }
            println!(
                "{} items, {} -> {}",
                c.items,
                crate::util::human_size(c.bytes_in),
                crate::util::human_size(c.bytes_out)
            );
            for s in &c.skipped {
                println!("  skipped: {s}");
            }
        }
        jobs::JobResult::Changed(c) => {
            println!("Updated {}", target.display());
            for s in &c.skipped {
                println!("  skipped: {s}");
            }
        }
        _ => {}
    }
    Ok(if unreadable > 0 { 2 } else { 0 })
}

fn cmd_test(args: &Args, plain: &[String]) -> Result<i32, String> {
    let archive = one(plain, "archive")?;
    let pw = args.value("-p");
    let prompt = CliPrompt {
        password: pw.clone(),
        force: true,
    };
    let rep = with_progress(|ctl| {
        let (mut r, pw2) = jobs::open_with_password(&archive, pw.clone(), &prompt)?;
        extract::test(r.as_mut(), pw2, &prompt, ctl)
    })
    .map_err(|e| e.to_string())?;
    for (p, e) in &rep.failed {
        println!("BAD  {p}: {e}");
    }
    if rep.ok() {
        println!("OK   {} files, {} - no errors", rep.files, crate::util::human_size(rep.bytes));
        Ok(0)
    } else {
        println!("{} problem(s) found", rep.failed.len());
        Ok(2)
    }
}

fn cmd_list(args: &Args, plain: &[String]) -> Result<i32, String> {
    let archive = one(plain, "archive")?;
    let pw = args.value("-p");
    let prompt = CliPrompt {
        password: pw.clone(),
        force: true,
    };
    let (r, _) = jobs::open_archive(&archive, pw, codepage(args)?, &prompt).map_err(|e| e.to_string())?;
    let info = r.info();
    println!(
        "{}  {}{}{}",
        info.format.map(|f| f.label()).unwrap_or("?"),
        archive.display(),
        if info.solid { "  solid" } else { "" },
        if info.volumes.len() > 1 { format!("  {} parts", info.volumes.len()) } else { String::new() }
    );
    if !info.comment.is_empty() {
        println!("Comment: {}", info.comment);
    }
    for w in &info.warnings {
        println!("Note: {w}");
    }
    println!("{:>12} {:>12} {:<16} {:<8} {:<10} Name", "Size", "Packed", "Modified", "CRC", "Method");
    for e in &info.entries {
        let kind = match e.kind {
            EntryKind::Dir => "/",
            EntryKind::Symlink => " ->",
            EntryKind::Hardlink => " =>",
            EntryKind::File => "",
        };
        println!(
            "{:>12} {:>12} {:<16} {:<8} {:<10} {}{}{}",
            if e.is_dir() { String::new() } else { e.size.map(|s| s.to_string()).unwrap_or_else(|| "?".into()) },
            e.packed.map(|p| p.to_string()).unwrap_or_default(),
            e.modified.map(crate::util::local_date_text).unwrap_or_default(),
            e.crc.map(|c| format!("{c:08X}")).unwrap_or_default(),
            e.method,
            if e.encrypted { "*" } else { "" },
            e.path,
            kind
        );
    }
    // Solid archives do not record a packed size per file: use the file size.
    let packed = if info.total_packed() > 0 { info.total_packed() } else { info.archive_size };
    println!(
        "{} files, {} ({} packed)",
        info.file_count(),
        crate::util::human_size(info.total_size()),
        crate::util::human_size(packed)
    );
    Ok(0)
}

fn cmd_convert(args: &Args, plain: &[String]) -> Result<i32, String> {
    if plain.len() < 2 {
        return Err(format!("Which archive, and what should the new one be called?\n\n{USAGE}"));
    }
    let src = PathBuf::from(&plain[0]);
    let target = PathBuf::from(&plain[1]);
    let mut opts = create_options(args, &target)?;
    let pw = args.value("-p");
    opts.password = pw.clone();
    let prompt = CliPrompt {
        password: pw.clone(),
        force: args.has("--force"),
    };
    let kind = jobs::JobKind::Convert {
        src,
        target: target.clone(),
        opts,
        password: pw,
        delete_after: false,
    };
    let r = with_progress(|ctl| jobs::run(&kind, &prompt, ctl, &jobs::PasswordPolicy::default())).map_err(|e| e.to_string())?;
    println!("Converted into {}", target.display());
    let lost = match r {
        jobs::JobResult::Created(c) => c.skipped,
        _ => Vec::new(),
    };
    for s in &lost {
        println!("  not converted: {s}");
    }
    Ok(if lost.is_empty() { 0 } else { 2 })
}

fn cmd_hash(plain: &[String]) -> Result<i32, String> {
    if plain.is_empty() {
        return Err("Which files?".into());
    }
    let mut bad = false;
    for f in plain {
        match checksum::of_file(Path::new(f), &Control::new()) {
            Ok(s) => {
                println!("{f}");
                println!("  CRC32    {}", s.crc32);
                println!("  SHA-256  {}", s.sha256);
                println!("  BLAKE3   {}", s.blake3);
            }
            Err(e) => {
                eprintln!("{f}: {e}");
                bad = true;
            }
        }
    }
    Ok(if bad { 1 } else { 0 })
}

fn cmd_repair(args: &Args, plain: &[String]) -> Result<i32, String> {
    let src = one(plain, "archive")?;
    let out = args.value("-o").map(PathBuf::from).unwrap_or_else(|| crate::repair::output_for(&src));
    let rep = with_progress(|ctl| crate::repair::repair_zip(&src, &out, ctl)).map_err(|e| e.to_string())?;
    println!("Rescued {} file(s) into {}", rep.recovered.len(), rep.output.display());
    for (n, why) in &rep.lost {
        println!("  lost: {n} ({why})");
    }
    Ok(if rep.lost.is_empty() { 0 } else { 2 })
}

/// For `a`: the default archive name if only inputs were given.
pub fn default_target(inputs: &[PathBuf], format: Format) -> PathBuf {
    create::suggest_name(inputs, format)
}

#[cfg(test)]
mod format_name_tests {
    use super::*;

    #[test]
    fn short_tar_names_pick_their_format() {
        for (name, f) in [
            ("a.zip", Format::Zip),
            ("a.7z", Format::SevenZ),
            ("a.tar.gz", Format::TarGz),
            ("a.tgz", Format::TarGz),
            ("a.TBZ2", Format::TarBz2),
            ("a.tbz", Format::TarBz2),
            ("a.txz", Format::TarXz),
            ("a.tzst", Format::TarZst),
            ("a.gz", Format::Gz),
            ("a.dat", Format::Zip),
            ("noext", Format::Zip),
        ] {
            assert_eq!(format_from_name(Path::new(name)), f, "{name}");
        }
    }
}
