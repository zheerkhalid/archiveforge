//! Extracting and testing archives.
//!
//! Every path is checked by [`crate::safety`] before anything is written,
//! files are written under a temporary name and renamed when complete (so a
//! cancelled or damaged entry never leaves a half file under the real name),
//! sizes are held to what the archive declared, and the user is asked before
//! an archive that would expand suspiciously far is extracted.

use crate::formats::{Data, Flow, Reader};
use crate::model::{ArcError, ArcResult, Control, Entry, EntryKind, Format};
use crate::safety::{self, Concern, Limits};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum Collision {
    /// Ask each time (with "do this for all").
    #[default]
    Ask,
    Overwrite,
    /// Overwrite only when the archived file is newer.
    OverwriteOlder,
    /// Keep both: the new one gets " (2)".
    Rename,
    Skip,
}

impl Collision {
    pub const ALL: [Collision; 5] = [
        Collision::Ask,
        Collision::Overwrite,
        Collision::OverwriteOlder,
        Collision::Rename,
        Collision::Skip,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Collision::Ask => "Ask me",
            Collision::Overwrite => "Replace",
            Collision::OverwriteOlder => "Replace if older",
            Collision::Rename => "Keep both (rename)",
            Collision::Skip => "Skip",
        }
    }
}

/// The answer to "this file already exists".
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Choice {
    Overwrite,
    Rename,
    Skip,
    Cancel,
}

/// Whether a folder named after the archive is created.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum FolderMode {
    /// Only when the archive has more than one item at its top (no file spam).
    #[default]
    Smart,
    /// Always into "Name\" (merged with an existing folder of that name).
    Always,
    /// Straight into the destination.
    Never,
}

/// Questions an extraction may need answered. The window shows dialogs;
/// the command line uses its flags.
pub trait Prompt: Sync {
    /// A password (`wrong`: the previous one was not correct). `None` gives up.
    fn password(&self, archive: &Path, wrong: bool) -> Option<String>;
    /// What to do with an existing file; the bool means "for all the rest".
    fn collision(&self, target: &Path, entry: &Entry) -> (Choice, bool);
    /// Agree to go on despite these concerns.
    fn risks(&self, concerns: &[Concern]) -> bool;
    /// Whether the user asked to keep the password they typed (it is only
    /// saved once it has opened something).
    fn keep_password(&self) -> bool {
        false
    }
}

/// A prompt that never asks: no password, skip existing files, refuse risks.
pub struct NoPrompt;

impl Prompt for NoPrompt {
    fn password(&self, _: &Path, _: bool) -> Option<String> {
        None
    }
    fn collision(&self, _: &Path, _: &Entry) -> (Choice, bool) {
        (Choice::Skip, true)
    }
    fn risks(&self, _: &[Concern]) -> bool {
        false
    }
}

#[derive(Clone, Debug)]
pub struct ExtractOptions {
    pub dest: PathBuf,
    pub folder: FolderMode,
    pub collision: Collision,
    pub keep_dates: bool,
    pub password: Option<String>,
    /// Only these entry ids (`None`: everything under `base`).
    pub only: Option<Vec<usize>>,
    /// Extract relative to this folder inside the archive (browsing a sub
    /// folder): `docs/2024` makes `docs/2024/a.txt` land as `a.txt`.
    pub base: Option<String>,
    pub limits: Limits,
    /// Copy the archive's "downloaded from the internet" mark to the files.
    pub keep_web_mark: bool,
    /// Read legacy names in this code page (`None`: detect it).
    pub codepage: Option<u32>,
    /// Name of the folder for [`FolderMode`] (default: the archive's name).
    pub folder_name: Option<String>,
}

impl ExtractOptions {
    pub fn new(dest: impl Into<PathBuf>) -> ExtractOptions {
        ExtractOptions {
            dest: dest.into(),
            folder: FolderMode::Smart,
            collision: Collision::Ask,
            keep_dates: true,
            password: None,
            only: None,
            base: None,
            limits: Limits::default(),
            keep_web_mark: true,
            codepage: None,
            folder_name: None,
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct Report {
    /// The folder the items went into.
    pub dest: PathBuf,
    pub files: u64,
    pub dirs: u64,
    pub bytes: u64,
    pub skipped_existing: u64,
    pub renamed: u64,
    /// Entries refused for their path: (path, reason).
    pub blocked: Vec<(String, String)>,
    /// Links that were not created.
    pub links: Vec<String>,
    /// Entries that failed: (path, error).
    pub errors: Vec<(String, String)>,
    /// The password that worked (to offer saving it).
    pub password: Option<String>,
    /// What the user agreed to.
    pub concerns: Vec<Concern>,
}

impl Report {
    pub fn summary(&self) -> String {
        let mut s = format!(
            "{} file{} ({})",
            self.files,
            if self.files == 1 { "" } else { "s" },
            crate::util::human_size(self.bytes)
        );
        if self.skipped_existing > 0 {
            s += &format!(", {} existing skipped", self.skipped_existing);
        }
        if self.renamed > 0 {
            s += &format!(", {} renamed", self.renamed);
        }
        if !self.blocked.is_empty() {
            s += &format!(", {} blocked for safety", self.blocked.len());
        }
        if !self.links.is_empty() {
            s += &format!(
                ", {} link{} skipped",
                self.links.len(),
                if self.links.len() == 1 { "" } else { "s" }
            );
        }
        if !self.errors.is_empty() {
            s += &format!(", {} failed", self.errors.len());
        }
        s
    }
}

/// Whether an extraction put every item of the whole archive on disk, so
/// the archive may be thrown away ("delete after extracting"). Items that
/// were skipped because a file of that name was kept, failed, blocked or
/// skipped links all keep the archive.
pub fn complete(rep: &Report, opts: &ExtractOptions) -> bool {
    opts.only.is_none()
        && opts.base.as_deref().map(str::is_empty).unwrap_or(true)
        && rep.errors.is_empty()
        && rep.blocked.is_empty()
        && rep.links.is_empty()
        && rep.skipped_existing == 0
}

/// The archive's name without its extensions (`photos.tar.gz` -> `photos`,
/// `backup.7z.001` -> `backup`, `set.part1.rar` -> `set`).
pub fn archive_stem(path: &Path) -> String {
    let mut name = crate::util::file_name(path);
    loop {
        let lower = name.to_ascii_lowercase();
        let mut cut = None;
        if let Some(dot) = lower.rfind('.') {
            let ext = &lower[dot + 1..];
            let digits = |s: &str| !s.is_empty() && s.chars().all(|c| c.is_ascii_digit());
            let numeric = digits(ext);
            let z_part = ext.len() == 3 && ext.starts_with('z') && digits(&ext[1..]);
            let r_part = ext.len() == 3 && ext.starts_with('r') && digits(&ext[1..]);
            let part = ext.len() > 4 && ext.starts_with("part") && digits(&ext[4..]);
            let known = Format::parse(ext).is_some()
                || matches!(ext, "tgz" | "tbz" | "tbz2" | "txz" | "tzst" | "exe" | "gzip" | "zstd");
            if dot > 0 && (numeric || z_part || r_part || part || known) {
                cut = Some(dot);
            }
        }
        match cut {
            Some(d) => name.truncate(d),
            None => break,
        }
    }
    let name = safety::clean_component(&name);
    if name.is_empty() {
        "Extracted".into()
    } else {
        name
    }
}

/// The path of an entry relative to `base` (`None` when outside it).
fn relative<'a>(path: &'a str, base: Option<&str>) -> Option<&'a str> {
    match base {
        None | Some("") => Some(path),
        Some(b) => path
            .strip_prefix(b)
            .and_then(|rest| rest.strip_prefix('/'))
            .filter(|r| !r.is_empty()),
    }
}

/// The entries an extraction covers.
pub fn selected(entries: &[Entry], opts: &ExtractOptions) -> Vec<usize> {
    let only: Option<std::collections::HashSet<usize>> = opts.only.as_ref().map(|o| o.iter().copied().collect());
    entries
        .iter()
        .filter(|e| match &only {
            Some(ids) => ids.contains(&e.id),
            None => true,
        })
        .filter(|e| relative(&e.path, opts.base.as_deref()).is_some())
        .map(|e| e.id)
        .collect()
}

/// Whether "extract here" should make a folder: more than one item at the top.
pub fn needs_folder(entries: &[Entry], ids: &[usize], base: Option<&str>) -> bool {
    let ids: std::collections::HashSet<usize> = ids.iter().copied().collect();
    let mut tops: Vec<&str> = Vec::new();
    for e in entries.iter().filter(|e| ids.contains(&e.id)) {
        if let Some(rel) = relative(&e.path, base) {
            let top = rel.split('/').next().unwrap_or(rel);
            // "./": the destination itself.
            if !top.is_empty() && !tops.contains(&top) {
                tops.push(top);
                if tops.len() > 1 {
                    return true;
                }
            }
        }
    }
    false
}

/// Free bytes on the volume holding `path`.
#[cfg(windows)]
pub fn free_space(path: &Path) -> Option<u64> {
    use windows::core::PCWSTR;
    use windows::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;
    let mut probe = path.to_path_buf();
    while !probe.exists() {
        probe = probe.parent()?.to_path_buf();
    }
    let w = crate::sys::wide(&probe.to_string_lossy());
    let mut free = 0u64;
    // SAFETY: NUL-terminated path; out-parameter owned here.
    unsafe { GetDiskFreeSpaceExW(PCWSTR(w.as_ptr()), Some(&mut free), None, None) }.ok()?;
    Some(free)
}

#[cfg(not(windows))]
pub fn free_space(_path: &Path) -> Option<u64> {
    None
}

/// The archive's "downloaded from the internet" mark, if any.
pub fn web_mark(archive: &Path) -> Option<Vec<u8>> {
    let mut s = archive.as_os_str().to_os_string();
    s.push(":Zone.Identifier");
    let data = fs::read(PathBuf::from(s)).ok()?;
    (!data.is_empty() && data.len() < 64 * 1024).then_some(data)
}

pub fn write_web_mark(target: &Path, mark: &[u8]) {
    let mut s = target.as_os_str().to_os_string();
    s.push(":Zone.Identifier");
    let _ = fs::write(PathBuf::from(s), mark);
}

#[cfg(windows)]
fn set_attributes(path: &Path, attr: u32) {
    use windows::core::PCWSTR;
    use windows::Win32::Storage::FileSystem::{SetFileAttributesW, FILE_FLAGS_AND_ATTRIBUTES};
    // Only read-only and hidden (and archive); never "system".
    let keep = attr & (0x1 | 0x2 | 0x20);
    if keep & 0x3 == 0 {
        return;
    }
    let w = crate::sys::wide(&path.to_string_lossy());
    // SAFETY: NUL-terminated path.
    let _ = unsafe { SetFileAttributesW(PCWSTR(w.as_ptr()), FILE_FLAGS_AND_ATTRIBUTES(keep)) };
}

#[cfg(not(windows))]
fn set_attributes(_path: &Path, _attr: u32) {}

fn file_times(e: &Entry) -> Option<fs::FileTimes> {
    let m = e.modified?;
    #[allow(unused_mut)]
    let mut t = fs::FileTimes::new().set_modified(crate::util::system_time(m));
    #[cfg(windows)]
    {
        use std::os::windows::fs::FileTimesExt;
        if let Some(c) = e.created {
            t = t.set_created(crate::util::system_time(c));
        }
    }
    Some(t)
}

/// The last touches on a finished file while it still has its temporary
/// name: the "downloaded" mark first (writing it changes the file's date),
/// then the dates. Read-only is set at the very end, because Windows refuses
/// both on a read-only file and the mark would silently be missing.
fn finish_file(tmp: &Path, e: &Entry, keep_dates: bool, mark: Option<&[u8]>) {
    if let Ok(m) = fs::metadata(tmp) {
        let mut p = m.permissions();
        if p.readonly() {
            #[allow(clippy::permissions_set_readonly_false)]
            p.set_readonly(false);
            let _ = fs::set_permissions(tmp, p);
        }
    }
    if let Some(m) = mark {
        write_web_mark(tmp, m);
    }
    if keep_dates {
        if let Some(t) = file_times(e) {
            if let Ok(f) = OpenOptions::new().write(true).open(tmp) {
                let _ = f.set_times(t);
            }
        }
    }
}

/// The disk is full: going on would only fail for every other item too.
fn disk_full(e: &ArcError) -> bool {
    matches!(e, ArcError::Io(io) if matches!(io.raw_os_error(), Some(39) | Some(112)))
}

fn set_dir_times(path: &Path, e: &Entry) {
    let Some(t) = file_times(e) else { return };
    let mut o = OpenOptions::new();
    o.write(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        o.custom_flags(0x0200_0000); // FILE_FLAG_BACKUP_SEMANTICS: open a folder
    }
    if let Ok(f) = o.open(path) {
        let _ = f.set_times(t);
    }
}

/// Refuses to replace a folder (a file cannot take its place).
fn check_replaceable(path: &Path) -> io::Result<()> {
    if let Ok(m) = fs::symlink_metadata(path) {
        if m.is_dir() && !safety::is_link(path) {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!("a folder named \"{}\" is in the way", path.display()),
            ));
        }
    }
    Ok(())
}

/// Puts the finished `tmp` in place of an existing `target` (a file, or a
/// link, which is replaced and never followed). The old file is only gone
/// once the new one has its name; if the move fails, it is left as it was.
fn replace_with(tmp: &Path, target: &Path) -> io::Result<()> {
    check_replaceable(target)?;
    let Ok(m) = fs::symlink_metadata(target) else {
        return fs::rename(tmp, target);
    };
    let link = safety::is_link(target);
    let mut perms = m.permissions();
    let was_readonly = perms.readonly() && !link;
    if was_readonly {
        #[allow(clippy::permissions_set_readonly_false)]
        perms.set_readonly(false);
        let _ = fs::set_permissions(target, perms.clone());
    }
    if link && m.is_dir() {
        // A directory link: rename cannot replace it. Move it aside first.
        let aside = crate::util::unique_path(&target.with_extension("afold"), |p| {
            fs::symlink_metadata(p).is_ok()
        });
        fs::rename(target, &aside)?;
        if let Err(e) = fs::rename(tmp, target) {
            let _ = fs::rename(&aside, target);
            return Err(e);
        }
        let _ = fs::remove_dir(&aside);
        return Ok(());
    }
    match fs::rename(tmp, target) {
        Ok(()) => Ok(()),
        Err(e) => {
            if was_readonly {
                perms.set_readonly(true);
                let _ = fs::set_permissions(target, perms);
            }
            Err(e)
        }
    }
}

/// An item that has no place to go (a file where its folder should be, a
/// link in the way): it is reported and the others go on.
fn place_failed(report: &mut Report, e: &Entry, err: io::Error) -> ArcResult<Flow> {
    match ArcError::from(err) {
        ArcError::Cancelled => Err(ArcError::Cancelled),
        ArcError::Unsafe(why) => {
            report.blocked.push((e.path.clone(), why));
            Ok(Flow::Continue)
        }
        other => {
            report.errors.push((e.path.clone(), other.to_string()));
            Ok(Flow::Continue)
        }
    }
}

/// Copies with progress, cancel and a size cap.
fn copy_capped(
    r: &mut dyn Read,
    w: &mut dyn Write,
    cap: Option<u64>,
    ctl: &Control,
    budget: &mut dyn FnMut(u64) -> io::Result<()>,
) -> io::Result<u64> {
    let mut buf = vec![0u8; 256 * 1024];
    let mut total = 0u64;
    loop {
        ctl.check()?;
        let n = match r.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted && e.get_ref().is_none() => continue,
            Err(e) => return Err(e),
        };
        total += n as u64;
        if let Some(c) = cap {
            if total > c {
                return Err(crate::model::tagged_io(crate::model::TagKind::Unsafe(
                    "an item is larger than the archive says (a sign of a zip bomb or damage)".into(),
                )));
            }
        }
        budget(n as u64)?;
        w.write_all(&buf[..n])?;
        ctl.add_done(n as u64);
    }
    Ok(total)
}

/// Asks for (and checks) a password when the selection needs one.
pub fn settle_password(
    reader: &mut dyn Reader,
    ids: &[usize],
    given: Option<String>,
    prompt: &dyn Prompt,
    scratch: &Path,
) -> ArcResult<Option<String>> {
    let info = reader.info();
    let set: std::collections::HashSet<usize> = ids.iter().copied().collect();
    let first = info
        .entries
        .iter()
        .find(|e| set.contains(&e.id) && e.encrypted && e.kind == EntryKind::File)
        .map(|e| (e.id, e.size.unwrap_or(0)));
    let Some((probe, size)) = first else {
        return Ok(given);
    };
    let archive = info.path.clone();
    let mut pw = given;
    let mut wrong = false;
    for _ in 0..1000 {
        let candidate = match pw.take() {
            Some(p) => p,
            None => match prompt.password(&archive, wrong) {
                Some(p) => p,
                None => {
                    return Err(if wrong {
                        ArcError::WrongPassword
                    } else {
                        ArcError::NeedPassword
                    })
                }
            },
        };
        // Decode the first encrypted item (fully when small, so its checksum is checked).
        // Never more than the declared size (+1, so the end and its checksum
        // are reached): a lying header cannot make this fill memory.
        let max = if size <= 16 * 1024 * 1024 { size + 1 } else { 1024 * 1024 };
        match crate::formats::read_entry(reader, probe, Some(&candidate), scratch, max) {
            Ok(_) => return Ok(Some(candidate)),
            Err(ArcError::WrongPassword) | Err(ArcError::NeedPassword) | Err(ArcError::Corrupt(_)) => {
                wrong = true
            }
            Err(ArcError::Io(e)) if e.kind() == io::ErrorKind::InvalidData || e.kind() == io::ErrorKind::Other => {
                wrong = true
            }
            Err(e) => return Err(e),
        }
    }
    Err(ArcError::WrongPassword)
}

/// Extracts according to `opts`.
pub fn extract(
    reader: &mut dyn Reader,
    opts: &ExtractOptions,
    prompt: &dyn Prompt,
    ctl: &Control,
) -> ArcResult<Report> {
    let info = reader.info().clone();
    let ids = selected(&info.entries, opts);
    let mut report = Report::default();

    let concerns = safety::assess(&info, &opts.limits, Some(&ids));
    if concerns.iter().any(|c| c.is_fatal()) {
        return Err(ArcError::Unsafe(
            "several entries share the same compressed data, which is how extreme zip bombs are built"
                .into(),
        ));
    }
    if concerns.iter().any(|c| c.needs_consent()) && !prompt.risks(&concerns) {
        return Err(ArcError::Cancelled);
    }
    report.concerns = concerns;

    // Where the items go. A full path, so long names work and nothing
    // depends on the current folder.
    let dest = std::path::absolute(if opts.dest.as_os_str().is_empty() { Path::new(".") } else { &opts.dest })?;
    fs::create_dir_all(&dest)?;
    let mut made_root = false;
    let folder_name = opts
        .folder_name
        .clone()
        .map(|n| safety::clean_component(&n))
        .unwrap_or_else(|| archive_stem(&info.path));
    let root = match opts.folder {
        FolderMode::Never => dest.clone(),
        FolderMode::Always => {
            made_root = !dest.join(&folder_name).exists();
            safety::make_dirs(&dest, &[folder_name])?
        }
        FolderMode::Smart => {
            if needs_folder(&info.entries, &ids, opts.base.as_deref()) {
                let target = crate::util::unique_path(&dest.join(&folder_name), |p| p.exists());
                made_root = true;
                let name = crate::util::file_name(&target);
                safety::make_dirs(&dest, &[name])?
            } else {
                dest.clone()
            }
        }
    };
    report.dest = root.clone();

    let set: std::collections::HashSet<usize> = ids.iter().copied().collect();
    let total = crate::model::total_of(info.entries.iter().filter(|e| set.contains(&e.id)).filter_map(|e| e.size));
    if let Some(free) = free_space(&root) {
        if total > free {
            if made_root {
                let _ = fs::remove_dir(&root);
            }
            return Err(ArcError::Other(format!(
                "There is not enough free space: the items need {}, the drive has {} free.",
                crate::util::human_size(total),
                crate::util::human_size(free)
            )));
        }
    }
    ctl.set_total(total);

    // A scratch folder on the same drive, so finished files are only renamed.
    // Numbered: two jobs may unpack into the same folder.
    static N: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let scratch = root.join(format!(".archiveforge-{}-{n}.tmp", std::process::id()));
    fs::create_dir_all(&scratch)?;
    set_attributes(&scratch, 0x2);

    let result = run_extract(reader, opts, prompt, ctl, &info, &ids, &root, &scratch, &mut report);
    let _ = fs::remove_dir_all(&scratch);
    if result.is_err() && made_root {
        // A cancelled password question must not leave an empty folder (only
        // an empty one can be removed this way).
        let _ = fs::remove_dir(&root);
    }
    match result {
        Ok(()) => Ok(report),
        Err(ArcError::Io(e)) if e.kind() == io::ErrorKind::InvalidData => {
            Err(ArcError::Corrupt(e.to_string()))
        }
        Err(e) => Err(e),
    }
}

#[allow(clippy::too_many_arguments)]
fn run_extract(
    reader: &mut dyn Reader,
    opts: &ExtractOptions,
    prompt: &dyn Prompt,
    ctl: &Control,
    info: &crate::model::ArchiveInfo,
    ids: &[usize],
    root: &Path,
    scratch: &Path,
    report: &mut Report,
) -> ArcResult<()> {
    let password = settle_password(reader, ids, opts.password.clone(), prompt, scratch)?;
    report.password = password.clone();
    let mark = if opts.keep_web_mark {
        web_mark(&info.path)
    } else {
        None
    };
    let random_access = matches!(
        info.format,
        Some(Format::Zip) | Some(Format::Cab) | Some(Format::Iso)
    );
    let mut policy = opts.collision;
    let mut dirs: Vec<(PathBuf, Entry)> = Vec::new();
    let mut written: HashMap<String, PathBuf> = HashMap::new();
    // What this run already put on disk: lower-case target -> path in the archive.
    let mut made: HashMap<String, String> = HashMap::new();
    let on_disk = |p: &Path| p.to_string_lossy().to_lowercase();
    let is_tar = info.format.map(Format::is_tar).unwrap_or(false);
    // The size a .gz records is only a hint: it counts just the last part of
    // a joined file and wraps at 4 GB.
    let size_is_hint = info.format.map(Format::single_stream).unwrap_or(false);
    let mut unknown_budget: u64 = 0;
    let mut asked_unknown = false;
    let limits = opts.limits;
    let wanted: std::collections::HashSet<usize> = ids.iter().copied().collect();
    let mut part_n = 0u64;

    reader.visit(
        &|e| wanted.contains(&e.id),
        password.as_deref(),
        scratch,
        &mut |e, data| {
            ctl.check()?;
            let rel = relative(&e.path, opts.base.as_deref())
                .unwrap_or(&e.path)
                .to_string();
            let parts = match safety::check_path(&rel) {
                Ok(p) => p,
                // "./" (tar czf x.tgz ./dir): the destination itself.
                Err(safety::Blocked::Empty) if e.kind == EntryKind::Dir => return Ok(Flow::Continue),
                Err(why) => {
                    report.blocked.push((e.path.clone(), why.text().to_string()));
                    return Ok(Flow::Continue);
                }
            };
            ctl.set_current(&rel);
            let data = match data {
                Data::Failed(ArcError::Cancelled) => return Err(ArcError::Cancelled),
                Data::Failed(err) => {
                    report.errors.push((e.path.clone(), err.to_string()));
                    return Ok(Flow::Continue);
                }
                other => other,
            };
            match e.kind {
                EntryKind::Symlink => {
                    report.links.push(e.path.clone());
                    return Ok(Flow::Continue);
                }
                EntryKind::Dir => {
                    let p = match safety::make_dirs(root, &parts) {
                        Ok(p) => p,
                        Err(err) => return place_failed(report, e, err),
                    };
                    dirs.push((p, e.clone()));
                    report.dirs += 1;
                    return Ok(Flow::Continue);
                }
                _ => {}
            }
            let parent = match safety::make_dirs(root, &parts[..parts.len() - 1]) {
                Ok(p) => p,
                Err(err) => return place_failed(report, e, err),
            };
            let mut target = parent.join(&parts[parts.len() - 1]);
            let mut replace = false;

            if fs::symlink_metadata(&target).is_ok() {
                let earlier = made.get(&on_disk(&target));
                let choice = match policy {
                    // The item in the way came from this same archive. A tar
                    // may hold newer versions of a file after older ones;
                    // anything else is two names that are the same on Windows
                    // ("A.txt" and "a.txt"), and both are kept.
                    _ if earlier.is_some() => {
                        if is_tar && earlier == Some(&e.path) {
                            Choice::Overwrite
                        } else {
                            Choice::Rename
                        }
                    }
                    Collision::Overwrite => Choice::Overwrite,
                    Collision::Rename => Choice::Rename,
                    Collision::Skip => Choice::Skip,
                    Collision::OverwriteOlder => {
                        let old = fs::metadata(&target)
                            .and_then(|m| m.modified())
                            .ok()
                            .map(crate::util::unix_of);
                        match (old, e.modified) {
                            (Some(o), Some(n)) if n > o + 2 => Choice::Overwrite,
                            _ => Choice::Skip,
                        }
                    }
                    Collision::Ask => {
                        let (c, all) = prompt.collision(&target, e);
                        if all {
                            policy = match c {
                                Choice::Overwrite => Collision::Overwrite,
                                Choice::Rename => Collision::Rename,
                                Choice::Skip => Collision::Skip,
                                Choice::Cancel => Collision::Ask,
                            };
                        }
                        c
                    }
                };
                match choice {
                    Choice::Cancel => return Err(ArcError::Cancelled),
                    Choice::Skip => {
                        report.skipped_existing += 1;
                        if let Some(s) = e.size {
                            ctl.add_done(s);
                        }
                        return Ok(Flow::Continue);
                    }
                    Choice::Rename => {
                        target =
                            crate::util::unique_path(&target, |p| fs::symlink_metadata(p).is_ok());
                        report.renamed += 1;
                    }
                    // The old file stays until the new one is complete
                    // (replaced below): a failure, a wrong password or a
                    // cancel must never cost the user the file they had.
                    Choice::Overwrite => {
                        if let Err(err) = check_replaceable(&target) {
                            return place_failed(report, e, err);
                        }
                        replace = true;
                    }
                }
            }

            part_n += 1;
            let tmp = scratch.join(format!("{part_n}.part"));
            let cap = if size_is_hint { None } else { e.size };
            let outcome: io::Result<u64> = match data {
                Data::Failed(_) => unreachable!("handled above"),
                Data::File(p) => (|| {
                    let len = fs::metadata(&p)?.len();
                    if let Some(c) = cap {
                        if len > c {
                            return Err(crate::model::tagged_io(crate::model::TagKind::Unsafe(
                                "an item is larger than the archive says".into(),
                            )));
                        }
                    }
                    fs::rename(&p, &tmp).or_else(|_| fs::copy(&p, &tmp).map(|_| ()))?;
                    ctl.add_done(len);
                    Ok(len)
                })(),
                Data::Stream(r) => {
                    if e.kind == EntryKind::Hardlink {
                        // A second name for an earlier file: copy it.
                        let src = e
                            .link_target
                            .as_deref()
                            .map(crate::model::normalize_path)
                            .and_then(|t| written.get(&t).cloned());
                        match src {
                            Some(s) => (|| io::copy(&mut File::open(&s)?, &mut File::create(&tmp)?))(),
                            None => {
                                report.errors.push((
                                    e.path.clone(),
                                    "it is a link to an item that was not extracted".into(),
                                ));
                                return Ok(Flow::Continue);
                            }
                        }
                    } else {
                        (|| {
                            let mut out = File::create(&tmp)?;
                            let mut budget = |n: u64| -> io::Result<()> {
                                if cap.is_none() {
                                    unknown_budget += n;
                                    if unknown_budget > limits.max_total && !asked_unknown {
                                        asked_unknown = true;
                                        if !prompt.risks(&[Concern::Huge {
                                            total: unknown_budget,
                                        }]) {
                                            return Err(crate::model::cancelled_io());
                                        }
                                    }
                                }
                                Ok(())
                            };
                            copy_capped(r, &mut out, cap, ctl, &mut budget)
                        })()
                    }
                }
            };
            match outcome {
                Ok(n) => {
                    finish_file(&tmp, e, opts.keep_dates, mark.as_deref());
                    let moved = if replace {
                        replace_with(&tmp, &target)
                    } else {
                        fs::rename(&tmp, &target)
                    };
                    if let Err(err) = moved {
                        // Usually the old file is open in another program: say
                        // so for this one and go on with the others.
                        let _ = fs::remove_file(&tmp);
                        return place_failed(report, e, err);
                    }
                    if e.attributes != 0 {
                        set_attributes(&target, e.attributes);
                    }
                    report.files += 1;
                    report.bytes += n;
                    ctl.file_done();
                    made.insert(on_disk(&target), e.path.clone());
                    written.insert(e.path.clone(), target);
                    Ok(Flow::Continue)
                }
                Err(err) => {
                    let _ = fs::remove_file(&tmp);
                    let a = ArcError::from(err);
                    match a {
                        ArcError::Cancelled
                        | ArcError::Unsafe(_)
                        | ArcError::WrongPassword
                        | ArcError::NeedPassword => Err(a),
                        other if random_access && !disk_full(&other) => {
                            report.errors.push((e.path.clone(), other.to_string()));
                            Ok(Flow::Continue)
                        }
                        other => Err(other),
                    }
                }
            }
        },
    )?;

    if opts.keep_dates {
        dirs.sort_by_key(|(p, _)| std::cmp::Reverse(p.components().count()));
        for (p, e) in &dirs {
            set_dir_times(p, e);
        }
    }
    Ok(())
}

/// What a test found.
#[derive(Clone, Debug, Default)]
pub struct TestReport {
    pub files: u64,
    pub bytes: u64,
    pub failed: Vec<(String, String)>,
    pub password: Option<String>,
}

impl TestReport {
    pub fn ok(&self) -> bool {
        self.failed.is_empty()
    }
}

/// Decodes every file and checks its checksum, writing nothing.
pub fn test(
    reader: &mut dyn Reader,
    password: Option<String>,
    prompt: &dyn Prompt,
    ctl: &Control,
) -> ArcResult<TestReport> {
    let info = reader.info().clone();
    let ids: Vec<usize> = info.entries.iter().map(|e| e.id).collect();
    let scratch = crate::sys::work_dir("test");
    fs::create_dir_all(&scratch)?;
    let mut rep = TestReport::default();
    let result = run_test(reader, password, prompt, ctl, &info, &ids, &scratch, &mut rep);
    let _ = fs::remove_dir_all(&scratch);
    match result {
        Ok(()) => Ok(rep),
        Err(ArcError::Cancelled) => Err(ArcError::Cancelled),
        Err(e @ (ArcError::WrongPassword | ArcError::NeedPassword)) => Err(e),
        Err(e) => {
            rep.failed.push(("(archive)".into(), e.to_string()));
            Ok(rep)
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn run_test(
    reader: &mut dyn Reader,
    password: Option<String>,
    prompt: &dyn Prompt,
    ctl: &Control,
    info: &crate::model::ArchiveInfo,
    ids: &[usize],
    scratch: &Path,
    rep: &mut TestReport,
) -> ArcResult<()> {
    let pw = settle_password(reader, ids, password, prompt, scratch)?;
    rep.password = pw.clone();
    ctl.set_total(info.total_size());
    let random_access = matches!(
        info.format,
        Some(Format::Zip) | Some(Format::Cab) | Some(Format::Iso)
    );
    let size_is_hint = info.format.map(Format::single_stream).unwrap_or(false);
    reader.visit(
        &|e| e.kind == EntryKind::File,
        pw.as_deref(),
        scratch,
        &mut |e, data| {
            ctl.set_current(&e.path);
            let outcome: io::Result<(u64, u32)> = match data {
                Data::Failed(ArcError::Cancelled) => return Err(ArcError::Cancelled),
                Data::Failed(err) => {
                    rep.failed.push((e.path.clone(), err.to_string()));
                    return Ok(Flow::Continue);
                }
                Data::Stream(r) => {
                    let mut h = crc32fast::Hasher::new();
                    let mut buf = vec![0u8; 256 * 1024];
                    let mut n = 0u64;
                    (|| loop {
                        ctl.check()?;
                        let k = r.read(&mut buf)?;
                        if k == 0 {
                            return Ok((n, h.clone().finalize()));
                        }
                        h.update(&buf[..k]);
                        n += k as u64;
                        ctl.add_done(k as u64);
                    })()
                }
                Data::File(p) => {
                    // Read in pieces: these are the files too big for memory.
                    let d = (|| {
                        let mut f = File::open(&p)?;
                        let mut h = crc32fast::Hasher::new();
                        let mut buf = vec![0u8; 256 * 1024];
                        let mut n = 0u64;
                        loop {
                            ctl.check()?;
                            let k = f.read(&mut buf)?;
                            if k == 0 {
                                return Ok((n, h.finalize()));
                            }
                            h.update(&buf[..k]);
                            n += k as u64;
                            ctl.add_done(k as u64);
                        }
                    })();
                    let _ = fs::remove_file(&p);
                    d
                }
            };
            match outcome {
                Ok((n, crc)) => {
                    let size_ok = size_is_hint || e.size.map(|s| s == n).unwrap_or(true);
                    let crc_ok = match e.crc {
                        // AES (AE-2) zips store no checksum.
                        Some(c) if e.method.contains("AES") => c == 0 || c == crc,
                        Some(c) => c == crc,
                        None => true,
                    };
                    if !size_ok {
                        rep.failed.push((e.path.clone(), "its size does not match".into()));
                    } else if !crc_ok {
                        rep.failed.push((e.path.clone(), "its checksum does not match".into()));
                    } else {
                        rep.files += 1;
                        rep.bytes += n;
                    }
                    Ok(Flow::Continue)
                }
                Err(err) => {
                    let a = ArcError::from(err);
                    match a {
                        ArcError::Cancelled | ArcError::WrongPassword | ArcError::NeedPassword => {
                            Err(a)
                        }
                        other if random_access => {
                            rep.failed.push((e.path.clone(), other.to_string()));
                            Ok(Flow::Continue)
                        }
                        other => Err(other),
                    }
                }
            }
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stems() {
        for (name, stem) in [
            ("photos.zip", "photos"),
            ("photos.tar.gz", "photos"),
            ("backup.7z.001", "backup"),
            ("set.part1.rar", "set"),
            ("old.z01", "old"),
            ("report.v2.final.zip", "report.v2.final"),
            ("وێنەکان.zip", "وێنەکان"),
            ("data.tgz", "data"),
            ("noext", "noext"),
        ] {
            assert_eq!(archive_stem(Path::new(name)), stem, "{name}");
        }
    }

    #[test]
    fn smart_folder_rule() {
        let e = |id, p: &str| Entry::new(id, p, EntryKind::File);
        let one_folder = vec![e(0, "proj/a.txt"), e(1, "proj/b/c.txt")];
        assert!(!needs_folder(&one_folder, &[0, 1], None));
        let spam = vec![e(0, "a.txt"), e(1, "b.txt")];
        assert!(needs_folder(&spam, &[0, 1], None));
        assert!(!needs_folder(&spam, &[1], None));
        let nested = vec![e(0, "x/y/a.txt"), e(1, "x/y/b.txt")];
        assert!(needs_folder(&nested, &[0, 1], Some("x/y")));
        assert_eq!(relative("x/y/a.txt", Some("x/y")), Some("a.txt"));
        assert_eq!(relative("x/yz/a.txt", Some("x/y")), None);
    }
}
