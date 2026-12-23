//! What every archive reader produces: the archive's format, its entries,
//! and the errors and progress controls shared by all operations.

use serde::{Deserialize, Serialize};
use std::fmt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Format {
    Zip,
    SevenZ,
    Rar,
    Tar,
    TarGz,
    TarBz2,
    TarXz,
    TarZst,
    TarLz4,
    Gz,
    Bz2,
    Xz,
    Zst,
    Lz4,
    Cab,
    Iso,
}

impl Format {
    pub const ALL: [Format; 16] = [
        Format::Zip,
        Format::SevenZ,
        Format::Rar,
        Format::Tar,
        Format::TarGz,
        Format::TarBz2,
        Format::TarXz,
        Format::TarZst,
        Format::TarLz4,
        Format::Gz,
        Format::Bz2,
        Format::Xz,
        Format::Zst,
        Format::Lz4,
        Format::Cab,
        Format::Iso,
    ];

    /// The formats ArchiveForge can write.
    pub const CREATE: [Format; 13] = [
        Format::Zip,
        Format::SevenZ,
        Format::Tar,
        Format::TarGz,
        Format::TarBz2,
        Format::TarXz,
        Format::TarZst,
        Format::TarLz4,
        Format::Gz,
        Format::Bz2,
        Format::Xz,
        Format::Zst,
        Format::Lz4,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Format::Zip => "ZIP",
            Format::SevenZ => "7z",
            Format::Rar => "RAR",
            Format::Tar => "TAR",
            Format::TarGz => "TAR.GZ",
            Format::TarBz2 => "TAR.BZ2",
            Format::TarXz => "TAR.XZ",
            Format::TarZst => "TAR.ZST",
            Format::TarLz4 => "TAR.LZ4",
            Format::Gz => "GZ",
            Format::Bz2 => "BZ2",
            Format::Xz => "XZ",
            Format::Zst => "ZST",
            Format::Lz4 => "LZ4",
            Format::Cab => "CAB",
            Format::Iso => "ISO",
        }
    }

    /// The usual file extension, without the dot.
    pub fn extension(self) -> &'static str {
        match self {
            Format::Zip => "zip",
            Format::SevenZ => "7z",
            Format::Rar => "rar",
            Format::Tar => "tar",
            Format::TarGz => "tar.gz",
            Format::TarBz2 => "tar.bz2",
            Format::TarXz => "tar.xz",
            Format::TarZst => "tar.zst",
            Format::TarLz4 => "tar.lz4",
            Format::Gz => "gz",
            Format::Bz2 => "bz2",
            Format::Xz => "xz",
            Format::Zst => "zst",
            Format::Lz4 => "lz4",
            Format::Cab => "cab",
            Format::Iso => "iso",
        }
    }

    pub fn can_create(self) -> bool {
        Format::CREATE.contains(&self)
    }

    /// Formats that compress exactly one file (no names, no folders).
    pub fn single_stream(self) -> bool {
        matches!(
            self,
            Format::Gz | Format::Bz2 | Format::Xz | Format::Zst | Format::Lz4
        )
    }

    pub fn is_tar(self) -> bool {
        matches!(
            self,
            Format::Tar
                | Format::TarGz
                | Format::TarBz2
                | Format::TarXz
                | Format::TarZst
                | Format::TarLz4
        )
    }

    /// Whether the format can hold a password.
    pub fn supports_password(self) -> bool {
        matches!(self, Format::Zip | Format::SevenZ)
    }

    /// Parses a user-typed format name (`zip`, `7z`, `tar.gz`, `tgz`, ...).
    pub fn parse(text: &str) -> Option<Format> {
        let t = text.trim().trim_start_matches('.').to_ascii_lowercase();
        Some(match t.as_str() {
            "zip" => Format::Zip,
            "7z" | "7zip" => Format::SevenZ,
            "rar" => Format::Rar,
            "tar" => Format::Tar,
            "tar.gz" | "tgz" | "targz" => Format::TarGz,
            "tar.bz2" | "tbz" | "tbz2" | "tarbz2" => Format::TarBz2,
            "tar.xz" | "txz" | "tarxz" => Format::TarXz,
            "tar.zst" | "tzst" | "tarzst" => Format::TarZst,
            "tar.lz4" | "tlz4" => Format::TarLz4,
            "gz" | "gzip" => Format::Gz,
            "bz2" | "bzip2" => Format::Bz2,
            "xz" => Format::Xz,
            "zst" | "zstd" => Format::Zst,
            "lz4" => Format::Lz4,
            "cab" => Format::Cab,
            "iso" => Format::Iso,
            _ => return None,
        })
    }
}

impl fmt::Display for Format {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EntryKind {
    File,
    Dir,
    /// Symbolic link (never created on disk by ArchiveForge).
    Symlink,
    /// Hard link to an earlier entry (tar); extracted as a copy.
    Hardlink,
}

/// One item in an archive.
#[derive(Clone, Debug, PartialEq)]
pub struct Entry {
    /// The reader's own index for the entry.
    pub id: usize,
    /// The decoded path, `/`-separated, without a trailing slash, exactly as
    /// stored (it may be unsafe; extraction checks it).
    pub path: String,
    pub kind: EntryKind,
    pub link_target: Option<String>,
    pub size: Option<u64>,
    pub packed: Option<u64>,
    /// Seconds since 1970 (UTC).
    pub modified: Option<i64>,
    pub created: Option<i64>,
    pub crc: Option<u32>,
    pub method: String,
    pub encrypted: bool,
    /// Windows attributes when the archive records them.
    pub attributes: u32,
}

impl Entry {
    pub fn new(id: usize, path: impl Into<String>, kind: EntryKind) -> Entry {
        Entry {
            id,
            path: path.into(),
            kind,
            link_target: None,
            size: None,
            packed: None,
            modified: None,
            created: None,
            crc: None,
            method: String::new(),
            encrypted: false,
            attributes: 0,
        }
    }

    pub fn is_dir(&self) -> bool {
        self.kind == EntryKind::Dir
    }

    /// The last path component.
    pub fn name(&self) -> &str {
        self.path.rsplit('/').next().unwrap_or(&self.path)
    }

    /// Compressed size as a share of the original (0.25 = shrunk to a quarter).
    pub fn ratio(&self) -> Option<f64> {
        match (self.size, self.packed) {
            (Some(s), Some(p)) if s > 0 => Some(p as f64 / s as f64),
            _ => None,
        }
    }
}

/// Normalises a stored path: `\` becomes `/`, repeated and trailing
/// slashes and `.` steps (`./docs/a.txt`, as `tar c ./docs` writes) go.
/// Leading slashes and `..` stay so that the safety check sees
/// them.
pub fn normalize_path(raw: &str) -> String {
    let unified = raw.replace('\\', "/");
    let leading = unified.starts_with('/');
    let parts: Vec<&str> = unified.split('/').filter(|p| !p.is_empty() && *p != ".").collect();
    let joined = parts.join("/");
    if leading {
        format!("/{joined}")
    } else {
        joined
    }
}

/// Adds sizes an archive declares. They can be anything, so the total stops
/// at the largest number instead of wrapping around to a harmless one.
pub fn total_of(sizes: impl Iterator<Item = u64>) -> u64 {
    sizes.fold(0, u64::saturating_add)
}

/// An opened archive's description.
#[derive(Clone, Debug, Default)]
pub struct ArchiveInfo {
    pub path: PathBuf,
    pub format: Option<Format>,
    pub entries: Vec<Entry>,
    /// All files that make up the archive (more than one when split).
    pub volumes: Vec<PathBuf>,
    pub solid: bool,
    /// The names themselves are encrypted (7z, RAR).
    pub encrypted_names: bool,
    pub comment: String,
    /// For zip files with names in a legacy code page: the code page used.
    pub codepage: Option<u32>,
    /// Problems noticed while reading the directory (shown, not fatal).
    pub warnings: Vec<String>,
    /// Zip entries that share data (a sign of a zip bomb).
    pub overlapping: bool,
    /// Size of the archive file(s) on disk.
    pub archive_size: u64,
    /// A self-extracting program or other data before the archive.
    pub prefix_bytes: u64,
}

impl ArchiveInfo {
    pub fn total_size(&self) -> u64 {
        total_of(self.entries.iter().filter_map(|e| e.size))
    }

    pub fn total_packed(&self) -> u64 {
        total_of(self.entries.iter().filter_map(|e| e.packed))
    }

    pub fn file_count(&self) -> usize {
        self.entries.iter().filter(|e| !e.is_dir()).count()
    }

    pub fn any_encrypted(&self) -> bool {
        self.encrypted_names || self.entries.iter().any(|e| e.encrypted)
    }

    /// Whether every size is known (single-stream formats often lack it).
    pub fn sizes_known(&self) -> bool {
        self.entries
            .iter()
            .all(|e| e.is_dir() || e.size.is_some())
    }
}

/// Errors of every operation, in words a user understands.
#[derive(Debug)]
pub enum ArcError {
    /// The archive (or this entry) is encrypted and no password was given.
    NeedPassword,
    WrongPassword,
    /// Not an archive ArchiveForge can read.
    Unsupported(String),
    /// The archive is damaged.
    Corrupt(String),
    /// Refused for safety (path escapes, links, size limits).
    Unsafe(String),
    Cancelled,
    Io(std::io::Error),
    Other(String),
}

impl fmt::Display for ArcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ArcError::NeedPassword => f.write_str("This archive is protected with a password."),
            ArcError::WrongPassword => f.write_str("The password is not correct."),
            ArcError::Unsupported(s) => write!(f, "{s}"),
            ArcError::Corrupt(s) => write!(f, "The archive is damaged: {s}"),
            ArcError::Unsafe(s) => write!(f, "Blocked for safety: {s}"),
            ArcError::Cancelled => f.write_str("Cancelled."),
            ArcError::Io(e) => write!(f, "{}", io_text(e)),
            ArcError::Other(s) => f.write_str(s),
        }
    }
}

impl std::error::Error for ArcError {}

impl From<std::io::Error> for ArcError {
    fn from(e: std::io::Error) -> ArcError {
        if e.kind() == std::io::ErrorKind::Interrupted && e.to_string() == CANCELLED {
            return ArcError::Cancelled;
        }
        if let Some(inner) = e.get_ref() {
            if let Some(a) = inner.downcast_ref::<Tagged>() {
                return a.0.to_arc();
            }
        }
        ArcError::Io(e)
    }
}

const CANCELLED: &str = "cancelled by the user";

/// The I/O error that cancelling produces inside reader/writer chains.
pub fn cancelled_io() -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::Interrupted, CANCELLED)
}

/// Carries an [`ArcError`] kind through `std::io::Error` (for limits hit
/// inside a reader chain).
#[derive(Debug)]
pub struct Tagged(pub TagKind);

#[derive(Debug, Clone)]
pub enum TagKind {
    Unsafe(String),
    Corrupt(String),
}

impl TagKind {
    fn to_arc(&self) -> ArcError {
        match self {
            TagKind::Unsafe(s) => ArcError::Unsafe(s.clone()),
            TagKind::Corrupt(s) => ArcError::Corrupt(s.clone()),
        }
    }
}

impl fmt::Display for Tagged {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.0 {
            TagKind::Unsafe(s) | TagKind::Corrupt(s) => f.write_str(s),
        }
    }
}

impl std::error::Error for Tagged {}

pub fn tagged_io(kind: TagKind) -> std::io::Error {
    std::io::Error::other(Tagged(kind))
}

/// Plain words for common I/O errors.
pub fn io_text(e: &std::io::Error) -> String {
    use std::io::ErrorKind::*;
    match e.kind() {
        NotFound => "The file or folder was not found.".into(),
        PermissionDenied => "Windows denied access (the file may be in use or read-only).".into(),
        UnexpectedEof => "The archive ends too early (it may be incomplete or damaged).".into(),
        _ => {
            if e.raw_os_error() == Some(112) {
                "There is not enough space on the disk.".into()
            } else {
                e.to_string()
            }
        }
    }
}

pub type ArcResult<T> = Result<T, ArcError>;

/// Shared by a running job and the window: pause, cancel and progress.
#[derive(Clone, Default)]
pub struct Control(Arc<ControlInner>);

#[derive(Default)]
struct ControlInner {
    cancel: AtomicBool,
    pause: AtomicBool,
    done: AtomicU64,
    total: AtomicU64,
    files: AtomicU64,
    current: std::sync::Mutex<String>,
}

impl Control {
    pub fn new() -> Control {
        Control::default()
    }

    pub fn cancel(&self) {
        self.0.cancel.store(true, Ordering::SeqCst);
        self.0.pause.store(false, Ordering::SeqCst);
    }

    pub fn is_cancelled(&self) -> bool {
        self.0.cancel.load(Ordering::SeqCst)
    }

    pub fn set_paused(&self, paused: bool) {
        self.0.pause.store(paused, Ordering::SeqCst);
    }

    pub fn is_paused(&self) -> bool {
        self.0.pause.load(Ordering::SeqCst)
    }

    /// Waits while paused; `Err` when cancelled. Called often by workers.
    pub fn check(&self) -> std::io::Result<()> {
        while self.is_paused() && !self.is_cancelled() {
            std::thread::sleep(Duration::from_millis(60));
        }
        if self.is_cancelled() {
            Err(cancelled_io())
        } else {
            Ok(())
        }
    }

    pub fn set_total(&self, total: u64) {
        self.0.total.store(total, Ordering::Relaxed);
    }

    pub fn add_total(&self, n: u64) {
        self.0.total.fetch_add(n, Ordering::Relaxed);
    }

    pub fn add_done(&self, n: u64) {
        self.0.done.fetch_add(n, Ordering::Relaxed);
    }

    pub fn file_done(&self) {
        self.0.files.fetch_add(1, Ordering::Relaxed);
    }

    pub fn set_current(&self, name: &str) {
        if let Ok(mut c) = self.0.current.lock() {
            c.clear();
            c.push_str(name);
        }
    }

    pub fn current(&self) -> String {
        self.0.current.lock().map(|c| c.clone()).unwrap_or_default()
    }

    pub fn done(&self) -> u64 {
        self.0.done.load(Ordering::Relaxed)
    }

    pub fn total(&self) -> u64 {
        self.0.total.load(Ordering::Relaxed)
    }

    pub fn files(&self) -> u64 {
        self.0.files.load(Ordering::Relaxed)
    }

    pub fn fraction(&self) -> f32 {
        let t = self.total();
        if t == 0 {
            0.0
        } else {
            (self.done() as f64 / t as f64).clamp(0.0, 1.0) as f32
        }
    }
}

/// Speed and time left from samples of the done counter.
#[derive(Clone, Debug)]
pub struct Rate {
    samples: Vec<(Instant, u64)>,
    paused_at: Option<Instant>,
}

impl Default for Rate {
    fn default() -> Rate {
        Rate::new()
    }
}

impl Rate {
    pub fn new() -> Rate {
        Rate {
            samples: Vec::new(),
            paused_at: None,
        }
    }

    pub fn sample(&mut self, done: u64, paused: bool) {
        self.sample_at(Instant::now(), done, paused);
    }

    fn sample_at(&mut self, now: Instant, done: u64, paused: bool) {
        if paused {
            self.paused_at.get_or_insert(now);
            return;
        }
        if let Some(p) = self.paused_at.take() {
            // Do not count the pause in the speed.
            let gap = now - p;
            for s in &mut self.samples {
                s.0 += gap;
            }
        }
        self.samples.push((now, done));
        // The clock starts with the PC: right after that there is no "5 s ago".
        if let Some(keep) = now.checked_sub(Duration::from_secs(5)) {
            while self.samples.len() > 2 && self.samples[0].0 < keep {
                self.samples.remove(0);
            }
        }
    }

    /// Bytes per second over the last few seconds.
    pub fn speed(&self) -> f64 {
        let (Some(a), Some(b)) = (self.samples.first(), self.samples.last()) else {
            return 0.0;
        };
        let dt = (b.0 - a.0).as_secs_f64();
        if dt < 0.3 {
            return 0.0;
        }
        b.1.saturating_sub(a.1) as f64 / dt
    }

    pub fn eta(&self, done: u64, total: u64) -> Option<f64> {
        let s = self.speed();
        (s > 0.0 && total > done).then(|| (total - done) as f64 / s)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn speed_is_measured_right_after_the_pc_was_started() {
        // The earliest moment this PC can name: a clock that began just now.
        let mut boot = Instant::now();
        let mut step = Duration::from_secs(1 << 40);
        while step > Duration::from_millis(1) {
            match boot.checked_sub(step) {
                Some(b) => boot = b,
                None => step /= 2,
            }
        }
        let mut r = Rate::new();
        r.sample_at(boot, 0, false);
        r.sample_at(boot + Duration::from_secs(1), 1000, false);
        assert!((r.speed() - 1000.0).abs() < 1.0);
    }

    #[test]
    fn formats_parse_and_paths_normalise() {
        for f in Format::ALL {
            assert_eq!(Format::parse(f.extension()), Some(f));
        }
        assert_eq!(Format::parse("tgz"), Some(Format::TarGz));
        assert_eq!(normalize_path("a\\b//c/"), "a/b/c");
        assert_eq!(normalize_path("/etc/passwd"), "/etc/passwd");
        assert_eq!(normalize_path("../x"), "../x");
        assert_eq!(normalize_path("./docs/./a.txt"), "docs/a.txt");
        assert_eq!(normalize_path("./"), "");
        assert_eq!(total_of([u64::MAX, 5].into_iter()), u64::MAX);
    }

    #[test]
    fn control_cancel_and_tagged_errors() {
        let c = Control::new();
        c.set_total(100);
        c.add_done(25);
        assert!((c.fraction() - 0.25).abs() < 1e-6);
        assert!(c.check().is_ok());
        c.cancel();
        let e: ArcError = c.check().unwrap_err().into();
        assert!(matches!(e, ArcError::Cancelled));
        let e: ArcError = tagged_io(TagKind::Unsafe("too big".into())).into();
        assert!(matches!(e, ArcError::Unsafe(s) if s == "too big"));
    }
}
