//! Creating archives: zip, 7z, tar (plain or compressed) and single
//! compressed files, with compression levels, solid blocks, several threads,
//! AES-256 (with encrypted names in 7z), parts of a fixed size, exclude
//! patterns and an optional self-extracting program.

use crate::model::{ArcError, ArcResult, Control, Format};
use crate::multivol::VolumeWriter;
use serde::{Deserialize, Serialize};
use std::fs::{self, File};
use std::io::{self, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum ZipMethod {
    #[default]
    Deflate,
    Store,
    Zstd,
    Bzip2,
    Xz,
}

impl ZipMethod {
    pub const ALL: [ZipMethod; 5] = [
        ZipMethod::Deflate,
        ZipMethod::Store,
        ZipMethod::Zstd,
        ZipMethod::Bzip2,
        ZipMethod::Xz,
    ];
    pub fn label(self) -> &'static str {
        match self {
            ZipMethod::Deflate => "Deflate (opens everywhere)",
            ZipMethod::Store => "Store (no compression)",
            ZipMethod::Zstd => "Zstandard (fast, newer tools only)",
            ZipMethod::Bzip2 => "BZip2",
            ZipMethod::Xz => "XZ",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum SevenMethod {
    #[default]
    Lzma2,
    Lzma,
    Ppmd,
    Bzip2,
    Deflate,
    Copy,
}

impl SevenMethod {
    pub const ALL: [SevenMethod; 6] = [
        SevenMethod::Lzma2,
        SevenMethod::Lzma,
        SevenMethod::Ppmd,
        SevenMethod::Bzip2,
        SevenMethod::Deflate,
        SevenMethod::Copy,
    ];
    pub fn label(self) -> &'static str {
        match self {
            SevenMethod::Lzma2 => "LZMA2 (best all-round, multithreaded)",
            SevenMethod::Lzma => "LZMA",
            SevenMethod::Ppmd => "PPMd (good for text)",
            SevenMethod::Bzip2 => "BZip2",
            SevenMethod::Deflate => "Deflate",
            SevenMethod::Copy => "Store (no compression)",
        }
    }
}

/// Solid compression: several files in one compressed block.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Solid {
    Off,
    /// Blocks of about this many bytes.
    Block(u64),
    Whole,
}

impl Default for Solid {
    fn default() -> Solid {
        Solid::Block(64 * 1024 * 1024)
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct CreateOptions {
    pub format: Format,
    /// 0 (store / fastest) to 9 (smallest).
    pub level: u32,
    pub zip_method: ZipMethod,
    pub sevenz_method: SevenMethod,
    pub solid: Solid,
    /// 0: as many as the PC has.
    pub threads: usize,
    #[serde(skip)]
    pub password: Option<String>,
    /// 7z: hide the file names too.
    pub encrypt_names: bool,
    /// Parts of this many bytes (`None`: one file).
    pub split: Option<u64>,
    /// Patterns such as `*.tmp`, `node_modules/`, `.git`.
    pub excludes: Vec<String>,
    /// Make a self-extracting `.exe` (zip and 7z).
    pub sfx: bool,
    /// Store files' dates.
    pub keep_dates: bool,
    /// Leave out hidden and system files.
    pub skip_hidden: bool,
    /// Changing an archive: read its legacy names in this code page.
    #[serde(skip)]
    pub names_codepage: Option<u32>,
}

impl Default for CreateOptions {
    fn default() -> CreateOptions {
        CreateOptions {
            format: Format::Zip,
            level: 5,
            zip_method: ZipMethod::Deflate,
            sevenz_method: SevenMethod::Lzma2,
            solid: Solid::default(),
            threads: 0,
            password: None,
            encrypt_names: true,
            split: None,
            excludes: Vec::new(),
            sfx: false,
            keep_dates: true,
            skip_hidden: false,
            names_codepage: None,
        }
    }
}

impl CreateOptions {
    pub fn thread_count(&self) -> usize {
        if self.threads > 0 {
            self.threads
        } else {
            std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(4)
                .min(16)
        }
    }
}

/// Size presets for parts.
pub const SPLIT_PRESETS: [(&str, u64); 5] = [
    ("4 GB minus 1 byte (FAT32 USB sticks)", 4 * 1024 * 1024 * 1024 - 1),
    ("2 GB", 2 * 1024 * 1024 * 1024),
    ("700 MB (CD)", 700 * 1024 * 1024),
    ("100 MB (email services)", 100 * 1024 * 1024),
    ("25 MB (email attachments)", 25 * 1024 * 1024),
];

/// One thing to put in an archive.
#[derive(Clone, Debug, PartialEq)]
pub struct Item {
    /// On disk.
    pub disk: PathBuf,
    /// In the archive, `/`-separated.
    pub name: String,
    pub is_dir: bool,
    pub size: u64,
    pub modified: Option<i64>,
    pub created: Option<i64>,
    pub attributes: u32,
}

/// Matches exclude patterns against an item's path and name.
pub struct Excludes {
    set: globset::GlobSet,
    dir_only: globset::GlobSet,
}

impl Excludes {
    pub fn new(patterns: &[String]) -> ArcResult<Excludes> {
        let mut b = globset::GlobSetBuilder::new();
        let mut d = globset::GlobSetBuilder::new();
        for p in patterns.iter().map(|p| p.trim()).filter(|p| !p.is_empty()) {
            let (pat, dir) = match p.strip_suffix('/') {
                Some(x) => (x, true),
                None => (p, false),
            };
            let pat = pat.replace('\\', "/");
            let g = globset::GlobBuilder::new(&pat)
                .case_insensitive(true)
                .literal_separator(false)
                .build()
                .map_err(|e| ArcError::Other(format!("The pattern \"{p}\" is not valid: {e}")))?;
            if dir {
                d.add(g);
            } else {
                b.add(g);
            }
        }
        Ok(Excludes {
            set: b.build().map_err(|e| ArcError::Other(e.to_string()))?,
            dir_only: d.build().map_err(|e| ArcError::Other(e.to_string()))?,
        })
    }

    pub fn excluded(&self, name: &str, is_dir: bool) -> bool {
        // A pattern matches the whole path, the name, or the path from any
        // folder down (`build/*.o` matches `proj/build/x.o`).
        let mut tails = vec![name];
        for (i, c) in name.char_indices() {
            if c == '/' {
                tails.push(&name[i + 1..]);
            }
        }
        tails
            .iter()
            .any(|t| self.set.is_match(t) || (is_dir && self.dir_only.is_match(t)))
    }
}

fn item_for(disk: &Path, name: String, meta: &fs::Metadata) -> Item {
    #[cfg(windows)]
    let attributes = {
        use std::os::windows::fs::MetadataExt;
        meta.file_attributes()
    };
    #[cfg(not(windows))]
    let attributes = 0;
    Item {
        disk: disk.to_path_buf(),
        name,
        is_dir: meta.is_dir(),
        size: if meta.is_dir() { 0 } else { meta.len() },
        modified: meta.modified().ok().map(crate::util::unix_of),
        created: meta.created().ok().map(crate::util::unix_of),
        attributes,
    }
}

/// What an input is called in the archive: its name, or the letter of a
/// whole drive (`D:\` has no name, and "D:" could never be extracted).
fn input_name(input: &Path) -> String {
    let full = std::path::absolute(input).unwrap_or_else(|_| input.to_path_buf());
    match full.file_name() {
        Some(n) => n.to_string_lossy().into_owned(),
        None => {
            let letters: String = full.to_string_lossy().chars().filter(|c| c.is_alphanumeric()).collect();
            if letters.is_empty() {
                "Archive".into()
            } else {
                letters
            }
        }
    }
}

/// Lists what will go into the archive: files and folders given, folders
/// searched. Links and junctions are not followed (they are left out).
pub fn plan(inputs: &[PathBuf], opts: &CreateOptions) -> ArcResult<(Vec<Item>, Vec<String>)> {
    let ex = Excludes::new(&opts.excludes)?;
    let mut items = Vec::new();
    let mut skipped = Vec::new();
    let mut tops = std::collections::HashSet::new();
    for input in inputs {
        let meta = fs::symlink_metadata(input).map_err(|e| {
            ArcError::Other(format!("\"{}\": {}", input.display(), crate::model::io_text(&e)))
        })?;
        // Two inputs from different folders can have the same name; an
        // archive cannot hold both under it.
        let name = crate::util::unique_path(Path::new(&input_name(input)), |p| {
            tops.contains(&p.to_string_lossy().to_lowercase())
        })
        .to_string_lossy()
        .into_owned();
        tops.insert(name.to_lowercase());
        walk(input, name, &meta, &ex, opts.skip_hidden, &mut items, &mut skipped, 0);
    }
    Ok((items, skipped))
}

#[allow(clippy::too_many_arguments)]
fn walk(
    disk: &Path,
    name: String,
    meta: &fs::Metadata,
    ex: &Excludes,
    skip_hidden: bool,
    items: &mut Vec<Item>,
    skipped: &mut Vec<String>,
    depth: usize,
) {
    if crate::safety::is_link(disk) {
        skipped.push(format!("{name} (a link; links are not followed)"));
        return;
    }
    if ex.excluded(&name, meta.is_dir()) {
        return;
    }
    let item = item_for(disk, name.clone(), meta);
    if skip_hidden && depth > 0 && item.attributes & 0x6 != 0 {
        return;
    }
    let is_dir = item.is_dir;
    items.push(item);
    if !is_dir || depth > 256 {
        return;
    }
    let mut children: Vec<_> = match fs::read_dir(disk) {
        Ok(rd) => rd.flatten().collect(),
        Err(e) => {
            skipped.push(format!("{name} ({})", crate::model::io_text(&e)));
            return;
        }
    };
    children.sort_by_key(|c| c.file_name());
    for c in children {
        let Ok(m) = fs::symlink_metadata(c.path()) else {
            continue;
        };
        let child = format!("{name}/{}", c.file_name().to_string_lossy());
        walk(&c.path(), child, &m, ex, skip_hidden, items, skipped, depth + 1);
    }
}

/// The output: one file, or parts.
enum Out {
    File(BufWriter<File>, PathBuf),
    Parts(BufWriter<VolumeWriter>),
}

impl Out {
    fn new(target: &Path, split: Option<u64>) -> ArcResult<Out> {
        Ok(match split {
            Some(size) => Out::Parts(BufWriter::with_capacity(1 << 20, VolumeWriter::new(target, size)?)),
            None => {
                let tmp = temp_name(target);
                Out::File(BufWriter::with_capacity(1 << 20, File::create(&tmp)?), tmp)
            }
        })
    }

    /// Closes and moves the result into place; returns the files written.
    fn finish(self, target: &Path) -> ArcResult<Vec<PathBuf>> {
        match self {
            Out::File(w, tmp) => {
                let f = w.into_inner().map_err(|e| ArcError::Io(e.into_error()))?;
                f.sync_all()?;
                drop(f);
                replace_file(&tmp, target)?;
                Ok(vec![target.to_path_buf()])
            }
            Out::Parts(w) => {
                let v = w.into_inner().map_err(|e| ArcError::Io(e.into_error()))?;
                Ok(v.finish()?)
            }
        }
    }

    fn discard(self) {
        match self {
            Out::File(w, tmp) => {
                drop(w);
                let _ = fs::remove_file(tmp);
            }
            Out::Parts(w) => {
                // Without writing out what is still buffered (that may be
                // exactly what failed).
                w.into_parts().0.discard();
            }
        }
    }
}

impl Write for Out {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Out::File(w, _) => w.write(buf),
            Out::Parts(w) => w.write(buf),
        }
    }
    fn flush(&mut self) -> io::Result<()> {
        match self {
            Out::File(w, _) => w.flush(),
            Out::Parts(w) => w.flush(),
        }
    }
}

impl Seek for Out {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        match self {
            Out::File(w, _) => w.seek(pos),
            Out::Parts(w) => w.seek(pos),
        }
    }
}

/// `name.zip` -> `name.zip.afpart` (the archive is written under this name
/// and renamed when complete).
pub fn temp_name(target: &Path) -> PathBuf {
    let mut s = target.as_os_str().to_os_string();
    s.push(".afpart");
    PathBuf::from(s)
}

/// Moves `from` over `to`, keeping the old `to` until the move succeeded.
pub fn replace_file(from: &Path, to: &Path) -> io::Result<()> {
    // Windows swaps the two in one step, but not over a read-only file.
    let before = fs::metadata(to).map(|m| m.permissions()).ok().filter(|p| p.readonly());
    if let Some(p) = &before {
        let mut p = p.clone();
        #[allow(clippy::permissions_set_readonly_false)]
        p.set_readonly(false);
        let _ = fs::set_permissions(to, p);
    }
    fs::rename(from, to).inspect_err(|_| {
        if let Some(p) = before {
            let _ = fs::set_permissions(to, p);
        }
    })
}

/// A reader that reports progress and stops when cancelled.
pub struct Progress<R> {
    inner: R,
    ctl: Control,
}

impl<R> Progress<R> {
    pub fn new(inner: R, ctl: &Control) -> Progress<R> {
        Progress {
            inner,
            ctl: ctl.clone(),
        }
    }
}

impl<R: Read> Read for Progress<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.ctl.check()?;
        let n = self.inner.read(buf)?;
        self.ctl.add_done(n as u64);
        Ok(n)
    }
}

/// Exactly as many bytes as a tar header announced, even when the file (a
/// log in use) grows meanwhile: one byte more would shift and so destroy
/// everything after it in the archive.
struct Exactly<R> {
    inner: R,
    left: u64,
}

impl<R: Read> Read for Exactly<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.left == 0 || buf.is_empty() {
            return Ok(0);
        }
        let want = (buf.len() as u64).min(self.left) as usize;
        let n = self.inner.read(&mut buf[..want])?;
        if n == 0 {
            return Err(io::Error::other("a file became shorter while it was being packed; try again"));
        }
        self.left -= n as u64;
        Ok(n)
    }
}

/// Opens a file only when it is first read (solid 7z blocks hold many).
struct Lazy {
    path: PathBuf,
    file: Option<File>,
}

impl Read for Lazy {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.file.is_none() {
            self.file = Some(File::open(&self.path)?);
        }
        let n = self.file.as_mut().unwrap().read(buf)?;
        if n == 0 {
            self.file = None;
        }
        Ok(n)
    }
}

/// What was made.
#[derive(Clone, Debug, Default)]
pub struct Created {
    pub files: Vec<PathBuf>,
    pub items: usize,
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub skipped: Vec<String>,
    /// How many of `skipped` are files that could not be read.
    pub unreadable: usize,
}

/// Sorts out the files that cannot be read (locked by another program, no
/// permission): they are left out and reported, the rest is still packed.
pub fn readable(items: &[Item], ctl: &Control) -> ArcResult<(Vec<Item>, Vec<String>)> {
    let mut good = Vec::with_capacity(items.len());
    let mut skipped = Vec::new();
    for i in items {
        ctl.check()?;
        match if i.is_dir { Ok(()) } else { File::open(&i.disk).map(|_| ()) } {
            Ok(()) => good.push(i.clone()),
            Err(e) => skipped.push(format!("{} ({})", i.name, crate::model::io_text(&e))),
        }
    }
    if !skipped.is_empty() && good.iter().all(|i| i.is_dir) {
        return Err(ArcError::Other(format!("Nothing could be read: {}", skipped[0])));
    }
    Ok((good, skipped))
}

/// Creates `target` from planned items.
pub fn create(target: &Path, items: &[Item], opts: &CreateOptions, ctl: &Control) -> ArcResult<Created> {
    if opts.format == Format::Rar || !opts.format.can_create() {
        return Err(ArcError::Unsupported(format!(
            "ArchiveForge cannot create {} archives.",
            opts.format
        )));
    }
    if opts.password.is_some() && !opts.format.supports_password() {
        return Err(ArcError::Other(format!(
            "{} archives cannot hold a password; choose zip or 7z.",
            opts.format
        )));
    }
    if opts.format.single_stream() {
        let files: Vec<&Item> = items.iter().filter(|i| !i.is_dir).collect();
        if files.len() != 1 || items.len() != 1 {
            return Err(ArcError::Other(format!(
                "A .{} file holds exactly one file; choose tar.{} for several files or folders.",
                opts.format.extension(),
                opts.format.extension()
            )));
        }
    }
    if opts.sfx && opts.split.is_some() {
        return Err(ArcError::Other(
            "A self-extracting program cannot be split into parts.".into(),
        ));
    }
    if opts.sfx && !matches!(opts.format, Format::Zip | Format::SevenZ) {
        return Err(ArcError::Other(
            "Self-extracting programs can be made from zip and 7z.".into(),
        ));
    }
    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent)?;
    }
    // The archive itself must never end up inside itself.
    let target_abs = fs::canonicalize(target.parent().unwrap_or(Path::new("."))).ok();
    let items: Vec<Item> = items
        .iter()
        .filter(|i| {
            let same = target_abs
                .as_ref()
                .filter(|_| i.disk.file_name() == target.file_name())
                .map(|t| i.disk.parent().and_then(|p| fs::canonicalize(p).ok()).as_ref() == Some(t)
                    && i.disk.file_name() == target.file_name())
                .unwrap_or(false);
            !same
        })
        .cloned()
        .collect();
    let (items, skipped) = readable(&items, ctl)?;
    let total: u64 = items.iter().map(|i| i.size).sum();
    ctl.set_total(total);

    let archive_target = if opts.sfx {
        temp_name(&target.with_extension(opts.format.extension()))
    } else {
        target.to_path_buf()
    };
    let mut out = Out::new(&archive_target, opts.split)?;
    let written = match opts.format {
        Format::Zip => write_zip(&mut out, &items, opts, ctl),
        Format::SevenZ => write_7z(&mut out, &items, opts, ctl),
        f if f.is_tar() => write_tar(&mut out, &items, opts, ctl),
        _ => write_single(&mut out, &items, opts, ctl),
    };
    if let Err(e) = written {
        out.discard();
        return Err(e);
    }
    let mut files = out.finish(&archive_target)?;
    if opts.sfx {
        let made = crate::sfx::build(&files[0], target);
        let _ = fs::remove_file(&files[0]);
        made?;
        files = vec![target.to_path_buf()];
    }
    let bytes_out = files.iter().filter_map(|f| fs::metadata(f).ok()).map(|m| m.len()).sum();
    Ok(Created {
        files,
        items: items.len(),
        bytes_in: total,
        bytes_out,
        unreadable: skipped.len(),
        skipped,
    })
}

fn zip_time(unix: Option<i64>) -> zip::DateTime {
    let Some(u) = unix else {
        return zip::DateTime::default();
    };
    let local = u + crate::util::local_offset();
    let days = local.div_euclid(86400);
    let rem = local.rem_euclid(86400);
    let (y, m, d) = crate::util::civil_from_days(days);
    zip::DateTime::from_date_and_time(
        y.clamp(1980, 2107) as u16,
        m as u8,
        d as u8,
        (rem / 3600) as u8,
        (rem % 3600 / 60) as u8,
        (rem % 60) as u8,
    )
    .unwrap_or_default()
}

fn zip_options(opts: &CreateOptions, item: &Item) -> zip::write::SimpleFileOptions {
    use zip::CompressionMethod as M;
    let (method, level) = if opts.level == 0 {
        (M::Stored, None)
    } else {
        match opts.zip_method {
            ZipMethod::Deflate => (M::Deflated, Some(opts.level.clamp(1, 9) as i64)),
            ZipMethod::Store => (M::Stored, None),
            ZipMethod::Zstd => (M::Zstd, Some((opts.level * 2 + 1).clamp(1, 21) as i64)),
            ZipMethod::Bzip2 => (M::Bzip2, Some(opts.level.clamp(1, 9) as i64)),
            ZipMethod::Xz => (M::Xz, Some(opts.level.clamp(1, 9) as i64)),
        }
    };
    let mut o = zip::write::SimpleFileOptions::default()
        .compression_method(method)
        .compression_level(level)
        .large_file(item.size >= 0xF000_0000);
    if opts.keep_dates {
        o = o.last_modified_time(zip_time(item.modified));
    }
    o
}

fn zip_err(e: zip::result::ZipError) -> ArcError {
    crate::formats::zipfmt::map_zip_err(e)
}

fn write_zip(out: &mut Out, items: &[Item], opts: &CreateOptions, ctl: &Control) -> ArcResult<()> {
    let mut zw = zip::ZipWriter::new(out);
    add_to_zip(&mut zw, items, opts, ctl)?;
    zw.finish().map_err(zip_err)?;
    Ok(())
}

/// Files below this size are compressed on worker threads.
const PARALLEL_MAX: u64 = 32 * 1024 * 1024;

/// Adds items to an open zip writer (also used to update an archive).
pub fn add_to_zip<W: Write + Seek>(
    zw: &mut zip::ZipWriter<W>,
    items: &[Item],
    opts: &CreateOptions,
    ctl: &Control,
) -> ArcResult<()> {
    let threads = opts.thread_count();
    let encrypt = opts.password.is_some();
    let mut i = 0;
    while i < items.len() {
        ctl.check()?;
        let item = &items[i];
        if item.is_dir {
            let o = zip_options(opts, item);
            zw.add_directory(format!("{}/", item.name), o).map_err(zip_err)?;
            i += 1;
            continue;
        }
        let parallel = !encrypt && threads > 1 && item.size < PARALLEL_MAX;
        if !parallel {
            ctl.set_current(&item.name);
            let mut o = zip_options(opts, item);
            if let Some(pw) = &opts.password {
                o = o.with_aes_encryption(zip::AesMode::Aes256, pw);
            }
            zw.start_file(item.name.as_str(), o).map_err(zip_err)?;
            let mut r = Progress::new(File::open(&item.disk)?, ctl);
            io::copy(&mut r, zw).map_err(ArcError::from)?;
            ctl.file_done();
            i += 1;
            continue;
        }
        // A batch of small files, compressed in parallel and added in order.
        let mut j = i;
        let mut bytes = 0u64;
        while j < items.len()
            && !items[j].is_dir
            && items[j].size < PARALLEL_MAX
            && bytes < 128 * 1024 * 1024
            && j - i < 512
        {
            bytes += items[j].size;
            j += 1;
        }
        let batch = &items[i..j];
        let next = std::sync::atomic::AtomicUsize::new(0);
        let results: Vec<std::sync::Mutex<Option<ArcResult<zip::write::PreparedZipFile>>>> =
            batch.iter().map(|_| std::sync::Mutex::new(None)).collect();
        std::thread::scope(|s| {
            for _ in 0..threads.min(batch.len()) {
                s.spawn(|| loop {
                    let k = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    if k >= batch.len() {
                        break;
                    }
                    let it = &batch[k];
                    let r = (|| -> ArcResult<zip::write::PreparedZipFile> {
                        ctl.check()?;
                        let mut b = zip::write::ZipFileBuilder::new(it.name.as_str(), zip_options(opts, it))
                            .map_err(zip_err)?;
                        let mut f = Progress::new(File::open(&it.disk)?, ctl);
                        io::copy(&mut f, &mut b)?;
                        b.finish().map_err(zip_err)
                    })();
                    *results[k].lock().unwrap() = Some(r);
                });
            }
        });
        for (k, r) in results.into_iter().enumerate() {
            let prepared = r
                .into_inner()
                .unwrap()
                .unwrap_or(Err(ArcError::Cancelled))
                .map_err(|e| match e {
                    ArcError::Io(io) => ArcError::Other(format!(
                        "\"{}\": {}",
                        batch[k].disk.display(),
                        crate::model::io_text(&io)
                    )),
                    other => other,
                })?;
            ctl.set_current(&batch[k].name);
            zw.add_prepared_file(prepared).map_err(zip_err)?;
            ctl.file_done();
        }
        i = j;
    }
    Ok(())
}

fn write_7z(out: &mut Out, items: &[Item], opts: &CreateOptions, ctl: &Control) -> ArcResult<()> {
    use sevenz_rust2::encoder_options::*;
    use sevenz_rust2::{ArchiveEntry, ArchiveWriter, EncoderConfiguration, EncoderMethod, Password, SourceReader};
    let map = |e: sevenz_rust2::Error| crate::formats::sevenz::map_7z_err(e, false);
    let mut w = ArchiveWriter::new(out).map_err(map)?;
    let level = opts.level.min(9);
    let threads = opts.thread_count() as u32;
    let method: EncoderConfiguration = match (opts.sevenz_method, level) {
        (_, 0) | (SevenMethod::Copy, _) => EncoderMethod::COPY.into(),
        (SevenMethod::Lzma2, l) => {
            if threads > 1 {
                Lzma2Options::from_level_mt(l, threads, 16 * 1024 * 1024).into()
            } else {
                Lzma2Options::from_level(l).into()
            }
        }
        (SevenMethod::Lzma, l) => LzmaOptions::from_level(l).into(),
        (SevenMethod::Ppmd, l) => PpmdOptions::from_level(l).into(),
        (SevenMethod::Bzip2, l) => Bzip2Options::from_level(l).into(),
        (SevenMethod::Deflate, l) => DeflateOptions::from_level(l).into(),
    };
    let mut methods = Vec::new();
    if let Some(pw) = &opts.password {
        methods.push(AesEncoderOptions::new(Password::new(pw)).into());
    }
    methods.push(method);
    w.set_content_methods(methods);
    w.set_encrypt_header(opts.password.is_some() && opts.encrypt_names);

    let entry_for = |it: &Item| -> ArchiveEntry {
        let mut e = if it.is_dir {
            ArchiveEntry::new_directory(&it.name)
        } else {
            ArchiveEntry::new_file(&it.name)
        };
        if opts.keep_dates {
            if let Some(m) = it.modified {
                e.has_last_modified_date = true;
                e.last_modified_date = crate::util::unix_to_filetime(m).into();
            }
            if let Some(c) = it.created {
                e.has_creation_date = true;
                e.creation_date = crate::util::unix_to_filetime(c).into();
            }
        }
        if it.attributes != 0 {
            e.has_windows_attributes = true;
            e.windows_attributes = it.attributes & 0xFFFF & !0x400;
        }
        e
    };

    // Folders first (they carry no data).
    for it in items.iter().filter(|i| i.is_dir) {
        w.push_archive_entry::<File>(entry_for(it), None).map_err(map)?;
    }
    let files: Vec<&Item> = items.iter().filter(|i| !i.is_dir).collect();
    let block = match opts.solid {
        Solid::Off => 0,
        Solid::Block(b) => b.max(1),
        Solid::Whole => u64::MAX,
    };
    if block == 0 {
        for it in files {
            ctl.check()?;
            ctl.set_current(&it.name);
            if it.size == 0 {
                // An empty file has no data stream; giving it an empty one
                // makes a zero-length block that other readers trip over.
                w.push_archive_entry::<File>(entry_for(it), None).map_err(map)?;
            } else {
                let r = Progress::new(File::open(&it.disk)?, ctl);
                w.push_archive_entry(entry_for(it), Some(r)).map_err(map)?;
            }
            ctl.file_done();
        }
    } else {
        let mut i = 0;
        while i < files.len() {
            ctl.check()?;
            let mut j = i;
            let mut bytes = 0u64;
            while j < files.len() && (j == i || bytes.saturating_add(files[j].size) <= block) && j - i < 100_000 {
                bytes = bytes.saturating_add(files[j].size);
                j += 1;
            }
            let group = &files[i..j];
            ctl.set_current(&group[0].name);
            let entries: Vec<ArchiveEntry> = group.iter().map(|it| entry_for(it)).collect();
            let readers: Vec<SourceReader<Progress<Lazy>>> = group
                .iter()
                .map(|it| {
                    SourceReader::new(Progress::new(
                        Lazy {
                            path: it.disk.clone(),
                            file: None,
                        },
                        ctl,
                    ))
                })
                .collect();
            w.push_archive_entries(entries, readers).map_err(map)?;
            for _ in group {
                ctl.file_done();
            }
            i = j;
        }
    }
    w.finish().map_err(ArcError::from)?;
    Ok(())
}

/// The compressor for a tar or single-stream format.
fn encoder<'a, W: Write + 'a>(w: W, opts: &CreateOptions) -> ArcResult<Box<dyn FinishWrite + 'a>> {
    let level = opts.level.min(9);
    let threads = opts.thread_count() as u32;
    Ok(match opts.format {
        Format::Tar => Box::new(Plain(w)),
        Format::TarGz | Format::Gz => Box::new(flate2::write::GzEncoder::new(w, flate2::Compression::new(level))),
        Format::TarBz2 | Format::Bz2 => {
            Box::new(bzip2::write::BzEncoder::new(w, bzip2::Compression::new(level.clamp(1, 9))))
        }
        Format::TarXz | Format::Xz => {
            let mut o = lzma_rust2::XzOptions::with_preset(level);
            if threads > 1 {
                o.set_block_size(std::num::NonZeroU64::new(16 * 1024 * 1024));
                Box::new(XzMt(lzma_rust2::XzWriterMt::new(w, o, threads).map_err(ArcError::from)?))
            } else {
                Box::new(Xz(lzma_rust2::XzWriter::new(w, o).map_err(ArcError::from)?))
            }
        }
        Format::TarZst | Format::Zst => {
            let zl = match level {
                0 => 1,
                l => (l as i32) * 2 + 1,
            };
            let mut e = zstd::stream::write::Encoder::new(w, zl.min(19))?;
            if threads > 1 {
                let _ = e.multithread(threads);
            }
            e.include_checksum(true)?;
            Box::new(Zst(e))
        }
        Format::TarLz4 | Format::Lz4 => Box::new(Lz4(lz4_flex::frame::FrameEncoder::new(w))),
        f => return Err(ArcError::Unsupported(format!("{f} cannot be written"))),
    })
}

/// A compressor that must be told when the data ends.
pub trait FinishWrite: Write {
    fn finish_box(self: Box<Self>) -> io::Result<()>;
}

struct Plain<W>(W);
impl<W: Write> Write for Plain<W> {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        self.0.write(b)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}
impl<W: Write> FinishWrite for Plain<W> {
    fn finish_box(mut self: Box<Self>) -> io::Result<()> {
        self.0.flush()
    }
}
impl<W: Write> FinishWrite for flate2::write::GzEncoder<W> {
    fn finish_box(self: Box<Self>) -> io::Result<()> {
        self.finish().map(|_| ())
    }
}
impl<W: Write> FinishWrite for bzip2::write::BzEncoder<W> {
    fn finish_box(self: Box<Self>) -> io::Result<()> {
        self.finish().map(|_| ())
    }
}
struct Xz<W: Write>(lzma_rust2::XzWriter<W>);
impl<W: Write> Write for Xz<W> {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        self.0.write(b)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}
impl<W: Write> FinishWrite for Xz<W> {
    fn finish_box(self: Box<Self>) -> io::Result<()> {
        self.0.finish().map(|_| ())
    }
}
struct XzMt<W: Write>(lzma_rust2::XzWriterMt<W>);
impl<W: Write> Write for XzMt<W> {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        self.0.write(b)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}
impl<W: Write> FinishWrite for XzMt<W> {
    fn finish_box(self: Box<Self>) -> io::Result<()> {
        self.0.finish().map(|_| ())
    }
}
struct Zst<'a, W: Write>(zstd::stream::write::Encoder<'a, W>);
impl<W: Write> Write for Zst<'_, W> {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        self.0.write(b)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}
impl<W: Write> FinishWrite for Zst<'_, W> {
    fn finish_box(self: Box<Self>) -> io::Result<()> {
        self.0.finish().map(|_| ())
    }
}
struct Lz4<W: Write>(lz4_flex::frame::FrameEncoder<W>);
impl<W: Write> Write for Lz4<W> {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        self.0.write(b)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}
impl<W: Write> FinishWrite for Lz4<W> {
    fn finish_box(self: Box<Self>) -> io::Result<()> {
        self.0.finish().map(|_| ()).map_err(io::Error::other)
    }
}

fn write_tar(out: &mut Out, items: &[Item], opts: &CreateOptions, ctl: &Control) -> ArcResult<()> {
    let enc = encoder(out, opts)?;
    let mut b = tar::Builder::new(enc);
    b.follow_symlinks(false);
    for it in items {
        ctl.check()?;
        ctl.set_current(&it.name);
        let meta = fs::metadata(&it.disk)?;
        let mut h = tar::Header::new_gnu();
        h.set_metadata_in_mode(&meta, tar::HeaderMode::Complete);
        if !opts.keep_dates {
            h.set_mtime(0);
        }
        if it.is_dir {
            h.set_entry_type(tar::EntryType::Directory);
            h.set_size(0);
            h.set_mode(0o755);
            b.append_data(&mut h, format!("{}/", it.name), io::empty())?;
        } else {
            h.set_size(meta.len());
            h.set_mode(if meta.permissions().readonly() { 0o444 } else { 0o644 });
            let r = Exactly {
                inner: Progress::new(File::open(&it.disk)?, ctl),
                left: meta.len(),
            };
            b.append_data(&mut h, &it.name, r)?;
            ctl.file_done();
        }
    }
    let enc = b.into_inner()?;
    enc.finish_box()?;
    Ok(())
}

fn write_single(out: &mut Out, items: &[Item], opts: &CreateOptions, ctl: &Control) -> ArcResult<()> {
    let it = &items[0];
    ctl.set_current(&it.name);
    let mut enc = encoder(out, opts)?;
    let mut r = Progress::new(File::open(&it.disk)?, ctl);
    io::copy(&mut r, &mut enc)?;
    enc.finish_box()?;
    ctl.file_done();
    Ok(())
}

/// The usual archive name for some inputs: one item gives its own name, several
/// the name of their folder.
pub fn suggest_name(inputs: &[PathBuf], format: Format) -> PathBuf {
    // Next to the first item; for a whole drive, on that drive.
    let dir = inputs
        .first()
        .map(|p| p.parent().unwrap_or(p))
        .map(Path::to_path_buf)
        .unwrap_or_default();
    let base = if inputs.len() == 1 {
        let p = &inputs[0];
        if p.is_dir() || format.single_stream() {
            input_name(p)
        } else {
            let n = input_name(p);
            crate::util::split_ext(&n).0.to_string()
        }
    } else {
        dir.file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "Archive".into())
    };
    dir.join(format!("{base}.{}", format.extension()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn excludes_match_names_and_folders() {
        let ex = Excludes::new(&["*.tmp".into(), "node_modules/".into(), ".git".into(), "build/*.o".into()]).unwrap();
        assert!(ex.excluded("proj/a.TMP", false));
        assert!(ex.excluded("proj/node_modules", true));
        assert!(!ex.excluded("proj/node_modules", false));
        assert!(ex.excluded("proj/.git", true));
        assert!(ex.excluded("build/x.o", false));
        assert!(!ex.excluded("proj/main.rs", false));
        assert!(Excludes::new(&["[".into()]).is_err());
    }

    #[test]
    fn names() {
        assert_eq!(
            suggest_name(&[PathBuf::from("C:\\x\\report.docx")], Format::Zip),
            PathBuf::from("C:\\x\\report.zip")
        );
        assert_eq!(
            suggest_name(&[PathBuf::from("C:\\x\\a.txt"), PathBuf::from("C:\\x\\b.txt")], Format::SevenZ),
            PathBuf::from("C:\\x\\x.7z")
        );
        assert_eq!(
            suggest_name(&[PathBuf::from("C:\\x\\a.log")], Format::Gz),
            PathBuf::from("C:\\x\\a.log.gz")
        );
    }
}
