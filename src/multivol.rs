//! Archives split into several files: finding the parts, reading them as one
//! stream, and writing a new archive in parts of a fixed size.
//!
//! Supported spellings: `name.7z.001` / `name.zip.001` / `name.001` (plain
//! byte splits), `name.z01 … name.zip` (zip's own spanned format), and
//! `name.part1.rar` / `name.r00` (RAR, read by the RAR library itself).

use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

/// How a set of parts is joined.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Split {
    None,
    /// `.001`, `.002`, … simply cut into pieces.
    Numbered,
    /// `.z01`, `.z02`, …, `.zip`: zip's spanned format (offsets per part).
    ZipSpanned,
    /// `.part1.rar` or `.rar` + `.r00`.
    Rar,
}

fn numbered_suffix(name: &str) -> Option<(&str, usize, u32)> {
    let dot = name.rfind('.')?;
    let digits = &name[dot + 1..];
    if digits.len() >= 3 && digits.chars().all(|c| c.is_ascii_digit()) {
        let n: u32 = digits.parse().ok()?;
        return Some((&name[..dot], digits.len(), n));
    }
    None
}

/// The parts of a split archive, in order, and how they are joined. A path
/// that is not part of a set gives itself alone.
pub fn volumes_for(path: &Path) -> (Vec<PathBuf>, Split) {
    let dir = path.parent().map(Path::to_path_buf).unwrap_or_default();
    let name = crate::util::file_name(path);
    let lower = name.to_ascii_lowercase();

    if let Some((base, width, _)) = numbered_suffix(&name) {
        let mut parts = Vec::new();
        let mut n = 1u32;
        loop {
            let p = dir.join(format!("{base}.{n:0width$}"));
            if !p.exists() {
                break;
            }
            parts.push(p);
            n += 1;
        }
        if !parts.is_empty() {
            return (parts, Split::Numbered);
        }
    }

    // Spanned zip: name.z01, name.z02, ..., name.zip
    let zip_base = if lower.ends_with(".zip")
        || (lower.len() > 4
            && lower[lower.len() - 4..].starts_with(".z")
            && lower[lower.len() - 2..].chars().all(|c| c.is_ascii_digit()))
    {
        Some(&name[..name.len() - 4])
    } else {
        None
    };
    if let Some(base) = zip_base {
        let first = dir.join(format!("{base}.z01"));
        let last = dir.join(format!("{base}.zip"));
        if first.exists() && last.exists() {
            let mut parts = Vec::new();
            for n in 1..1000 {
                let p = dir.join(format!("{base}.z{n:02}"));
                if !p.exists() {
                    break;
                }
                parts.push(p);
            }
            parts.push(last);
            return (parts, Split::ZipSpanned);
        }
    }

    // RAR: name.part1.rar, name.part2.rar ... or name.rar, name.r00, ...
    if lower.ends_with(".rar") || is_old_rar_part(&lower) {
        if let Some(i) = lower.rfind(".part") {
            let tail = &lower[i + 5..];
            if let Some(num) = tail.strip_suffix(".rar") {
                if !num.is_empty() && num.chars().all(|c| c.is_ascii_digit()) {
                    let base = &name[..i];
                    let width = num.len();
                    let mut parts = Vec::new();
                    for n in 1..10000 {
                        let p = dir.join(format!("{base}.part{n:0width$}.rar"));
                        if !p.exists() {
                            break;
                        }
                        parts.push(p);
                    }
                    if !parts.is_empty() {
                        return (parts, Split::Rar);
                    }
                }
            }
        }
        let base = &name[..name.len() - 4];
        let main = dir.join(format!("{base}.rar"));
        if dir.join(format!("{base}.r00")).exists() && main.exists() {
            let mut parts = vec![main];
            for n in 0..1000 {
                let p = dir.join(format!("{base}.r{n:02}"));
                if !p.exists() {
                    break;
                }
                parts.push(p);
            }
            return (parts, Split::Rar);
        }
    }
    (vec![path.to_path_buf()], Split::None)
}

fn is_old_rar_part(lower: &str) -> bool {
    lower.len() > 4
        && lower[lower.len() - 4..].starts_with(".r")
        && lower[lower.len() - 2..].chars().all(|c| c.is_ascii_digit())
}

/// Several files read as one.
pub struct MultiFile {
    files: Vec<File>,
    starts: Vec<u64>,
    total: u64,
    pos: u64,
}

impl MultiFile {
    pub fn open(paths: &[PathBuf]) -> io::Result<MultiFile> {
        let mut files = Vec::new();
        let mut starts = Vec::new();
        let mut total = 0u64;
        for p in paths {
            let f = File::open(p)?;
            let len = f.metadata()?.len();
            starts.push(total);
            total += len;
            files.push(f);
        }
        if files.is_empty() {
            return Err(io::Error::new(io::ErrorKind::NotFound, "no parts"));
        }
        Ok(MultiFile {
            files,
            starts,
            total,
            pos: 0,
        })
    }

    pub fn len(&self) -> u64 {
        self.total
    }

    pub fn is_empty(&self) -> bool {
        self.total == 0
    }

    /// Where part `i` starts in the joined stream.
    pub fn part_start(&self, i: usize) -> Option<u64> {
        self.starts.get(i).copied()
    }

    pub fn parts(&self) -> usize {
        self.files.len()
    }
}

impl Read for MultiFile {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.pos >= self.total || buf.is_empty() {
            return Ok(0);
        }
        let i = match self.starts.binary_search(&self.pos) {
            Ok(mut i) => {
                // Skip empty parts that start at the same offset.
                while i + 1 < self.starts.len() && self.starts[i + 1] == self.pos {
                    i += 1;
                }
                i
            }
            Err(i) => i - 1,
        };
        let end = self.starts.get(i + 1).copied().unwrap_or(self.total);
        let within = self.pos - self.starts[i];
        let n = (buf.len() as u64).min(end - self.pos) as usize;
        let f = &mut self.files[i];
        f.seek(SeekFrom::Start(within))?;
        let got = f.read(&mut buf[..n])?;
        self.pos += got as u64;
        Ok(got)
    }
}

impl Seek for MultiFile {
    fn seek(&mut self, to: SeekFrom) -> io::Result<u64> {
        let new = match to {
            SeekFrom::Start(n) => n as i128,
            SeekFrom::End(d) => self.total as i128 + d as i128,
            SeekFrom::Current(d) => self.pos as i128 + d as i128,
        };
        if new < 0 {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "seek before start"));
        }
        self.pos = new as u64;
        Ok(self.pos)
    }
}

/// A file or a set of parts, plus bytes appended in memory (used to give a
/// spanned zip a corrected directory without writing anything to disk).
pub struct Joined {
    inner: MultiFile,
    tail: Vec<u8>,
    pos: u64,
    /// Bytes skipped at the start (a self-extractor in front of a 7z).
    offset: u64,
}

impl Joined {
    pub fn new(inner: MultiFile, tail: Vec<u8>) -> Joined {
        Joined {
            inner,
            tail,
            pos: 0,
            offset: 0,
        }
    }

    pub fn with_offset(inner: MultiFile, offset: u64) -> Joined {
        Joined {
            inner,
            tail: Vec::new(),
            pos: 0,
            offset,
        }
    }

    fn len(&self) -> u64 {
        self.inner.len() - self.offset + self.tail.len() as u64
    }
}

impl Read for Joined {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let body = self.inner.len() - self.offset;
        if self.pos < body {
            self.inner.seek(SeekFrom::Start(self.pos + self.offset))?;
            let n = (buf.len() as u64).min(body - self.pos) as usize;
            let got = self.inner.read(&mut buf[..n])?;
            self.pos += got as u64;
            return Ok(got);
        }
        let at = (self.pos - body) as usize;
        if at >= self.tail.len() {
            return Ok(0);
        }
        let n = buf.len().min(self.tail.len() - at);
        buf[..n].copy_from_slice(&self.tail[at..at + n]);
        self.pos += n as u64;
        Ok(n)
    }
}

impl Seek for Joined {
    fn seek(&mut self, to: SeekFrom) -> io::Result<u64> {
        let new = match to {
            SeekFrom::Start(n) => n as i128,
            SeekFrom::End(d) => self.len() as i128 + d as i128,
            SeekFrom::Current(d) => self.pos as i128 + d as i128,
        };
        if new < 0 {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "seek before start"));
        }
        self.pos = new as u64;
        Ok(self.pos)
    }
}

/// Writes one archive as parts of `size` bytes: `base.001`, `base.002`, …
/// Seeking back (archive formats write their header last) works across
/// parts. If everything fits in one part, it gets the plain name.
///
/// The parts are written under temporary names and only take their real
/// ones when all are complete: a set of the same name from an earlier run
/// survives a failure or cancel, and is then replaced as a whole (left-over
/// higher parts would be read as part of the new archive).
pub struct VolumeWriter {
    base: PathBuf,
    size: u64,
    files: Vec<File>,
    pos: u64,
    len: u64,
}

impl VolumeWriter {
    pub fn new(base: &Path, size: u64) -> io::Result<VolumeWriter> {
        if size < 64 * 1024 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "parts must be at least 64 KB",
            ));
        }
        Ok(VolumeWriter {
            base: base.to_path_buf(),
            size,
            files: Vec::new(),
            pos: 0,
            len: 0,
        })
    }

    pub fn part_path(base: &Path, n: usize) -> PathBuf {
        let mut s = base.as_os_str().to_os_string();
        s.push(format!(".{n:03}"));
        PathBuf::from(s)
    }

    fn temp_path(base: &Path, n: usize) -> PathBuf {
        crate::create::temp_name(&Self::part_path(base, n))
    }

    fn file(&mut self, i: usize) -> io::Result<&mut File> {
        while self.files.len() <= i {
            let p = Self::temp_path(&self.base, self.files.len() + 1);
            let f = OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(true)
                .open(&p)?;
            self.files.push(f);
        }
        Ok(&mut self.files[i])
    }

    /// Closes the parts and returns their paths.
    pub fn finish(mut self) -> io::Result<Vec<PathBuf>> {
        for f in &mut self.files {
            f.sync_all()?;
        }
        let n = self.files.len();
        self.files.clear();
        let r = Self::put_in_place(&self.base, n);
        if r.is_err() {
            for i in 1..=n {
                let _ = std::fs::remove_file(Self::temp_path(&self.base, i));
            }
        }
        r
    }

    fn put_in_place(base: &Path, n: usize) -> io::Result<Vec<PathBuf>> {
        if n == 1 {
            crate::create::replace_file(&Self::temp_path(base, 1), base)?;
            return Ok(vec![base.to_path_buf()]);
        }
        let aside = |p: &Path| {
            let mut s = p.as_os_str().to_os_string();
            s.push(".afold");
            PathBuf::from(s)
        };
        let old: Vec<PathBuf> = (1..).map(|i| Self::part_path(base, i)).take_while(|p| p.exists()).collect();
        let mut moved = 0;
        let mut done = Vec::new();
        let result = (|| -> io::Result<()> {
            for p in &old {
                std::fs::rename(p, aside(p))?;
                moved += 1;
            }
            for i in 1..=n {
                let p = Self::part_path(base, i);
                std::fs::rename(Self::temp_path(base, i), &p)?;
                done.push(p);
            }
            Ok(())
        })();
        if let Err(e) = result {
            for p in &done {
                let _ = std::fs::remove_file(p);
            }
            for p in &old[..moved] {
                let _ = std::fs::rename(aside(p), p);
            }
            return Err(e);
        }
        for p in &old {
            let _ = std::fs::remove_file(aside(p));
        }
        Ok(done)
    }

    /// Removes every part written so far (after a failure or cancel).
    pub fn discard(mut self) {
        let n = self.files.len();
        self.files.clear();
        for i in 1..=n {
            let _ = std::fs::remove_file(Self::temp_path(&self.base, i));
        }
    }
}

impl Write for VolumeWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let i = (self.pos / self.size) as usize;
        let within = self.pos % self.size;
        let n = (buf.len() as u64).min(self.size - within) as usize;
        let f = self.file(i)?;
        f.seek(SeekFrom::Start(within))?;
        f.write_all(&buf[..n])?;
        self.pos += n as u64;
        self.len = self.len.max(self.pos);
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        for f in &mut self.files {
            f.flush()?;
        }
        Ok(())
    }
}

impl Seek for VolumeWriter {
    fn seek(&mut self, to: SeekFrom) -> io::Result<u64> {
        let new = match to {
            SeekFrom::Start(n) => n as i128,
            SeekFrom::End(d) => self.len as i128 + d as i128,
            SeekFrom::Current(d) => self.pos as i128 + d as i128,
        };
        if new < 0 {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "seek before start"));
        }
        self.pos = new as u64;
        Ok(self.pos)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn volume_writer_round_trip_and_discovery() {
        let dir = crate::util::scratch_dir("multivol");
        let base = dir.join("data.bin");
        let mut w = VolumeWriter::new(&base, 64 * 1024).unwrap();
        let data: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
        w.write_all(&[0u8; 16]).unwrap();
        w.write_all(&data).unwrap();
        // Go back and fill the header, as archive writers do.
        w.seek(SeekFrom::Start(0)).unwrap();
        w.write_all(b"HEADER-HEADER-16").unwrap();
        let parts = w.finish().unwrap();
        assert_eq!(parts.len(), 4);
        assert_eq!(std::fs::metadata(&parts[0]).unwrap().len(), 64 * 1024);

        // Opening the third part finds all four.
        let (found, kind) = volumes_for(&parts[2]);
        assert_eq!(kind, Split::Numbered);
        assert_eq!(found, parts);
        let mut m = MultiFile::open(&found).unwrap();
        let mut all = Vec::new();
        m.read_to_end(&mut all).unwrap();
        assert_eq!(&all[..16], b"HEADER-HEADER-16");
        assert_eq!(&all[16..], &data[..]);
        m.seek(SeekFrom::Start(65530)).unwrap();
        let mut b = [0u8; 12];
        m.read_exact(&mut b).unwrap();
        assert_eq!(&b[..], &all[65530..65542]);

        // A small archive keeps its plain name.
        let single = dir.join("small.7z");
        let mut w = VolumeWriter::new(&single, 64 * 1024).unwrap();
        w.write_all(b"tiny").unwrap();
        assert_eq!(w.finish().unwrap(), vec![single.clone()]);
        assert_eq!(volumes_for(&single), (vec![single], Split::None));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn spanned_and_rar_names() {
        let dir = crate::util::scratch_dir("multivol-names");
        for n in ["a.z01", "a.z02", "a.zip", "b.part1.rar", "b.part2.rar", "c.rar", "c.r00", "c.r01"] {
            std::fs::write(dir.join(n), b"x").unwrap();
        }
        let (p, k) = volumes_for(&dir.join("a.z02"));
        assert_eq!(k, Split::ZipSpanned);
        assert_eq!(p.len(), 3);
        assert!(p[2].ends_with("a.zip"));
        let (p, k) = volumes_for(&dir.join("b.part2.rar"));
        assert_eq!((p.len(), k), (2, Split::Rar));
        let (p, k) = volumes_for(&dir.join("c.r01"));
        assert_eq!((p.len(), k), (3, Split::Rar));
        assert!(p[0].ends_with("c.rar"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
