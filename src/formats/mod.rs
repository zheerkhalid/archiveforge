//! Readers for every archive format, behind one interface.
//!
//! A reader lists its entries up front ([`Reader::info`]) and then hands the
//! wanted entries' data to a callback in archive order ([`Reader::visit`]),
//! which suits both random-access formats (zip, 7z, cab, iso) and streams
//! (tar.gz and friends, solid 7z blocks).

pub mod cabfmt;
pub mod iso;
pub mod rar;
pub mod sevenz;
pub mod tarfmt;
pub mod zipcd;
pub mod zipfmt;

use crate::model::{ArcError, ArcResult, ArchiveInfo, Entry, Format};
use crate::multivol::{self, MultiFile, Split};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

/// An entry's content as a reader delivers it.
pub enum Data<'a> {
    Stream(&'a mut dyn Read),
    /// Already written to this temporary file (the RAR library writes files
    /// itself); the receiver may move it.
    File(PathBuf),
    /// This one item cannot be read (the others can).
    Failed(ArcError),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Flow {
    Continue,
    Stop,
}

pub type Visitor<'v> = dyn FnMut(&Entry, Data<'_>) -> ArcResult<Flow> + 'v;

pub trait Reader: Send {
    fn info(&self) -> &ArchiveInfo;

    /// Delivers the content of every entry for which `want` is true, in
    /// archive order. Folders and links are delivered too (with empty data)
    /// so the receiver sees them. `scratch` is a folder for temporary files.
    fn visit(
        &mut self,
        want: &dyn Fn(&Entry) -> bool,
        password: Option<&str>,
        scratch: &Path,
        f: &mut Visitor<'_>,
    ) -> ArcResult<()>;
}

/// How to open an archive.
#[derive(Clone, Debug, Default)]
pub struct OpenOptions {
    /// Needed up front only when the names are encrypted (7z, RAR).
    pub password: Option<String>,
    /// Force a code page for legacy zip names (`None`: detect).
    pub codepage: Option<u32>,
}

/// What [`detect`] found.
#[derive(Clone, Debug)]
pub struct Detected {
    pub format: Format,
    pub volumes: Vec<PathBuf>,
    pub split: Split,
    /// Bytes in front of the archive (a self-extractor stub).
    pub offset: u64,
}

const TAR_BLOCK: usize = 512;

/// Whether 512 bytes look like a tar header.
pub fn is_tar_header(b: &[u8]) -> bool {
    if b.len() < TAR_BLOCK {
        return false;
    }
    if &b[257..262] == b"ustar" {
        return true;
    }
    // Old (v7) tar: check the header checksum.
    let field = &b[148..156];
    let text: String = field
        .iter()
        .take_while(|c| **c != 0 && **c != b' ')
        .map(|c| *c as char)
        .collect();
    let Ok(stored) = u32::from_str_radix(text.trim(), 8) else {
        return false;
    };
    if b[0] == 0 {
        return false;
    }
    let sum: u32 = b[..TAR_BLOCK]
        .iter()
        .enumerate()
        .map(|(i, c)| if (148..156).contains(&i) { 32 } else { *c as u32 })
        .sum();
    sum == stored
}

/// The first bytes of a compressed stream after decompression.
/// The first bytes after decompressing (to tell `x.tar.gz` from `x.gz`).
/// Reads at most 16 MB of the archive: a compressed block can be large.
fn peek_decompressed(format: Format, volumes: &[PathBuf]) -> Vec<u8> {
    let mut out = vec![0u8; TAR_BLOCK];
    let Ok(m) = MultiFile::open(volumes) else {
        return Vec::new();
    };
    let mut r: Box<dyn Read> = match tarfmt::decoder(format, Box::new(m.take(16 * 1024 * 1024))) {
        Ok(r) => r,
        Err(_) => return Vec::new(),
    };
    let mut got = 0;
    while got < TAR_BLOCK {
        match r.read(&mut out[got..]) {
            Ok(0) | Err(_) => break,
            Ok(n) => got += n,
        }
    }
    out.truncate(got);
    out
}

fn ext_lower(path: &Path) -> String {
    crate::util::file_name(path).to_ascii_lowercase()
}

/// Finds a signature in the first part of a program (self-extractors).
fn find_after_stub(r: &mut MultiFile, sig: &[u8], max: u64) -> std::io::Result<Option<u64>> {
    r.seek(SeekFrom::Start(0))?;
    let mut buf = vec![0u8; (max.min(r.len())) as usize];
    let mut got = 0;
    while got < buf.len() {
        let n = r.read(&mut buf[got..])?;
        if n == 0 {
            break;
        }
        got += n;
    }
    buf.truncate(got);
    Ok(buf
        .windows(sig.len())
        .position(|w| w == sig)
        .map(|p| p as u64))
}

pub const SIG_7Z: [u8; 6] = [b'7', b'z', 0xBC, 0xAF, 0x27, 0x1C];
const SIG_RAR: &[u8] = b"Rar!\x1a\x07";

/// Works out what a file is, from its content first and its name second.
pub fn detect(path: &Path) -> ArcResult<Detected> {
    let (volumes, split) = multivol::volumes_for(path);
    if split == Split::Rar {
        return Ok(Detected {
            format: Format::Rar,
            volumes,
            split,
            offset: 0,
        });
    }
    let mut m = MultiFile::open(&volumes)?;
    let mut head = vec![0u8; 64 * 1024];
    let mut got = 0;
    while got < head.len() {
        let n = m.read(&mut head[got..])?;
        if n == 0 {
            break;
        }
        got += n;
    }
    head.truncate(got);
    let found = |format: Format, offset: u64| Detected {
        format,
        volumes: volumes.clone(),
        split,
        offset,
    };
    if split == Split::ZipSpanned {
        return Ok(found(Format::Zip, 0));
    }
    let starts = |sig: &[u8]| head.len() >= sig.len() && &head[..sig.len()] == sig;
    if starts(&SIG_7Z) {
        return Ok(found(Format::SevenZ, 0));
    }
    if starts(SIG_RAR) {
        return Ok(found(Format::Rar, 0));
    }
    if starts(b"PK\x03\x04") || starts(b"PK\x05\x06") || starts(b"PK\x07\x08") || starts(b"PK00") {
        return Ok(found(Format::Zip, 0));
    }
    if starts(b"MSCF") {
        return Ok(found(Format::Cab, 0));
    }
    for (sig, plain, tar) in [
        (&[0x1f, 0x8b][..], Format::Gz, Format::TarGz),
        (&b"BZh"[..], Format::Bz2, Format::TarBz2),
        (&[0xFD, b'7', b'z', b'X', b'Z', 0][..], Format::Xz, Format::TarXz),
        (&[0x28, 0xB5, 0x2F, 0xFD][..], Format::Zst, Format::TarZst),
        (&[0x04, 0x22, 0x4D, 0x18][..], Format::Lz4, Format::TarLz4),
    ] {
        if starts(sig) {
            let inner = peek_decompressed(plain, &volumes);
            return Ok(found(if is_tar_header(&inner) { tar } else { plain }, 0));
        }
    }
    if is_tar_header(&head) {
        return Ok(found(Format::Tar, 0));
    }
    if m.len() > 0x8006 {
        let mut b = [0u8; 5];
        m.seek(SeekFrom::Start(0x8001))?;
        if m.read_exact(&mut b).is_ok() && &b == b"CD001" {
            return Ok(found(Format::Iso, 0));
        }
    }
    if starts(b"MZ") {
        // A program: perhaps a self-extracting archive.
        if let Some(sfx) = crate::sfx::payload_offset(&mut m)? {
            let mut d = detect_at(&mut m, sfx)?;
            d.volumes = volumes.clone();
            return Ok(d);
        }
        if let Some(at) = find_after_stub(&mut m, &SIG_7Z, 16 * 1024 * 1024)? {
            return Ok(found(Format::SevenZ, at));
        }
        if find_after_stub(&mut m, SIG_RAR, 16 * 1024 * 1024)?.is_some() {
            return Ok(found(Format::Rar, 0));
        }
        if zipcd::find_eocd(&mut m)?.is_some() {
            return Ok(found(Format::Zip, 0));
        }
    }
    // An empty zip or one with junk in front still has its directory at the end.
    if ext_lower(path).ends_with(".zip") && zipcd::find_eocd(&mut m)?.is_some() {
        return Ok(found(Format::Zip, 0));
    }
    Err(ArcError::Unsupported(format!(
        "\"{}\" is not an archive ArchiveForge can open.",
        crate::util::file_name(path)
    )))
}

/// Detection of an archive that starts `at` bytes into the stream.
fn detect_at(m: &mut MultiFile, at: u64) -> ArcResult<Detected> {
    m.seek(SeekFrom::Start(at))?;
    let mut head = [0u8; 8];
    m.read_exact(&mut head)?;
    let format = if head[..6] == SIG_7Z {
        Format::SevenZ
    } else if &head[..4] == b"PK\x03\x04" || &head[..4] == b"PK\x05\x06" {
        Format::Zip
    } else {
        return Err(ArcError::Corrupt("the self-extractor's archive is damaged".into()));
    };
    Ok(Detected {
        format,
        volumes: Vec::new(),
        split: Split::None,
        offset: at,
    })
}

/// Opens any supported archive.
///
/// Archives come from anywhere, so the readers (some of them third-party
/// code) are run behind [`Guarded`]: a reader that panics on a malformed
/// file turns into an ordinary "damaged archive" error instead of taking
/// the program down.
pub fn open(path: &Path, opts: &OpenOptions) -> ArcResult<Box<dyn Reader>> {
    let d = detect(path)?;
    let inner = guard(|| -> ArcResult<Box<dyn Reader>> {
        Ok(match d.format {
            Format::Zip => Box::new(zipfmt::ZipReader::open(path, &d, opts)?),
            Format::SevenZ => Box::new(sevenz::SevenZReader::open(path, &d, opts)?),
            Format::Rar => Box::new(rar::RarReader::open(path, &d, opts)?),
            Format::Cab => Box::new(cabfmt::CabReader::open(path, &d)?),
            Format::Iso => Box::new(iso::IsoReader::open(path, &d)?),
            f if f.is_tar() || f.single_stream() => Box::new(tarfmt::TarReader::open(path, &d, opts)?),
            f => return Err(ArcError::Unsupported(format!("{f} cannot be read."))),
        })
    })?;
    Ok(Box::new(Guarded(inner)))
}

/// Runs reader code, turning a panic into [`ArcError::Corrupt`].
pub fn guard<T>(f: impl FnOnce() -> ArcResult<T>) -> ArcResult<T> {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)) {
        Ok(r) => r,
        Err(p) => {
            let why = p
                .downcast_ref::<&str>()
                .map(|s| s.to_string())
                .or_else(|| p.downcast_ref::<String>().cloned())
                .unwrap_or_default();
            Err(ArcError::Corrupt(if why.is_empty() {
                "the archive is damaged (its structure makes no sense)".into()
            } else {
                format!("the archive is damaged ({why})")
            }))
        }
    }
}

/// A reader whose every call is protected by [`guard`].
pub struct Guarded(Box<dyn Reader>);

impl Reader for Guarded {
    fn info(&self) -> &ArchiveInfo {
        self.0.info()
    }

    fn visit(
        &mut self,
        want: &dyn Fn(&Entry) -> bool,
        password: Option<&str>,
        scratch: &Path,
        f: &mut Visitor<'_>,
    ) -> ArcResult<()> {
        let inner = &mut self.0;
        guard(|| inner.visit(want, password, scratch, f))
    }
}

/// Size of all parts on disk.
pub fn volumes_size(volumes: &[PathBuf]) -> u64 {
    volumes
        .iter()
        .filter_map(|v| std::fs::metadata(v).ok())
        .map(|m| m.len())
        .sum()
}

/// Reads one entry fully into memory (previews), up to `max` bytes.
pub fn read_entry(
    reader: &mut dyn Reader,
    id: usize,
    password: Option<&str>,
    scratch: &Path,
    max: u64,
) -> ArcResult<Vec<u8>> {
    let mut out = None;
    reader.visit(
        &|e: &Entry| e.id == id,
        password,
        scratch,
        &mut |_e, data| {
            let mut buf = Vec::new();
            match data {
                Data::Failed(e) => return Err(e),
                Data::Stream(r) => {
                    r.take(max).read_to_end(&mut buf)?;
                }
                Data::File(p) => {
                    std::fs::File::open(&p)?.take(max).read_to_end(&mut buf)?;
                    let _ = std::fs::remove_file(&p);
                }
            }
            out = Some(buf);
            Ok(Flow::Stop)
        },
    )?;
    out.ok_or_else(|| ArcError::Other("The item was not found in the archive.".into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tar_header_check() {
        let mut h = vec![0u8; 512];
        h[..5].copy_from_slice(b"a.txt");
        assert!(!is_tar_header(&h));
        h[257..262].copy_from_slice(b"ustar");
        assert!(is_tar_header(&h));
        assert!(!is_tar_header(&[0u8; 100]));
    }
}
