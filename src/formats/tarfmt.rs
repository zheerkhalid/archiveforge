//! Tar (plain or compressed with gzip, bzip2, xz, zstd or lz4) and single
//! compressed files (`.gz`, `.bz2`, `.xz`, `.zst`, `.lz4`).
//!
//! These are streams: listing reads the whole archive once, and extracting
//! reads it again from the start.

use super::{Data, Detected, Flow, OpenOptions, Reader, Visitor};
use crate::codepage;
use crate::model::{normalize_path, ArcError, ArcResult, ArchiveInfo, Entry, EntryKind, Format};
use crate::multivol::MultiFile;
use std::io::{self, BufReader, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

pub type BoxRead = Box<dyn Read + Send>;

/// The decompressor for a format (`Tar` passes data through).
pub fn decoder(format: Format, inner: BoxRead) -> io::Result<BoxRead> {
    Ok(match format {
        Format::Gz | Format::TarGz => Box::new(flate2::read::MultiGzDecoder::new(BufReader::new(inner))),
        Format::Bz2 | Format::TarBz2 => Box::new(bzip2::read::MultiBzDecoder::new(BufReader::new(inner))),
        Format::Xz | Format::TarXz => Box::new(lzma_rust2::XzReader::new(BufReader::new(inner), true)),
        Format::Zst | Format::TarZst => {
            let mut d = zstd::stream::read::Decoder::new(inner)?;
            d.window_log_max(31)?;
            Box::new(d)
        }
        Format::Lz4 | Format::TarLz4 => Box::new(lz4_flex::frame::FrameDecoder::new(BufReader::new(inner))),
        _ => inner,
    })
}

pub fn codec_name(format: Format) -> &'static str {
    match format {
        Format::Gz | Format::TarGz => "Gzip",
        Format::Bz2 | Format::TarBz2 => "BZip2",
        Format::Xz | Format::TarXz => "XZ",
        Format::Zst | Format::TarZst => "Zstandard",
        Format::Lz4 | Format::TarLz4 => "LZ4",
        _ => "Store",
    }
}

pub struct TarReader {
    info: ArchiveInfo,
    volumes: Vec<PathBuf>,
    format: Format,
}

fn open_stream(volumes: &[PathBuf], format: Format) -> ArcResult<BoxRead> {
    let m = MultiFile::open(volumes)?;
    Ok(decoder(format, Box::new(BufReader::with_capacity(256 * 1024, m)))?)
}

fn tar_err(e: io::Error) -> ArcError {
    match ArcError::from(e) {
        ArcError::Io(e) if e.kind() == io::ErrorKind::Other || e.kind() == io::ErrorKind::InvalidData => {
            ArcError::Corrupt(e.to_string())
        }
        other => other,
    }
}

/// The name a single compressed file gets: the archive's name without the
/// compression extension, or the name stored inside a gzip header.
fn single_name(path: &Path, format: Format, volumes: &[PathBuf]) -> String {
    if matches!(format, Format::Gz) {
        if let Ok(f) = std::fs::File::open(&volumes[0]) {
            let mut gz = flate2::read::GzDecoder::new(f);
            let mut one = [0u8; 1];
            let _ = gz.read(&mut one);
            if let Some(name) = gz.header().and_then(|h| h.filename()) {
                let name = String::from_utf8_lossy(name).into_owned();
                let base = name.rsplit(['/', '\\']).next().unwrap_or("").to_string();
                if !base.is_empty() {
                    return base;
                }
            }
        }
    }
    let name = crate::util::file_name(path);
    let lower = name.to_ascii_lowercase();
    for ext in [".gz", ".gzip", ".bz2", ".xz", ".zst", ".zstd", ".lz4", ".z"] {
        if lower.ends_with(ext) && name.len() > ext.len() {
            return name[..name.len() - ext.len()].to_string();
        }
    }
    format!("{name}.out")
}

/// The uncompressed size a gzip file records (modulo 4 GB).
fn gzip_size(volumes: &[PathBuf]) -> Option<u64> {
    let mut m = MultiFile::open(volumes).ok()?;
    if m.len() >= 0xFFFF_FFFF || m.len() < 18 {
        return None;
    }
    m.seek(SeekFrom::End(-4)).ok()?;
    let mut b = [0u8; 4];
    m.read_exact(&mut b).ok()?;
    Some(u32::from_le_bytes(b) as u64)
}

struct RawEntry {
    name: Vec<u8>,
    kind: EntryKind,
    link: Option<Vec<u8>>,
    size: u64,
    mtime: Option<i64>,
}

impl TarReader {
    pub fn open(path: &Path, d: &Detected, opts: &OpenOptions) -> ArcResult<TarReader> {
        let mut info = ArchiveInfo {
            path: path.to_path_buf(),
            format: Some(d.format),
            volumes: d.volumes.clone(),
            archive_size: super::volumes_size(&d.volumes),
            solid: d.format != Format::Tar,
            ..Default::default()
        };
        if d.format.single_stream() {
            let mut e = Entry::new(0, single_name(path, d.format, &d.volumes), EntryKind::File);
            e.method = codec_name(d.format).into();
            if d.format == Format::Gz {
                e.size = gzip_size(&d.volumes);
            }
            e.packed = Some(info.archive_size);
            e.modified = std::fs::metadata(&d.volumes[0])
                .and_then(|m| m.modified())
                .ok()
                .map(crate::util::unix_of);
            info.entries.push(e);
            return Ok(TarReader {
                info,
                volumes: d.volumes.clone(),
                format: d.format,
            });
        }
        let raw = list_raw(&d.volumes, d.format)?;
        let legacy: Vec<&[u8]> = raw
            .iter()
            .filter(|r| std::str::from_utf8(&r.name).is_err())
            .map(|r| r.name.as_slice())
            .collect();
        let cp = opts.codepage.unwrap_or_else(|| codepage::detect(legacy.iter().copied()));
        if !legacy.is_empty() {
            info.codepage = Some(cp);
        }
        let decode = |b: &[u8]| -> String {
            std::str::from_utf8(b)
                .map(str::to_string)
                .ok()
                .or_else(|| codepage::decode(b, cp))
                .unwrap_or_else(|| String::from_utf8_lossy(b).into_owned())
        };
        for (i, r) in raw.iter().enumerate() {
            let mut e = Entry::new(i, normalize_path(&decode(&r.name)), r.kind);
            if r.kind == EntryKind::File {
                e.size = Some(r.size);
                if d.format == Format::Tar {
                    e.packed = Some(r.size);
                }
            }
            e.modified = r.mtime;
            e.link_target = r.link.as_ref().map(|l| decode(l));
            e.method = codec_name(d.format).into();
            info.entries.push(e);
        }
        Ok(TarReader {
            info,
            volumes: d.volumes.clone(),
            format: d.format,
        })
    }
}

fn kind_of(t: tar::EntryType) -> Option<EntryKind> {
    use tar::EntryType as T;
    Some(match t {
        T::Regular | T::Continuous | T::GNUSparse => EntryKind::File,
        T::Directory => EntryKind::Dir,
        T::Symlink => EntryKind::Symlink,
        T::Link => EntryKind::Hardlink,
        _ => return None,
    })
}

fn list_raw(volumes: &[PathBuf], format: Format) -> ArcResult<Vec<RawEntry>> {
    let stream = open_stream(volumes, format)?;
    let mut ar = tar::Archive::new(stream);
    let mut out = Vec::new();
    for item in ar.entries().map_err(tar_err)? {
        let e = item.map_err(tar_err)?;
        let h = e.header();
        let Some(kind) = kind_of(h.entry_type()) else {
            continue;
        };
        out.push(RawEntry {
            name: e.path_bytes().into_owned(),
            kind,
            link: e.link_name_bytes().map(|l| l.into_owned()),
            size: e.size(),
            mtime: h.mtime().ok().map(|t| t as i64),
        });
        if out.len() > 5_000_000 {
            return Err(ArcError::Unsafe("the archive has more than five million items".into()));
        }
    }
    Ok(out)
}

impl Reader for TarReader {
    fn info(&self) -> &ArchiveInfo {
        &self.info
    }

    fn visit(
        &mut self,
        want: &dyn Fn(&Entry) -> bool,
        _password: Option<&str>,
        _scratch: &Path,
        f: &mut Visitor<'_>,
    ) -> ArcResult<()> {
        let mut stream = open_stream(&self.volumes, self.format)?;
        if self.format.single_stream() {
            let e = self.info.entries[0].clone();
            if want(&e) {
                f(&e, Data::Stream(&mut stream))?;
            }
            return Ok(());
        }
        let wanted: Vec<bool> = self.info.entries.iter().map(want).collect();
        let last = wanted.iter().rposition(|w| *w);
        let Some(last) = last else { return Ok(()) };
        let mut ar = tar::Archive::new(stream);
        let mut id = 0usize;
        let mut stopped = false;
        for item in ar.entries().map_err(tar_err)? {
            let mut e = item.map_err(tar_err)?;
            if kind_of(e.header().entry_type()).is_none() {
                continue;
            }
            let i = id;
            id += 1;
            if i >= self.info.entries.len() {
                break;
            }
            if !wanted[i] {
                continue;
            }
            let entry = self.info.entries[i].clone();
            if f(&entry, Data::Stream(&mut e))? == Flow::Stop {
                stopped = true;
                break;
            }
            if i >= last {
                break;
            }
        }
        // When everything to the end was read, read the rest of the
        // compressed stream too: its checksum is at the very end.
        if !stopped && last + 1 == self.info.entries.len() {
            let mut rest = ar.into_inner();
            std::io::copy(&mut rest, &mut std::io::sink()).map_err(|e| {
                ArcError::Corrupt(format!("the compressed data is damaged ({e})"))
            })?;
        }
        Ok(())
    }
}
