//! ISO 9660 disc images, with Joliet (Unicode) names when present.
//! Read-only. Images that only carry a UDF file system (some recent
//! installation discs) show only their ISO 9660 part.

use super::{Data, Detected, Flow, Reader, Visitor};
use crate::model::{ArcError, ArcResult, ArchiveInfo, Entry, EntryKind, Format};
use crate::multivol::MultiFile;
use std::collections::HashSet;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

const SECTOR: u64 = 2048;

pub struct IsoReader {
    info: ArchiveInfo,
    volumes: Vec<PathBuf>,
    /// Data extents (sector, length) per entry.
    extents: Vec<Vec<(u64, u64)>>,
}

struct Rec {
    lba: u64,
    len: u64,
    dir: bool,
    multi: bool,
    name: String,
    time: Option<i64>,
}

fn parse_time(b: &[u8]) -> Option<i64> {
    if b.len() < 7 || b[1] == 0 || b[1] > 12 || b[2] == 0 || b[2] > 31 {
        return None;
    }
    let year = 1900 + b[0] as i64;
    let offset = (b[6] as i8) as i64 * 15 * 60;
    Some(
        crate::util::days_from_civil(year, b[1] as u32, b[2] as u32) * 86400
            + b[3] as i64 * 3600
            + b[4] as i64 * 60
            + b[5] as i64
            - offset,
    )
}

fn read_records(data: &[u8], joliet: bool) -> Vec<Rec> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < data.len() {
        let len = data[i] as usize;
        if len == 0 {
            // Records never cross a sector: go to the next one.
            i = (i / SECTOR as usize + 1) * SECTOR as usize;
            continue;
        }
        if len < 34 || i + len > data.len() {
            break;
        }
        let r = &data[i..i + len];
        let nlen = r[32] as usize;
        if 33 + nlen > len {
            break;
        }
        let raw = &r[33..33 + nlen];
        i += len;
        if nlen == 1 && (raw[0] == 0 || raw[0] == 1) {
            continue;
        }
        let name = if joliet {
            let units: Vec<u16> = raw
                .as_chunks::<2>().0.iter()
                .map(|c| u16::from_be_bytes([c[0], c[1]]))
                .collect();
            String::from_utf16_lossy(&units)
        } else {
            String::from_utf8_lossy(raw).into_owned()
        };
        let mut name = match name.rfind(';') {
            Some(p) => name[..p].to_string(),
            None => name,
        };
        if name.ends_with('.') && !name.ends_with("..") {
            name.pop();
        }
        out.push(Rec {
            lba: u32::from_le_bytes(r[2..6].try_into().unwrap()) as u64,
            len: u32::from_le_bytes(r[10..14].try_into().unwrap()) as u64,
            dir: r[25] & 2 != 0,
            multi: r[25] & 0x80 != 0,
            name,
            time: parse_time(&r[18..25]),
        });
    }
    out
}

impl IsoReader {
    pub fn open(path: &Path, d: &Detected) -> ArcResult<IsoReader> {
        let mut m = MultiFile::open(&d.volumes)?;
        let total = m.len();
        let mut root: Option<(u64, u64, bool)> = None;
        for n in 16..64u64 {
            let mut vd = vec![0u8; SECTOR as usize];
            m.seek(SeekFrom::Start(n * SECTOR))?;
            if m.read_exact(&mut vd).is_err() || &vd[1..6] != b"CD001" {
                break;
            }
            let rec = &vd[156..190];
            let lba = u32::from_le_bytes(rec[2..6].try_into().unwrap()) as u64;
            let len = u32::from_le_bytes(rec[10..14].try_into().unwrap()) as u64;
            match vd[0] {
                1 if root.is_none() => root = Some((lba, len, false)),
                2 if vd[88] == b'%' && vd[89] == b'/' && matches!(vd[90], b'@' | b'C' | b'E') => {
                    root = Some((lba, len, true));
                }
                255 => break,
                _ => {}
            }
        }
        let (rlba, rlen, joliet) =
            root.ok_or_else(|| ArcError::Corrupt("no ISO 9660 volume descriptor".into()))?;
        let mut info = ArchiveInfo {
            path: path.to_path_buf(),
            format: Some(Format::Iso),
            volumes: d.volumes.clone(),
            archive_size: total,
            ..Default::default()
        };
        let mut extents = Vec::new();
        let mut seen = HashSet::new();
        let mut stack = vec![(rlba, rlen, String::new(), 0usize)];
        while let Some((lba, len, prefix, depth)) = stack.pop() {
            if depth > 64 || !seen.insert(lba) || len > 64 * 1024 * 1024 || lba * SECTOR + len > total {
                continue;
            }
            let mut data = vec![0u8; len as usize];
            m.seek(SeekFrom::Start(lba * SECTOR))?;
            m.read_exact(&mut data)?;
            let recs = read_records(&data, joliet);
            let mut i = 0;
            while i < recs.len() {
                let r = &recs[i];
                let path = if prefix.is_empty() {
                    r.name.clone()
                } else {
                    format!("{prefix}/{}", r.name)
                };
                let id = info.entries.len();
                if r.dir {
                    let mut e = Entry::new(id, path.clone(), EntryKind::Dir);
                    e.modified = r.time;
                    info.entries.push(e);
                    extents.push(Vec::new());
                    stack.push((r.lba, r.len, path, depth + 1));
                    i += 1;
                    continue;
                }
                // A file over 4 GB is stored as several records in a row.
                let mut parts = vec![(r.lba, r.len)];
                let mut j = i;
                while recs[j].multi && j + 1 < recs.len() && recs[j + 1].name == r.name {
                    j += 1;
                    parts.push((recs[j].lba, recs[j].len));
                }
                let size: u64 = parts.iter().map(|p| p.1).sum();
                let mut e = Entry::new(id, path, EntryKind::File);
                e.size = Some(size);
                e.packed = Some(size);
                e.modified = r.time;
                e.method = "Store".into();
                if parts.iter().any(|(l, n)| l * SECTOR + n > total) {
                    info.warnings.push(format!("\"{}\" is cut off (the image is incomplete).", e.path));
                }
                info.entries.push(e);
                extents.push(parts);
                i = j + 1;
                if info.entries.len() > 2_000_000 {
                    return Err(ArcError::Unsafe("the image has too many items".into()));
                }
            }
        }
        Ok(IsoReader {
            info,
            volumes: d.volumes.clone(),
            extents,
        })
    }
}

/// Reads a list of extents in order.
struct Extents<'a> {
    m: &'a mut MultiFile,
    parts: Vec<(u64, u64)>,
    at: usize,
    left: u64,
}

impl Read for Extents<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        while self.left == 0 {
            if self.at >= self.parts.len() {
                return Ok(0);
            }
            let (lba, len) = self.parts[self.at];
            self.m.seek(SeekFrom::Start(lba * SECTOR))?;
            self.left = len;
            self.at += 1;
        }
        let n = (buf.len() as u64).min(self.left) as usize;
        let got = self.m.read(&mut buf[..n])?;
        if got == 0 {
            return Err(std::io::ErrorKind::UnexpectedEof.into());
        }
        self.left -= got as u64;
        Ok(got)
    }
}

impl Reader for IsoReader {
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
        let mut m = MultiFile::open(&self.volumes)?;
        for i in 0..self.info.entries.len() {
            let entry = self.info.entries[i].clone();
            if !want(&entry) {
                continue;
            }
            let mut r = Extents {
                m: &mut m,
                parts: self.extents[i].clone(),
                at: 0,
                left: 0,
            };
            if f(&entry, Data::Stream(&mut r))? == Flow::Stop {
                break;
            }
        }
        Ok(())
    }
}
