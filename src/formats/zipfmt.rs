//! Zip: listing from our own directory reader (for legacy names and the
//! Unicode path field), data through the `zip` crate (Deflate, Deflate64,
//! BZip2, LZMA, XZ, Zstandard, PPMd; ZipCrypto and AES).

use super::zipcd::{self, CdEntry};
use super::{Data, Detected, Flow, OpenOptions, Reader, Visitor};
use crate::codepage;
use crate::model::{normalize_path, ArcError, ArcResult, ArchiveInfo, Entry, EntryKind, Format};
use crate::multivol::{Joined, MultiFile, Split};
use std::path::Path;
use zip::read::{ArchiveOffset, Config};
use zip::result::ZipError;

pub struct ZipReader {
    info: ArchiveInfo,
    archive: zip::ZipArchive<Joined>,
    /// The `zip` crate's index for each entry.
    index: Vec<Option<usize>>,
    order: Vec<usize>,
}

pub fn map_zip_err(e: ZipError) -> ArcError {
    match e {
        ZipError::InvalidPassword => ArcError::WrongPassword,
        ZipError::UnsupportedArchive(s) if s.contains("Password") || s.contains("password") => {
            ArcError::NeedPassword
        }
        ZipError::UnsupportedArchive(s) => {
            ArcError::Unsupported(format!("This zip uses a feature ArchiveForge cannot read ({s})."))
        }
        ZipError::CompressionMethodNotSupported(m) => ArcError::Unsupported(format!(
            "This zip uses compression method {m} ({}), which ArchiveForge cannot read.",
            zipcd::method_name(m)
        )),
        ZipError::InvalidArchive(s) => ArcError::Corrupt(s.into_owned()),
        ZipError::Io(e) => ArcError::from(e),
        ZipError::FileNotFound => ArcError::Corrupt("an entry is missing".into()),
        other => ArcError::Other(other.to_string()),
    }
}

impl ZipReader {
    pub fn open(path: &Path, d: &Detected, opts: &OpenOptions) -> ArcResult<ZipReader> {
        let mut multi = MultiFile::open(&d.volumes)?;
        let (mut joined, config) = if d.split == Split::ZipSpanned {
            let starts: Vec<u64> = (0..multi.parts()).filter_map(|i| multi.part_start(i)).collect();
            let tail = zipcd::join_spanned(&mut multi, &starts)
                .map_err(|e| ArcError::Corrupt(format!("the parts do not fit together ({e})")))?;
            (
                Joined::new(multi, tail),
                Config {
                    archive_offset: ArchiveOffset::Known(0),
                },
            )
        } else {
            (Joined::new(multi, Vec::new()), Config::default())
        };
        let Some((eocd, dir)) = zipcd::read_directory(&mut joined)? else {
            return Err(ArcError::Corrupt(
                "the zip directory at the end of the file is missing (Repair can try to rescue the files)".into(),
            ));
        };
        let mut archive = zip::ZipArchive::with_config(config, joined).map_err(map_zip_err)?;

        let mut info = ArchiveInfo {
            path: path.to_path_buf(),
            format: Some(Format::Zip),
            volumes: d.volumes.clone(),
            archive_size: super::volumes_size(&d.volumes),
            ..Default::default()
        };
        let legacy: Vec<&[u8]> = dir
            .iter()
            .filter(|e| !e.is_utf8() && e.unicode_path().is_none())
            .map(|e| e.name.as_slice())
            .collect();
        let cp = opts.codepage.unwrap_or_else(|| codepage::detect(legacy.iter().copied()));
        if legacy.iter().any(|n| !n.is_ascii()) {
            info.codepage = Some(cp);
        }
        info.comment = decode_name(&eocd.comment, false, cp);

        let mut index = Vec::with_capacity(dir.len());
        for (i, cd) in dir.iter().enumerate() {
            info.entries.push(entry_of(i, cd, cp));
            index.push(archive.index_for_name_raw(&cd.name));
        }
        if archive.len() < dir.len() {
            info.warnings.push(
                "Some names appear more than once; only the last copy of each can be extracted."
                    .into(),
            );
        }
        if dir.iter().any(|e| e.flags & 0x40 != 0) {
            info.warnings
                .push("Some items use a strong-encryption method that ArchiveForge cannot read.".into());
        }
        info.overlapping = archive.has_overlapping_files().unwrap_or(false);
        let mut order: Vec<usize> = (0..dir.len()).collect();
        order.sort_by_key(|i| dir[*i].local_offset);
        Ok(ZipReader {
            info,
            archive,
            index,
            order,
        })
    }
}

fn decode_name(raw: &[u8], utf8: bool, cp: u32) -> String {
    if utf8 {
        return String::from_utf8_lossy(raw).into_owned();
    }
    codepage::decode(raw, cp)
        .or_else(|| std::str::from_utf8(raw).ok().map(str::to_string))
        .unwrap_or_else(|| codepage::decode(raw, 437).unwrap_or_default())
}

fn entry_of(i: usize, cd: &CdEntry, cp: u32) -> Entry {
    let name = if cd.is_utf8() {
        String::from_utf8_lossy(&cd.name).into_owned()
    } else if let Some(u) = cd.unicode_path() {
        u
    } else {
        decode_name(&cd.name, false, cp)
    };
    let is_dir = cd.is_dir_name() || (cd.external_attr & 0x10 != 0 && cd.size == 0 && !cd.host_unix());
    let kind = if is_dir {
        EntryKind::Dir
    } else if cd.is_symlink() {
        EntryKind::Symlink
    } else {
        EntryKind::File
    };
    let mut e = Entry::new(i, normalize_path(&name), kind);
    let (m, c) = cd.precise_times();
    e.modified = m.or_else(|| crate::util::dos_to_unix(cd.dos_date, cd.dos_time));
    e.created = c;
    if !is_dir {
        e.size = Some(cd.size);
        e.packed = Some(cd.compressed);
        e.crc = (cd.crc != 0 || cd.size == 0).then_some(cd.crc);
    }
    e.encrypted = cd.encrypted();
    e.method = match cd.aes() {
        Some((real, bits)) => format!("{} + AES-{bits}", zipcd::method_name(real)),
        None if cd.encrypted() => format!("{} + ZipCrypto", zipcd::method_name(cd.method)),
        None => zipcd::method_name(cd.method).to_string(),
    };
    if !cd.host_unix() {
        e.attributes = cd.external_attr & 0xFFFF;
    }
    e
}

impl Reader for ZipReader {
    fn info(&self) -> &ArchiveInfo {
        &self.info
    }

    fn visit(
        &mut self,
        want: &dyn Fn(&Entry) -> bool,
        password: Option<&str>,
        _scratch: &Path,
        f: &mut Visitor<'_>,
    ) -> ArcResult<()> {
        for &i in &self.order.clone() {
            let entry = self.info.entries[i].clone();
            if !want(&entry) {
                continue;
            }
            if entry.kind != EntryKind::File {
                if f(&entry, Data::Stream(&mut std::io::empty()))? == Flow::Stop {
                    return Ok(());
                }
                continue;
            }
            let Some(idx) = self.index[i] else {
                continue;
            };
            let flow = if entry.encrypted {
                let Some(pw) = password else {
                    return Err(ArcError::NeedPassword);
                };
                let mut file = self
                    .archive
                    .by_index_decrypt(idx, pw.as_bytes())
                    .map_err(map_zip_err)?;
                f(&entry, Data::Stream(&mut file))?
            } else {
                let mut file = self.archive.by_index(idx).map_err(map_zip_err)?;
                f(&entry, Data::Stream(&mut file))?
            };
            if flow == Flow::Stop {
                return Ok(());
            }
        }
        Ok(())
    }
}
