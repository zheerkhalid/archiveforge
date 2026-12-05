//! RAR 4 and RAR 5, extraction only, through the UnRAR library (its licence
//! allows extracting; ArchiveForge never creates RAR archives).

use super::{Data, Detected, Flow, OpenOptions, Reader, Visitor};
use crate::model::{normalize_path, ArcError, ArcResult, ArchiveInfo, Entry, EntryKind, Format};
use std::io::Cursor;
use std::path::{Path, PathBuf};
use unrar::error::{Code, UnrarError};

/// Entries larger than this are written by the library to a temporary file
/// instead of memory.
const IN_MEMORY: u64 = 64 * 1024 * 1024;

pub struct RarReader {
    info: ArchiveInfo,
    first: PathBuf,
    header_password: Option<String>,
}

pub fn map_rar_err(e: UnrarError, had_password: bool) -> ArcError {
    match e.code {
        Code::MissingPassword => ArcError::NeedPassword,
        Code::BadPassword => ArcError::WrongPassword,
        Code::BadData if had_password => ArcError::WrongPassword,
        Code::BadData => ArcError::Corrupt("a checksum does not match".into()),
        Code::BadArchive => ArcError::Corrupt("this is not a valid RAR file".into()),
        Code::UnknownFormat => ArcError::Unsupported("This RAR version is not supported.".into()),
        Code::EOpen => ArcError::Other(
            "A part of the archive could not be opened (is a volume missing?).".into(),
        ),
        Code::ECreate | Code::EWrite => ArcError::Other("A file could not be written.".into()),
        Code::ERead | Code::EClose => ArcError::Corrupt("the archive could not be read".into()),
        Code::NoMemory => ArcError::Other("Not enough memory.".into()),
        Code::EReference => ArcError::Other(
            "This item refers to another one that must be extracted with it.".into(),
        ),
        _ => ArcError::Corrupt(format!("{e}")),
    }
}

fn dos_time(t: u32) -> Option<i64> {
    crate::util::dos_to_unix((t >> 16) as u16, (t & 0xFFFF) as u16)
}

fn method_name(m: u32) -> &'static str {
    match m {
        0x30 => "Store",
        0x31 => "Fastest",
        0x32 => "Fast",
        0x33 => "Normal",
        0x34 => "Good",
        0x35 => "Best",
        _ => "RAR",
    }
}

fn is_link_attr(attr: u32) -> bool {
    attr & 0x400 != 0 || attr & 0xF000 == 0xA000
}

impl RarReader {
    pub fn open(path: &Path, d: &Detected, opts: &OpenOptions) -> ArcResult<RarReader> {
        let first = d.volumes.first().cloned().unwrap_or_else(|| path.to_path_buf());
        let had = opts.password.is_some();
        let pw = opts.password.clone().unwrap_or_default();
        let archive = if had {
            unrar::Archive::with_password(&first, pw.as_bytes())
        } else {
            unrar::Archive::new(&first)
        };
        let list = archive.open_for_listing().map_err(|e| map_rar_err(e, had))?;
        let mut info = ArchiveInfo {
            path: path.to_path_buf(),
            format: Some(Format::Rar),
            volumes: d.volumes.clone(),
            archive_size: super::volumes_size(&d.volumes),
            solid: list.is_solid(),
            encrypted_names: list.has_encrypted_headers(),
            ..Default::default()
        };
        if list.has_recovery_record() {
            info.warnings.push("This archive carries a recovery record.".into());
        }
        for h in list {
            let h = h.map_err(|e| map_rar_err(e, had))?;
            let id = info.entries.len();
            let name = h.filename.to_string_lossy().into_owned();
            let kind = if h.is_directory() {
                EntryKind::Dir
            } else if is_link_attr(h.file_attr) {
                EntryKind::Symlink
            } else {
                EntryKind::File
            };
            let mut e = Entry::new(id, normalize_path(&name), kind);
            if kind == EntryKind::File {
                e.size = Some(h.unpacked_size);
                e.crc = Some(h.file_crc);
            }
            e.modified = dos_time(h.file_time);
            e.encrypted = h.is_encrypted() || info.encrypted_names;
            e.method = method_name(h.method).to_string();
            if h.file_attr < 0x10000 && h.file_attr & 0x8000 == 0 {
                e.attributes = h.file_attr;
            }
            info.entries.push(e);
        }
        Ok(RarReader {
            info,
            first,
            header_password: opts.password.clone(),
        })
    }
}

impl Reader for RarReader {
    fn info(&self) -> &ArchiveInfo {
        &self.info
    }

    fn visit(
        &mut self,
        want: &dyn Fn(&Entry) -> bool,
        password: Option<&str>,
        scratch: &Path,
        f: &mut Visitor<'_>,
    ) -> ArcResult<()> {
        let pw = password.or(self.header_password.as_deref()).map(str::to_string);
        let had = pw.is_some();
        let wanted: Vec<bool> = self.info.entries.iter().map(want).collect();
        let Some(last) = wanted.iter().rposition(|w| *w) else {
            return Ok(());
        };
        if !had
            && self
                .info
                .entries
                .iter()
                .zip(&wanted)
                .any(|(e, w)| *w && e.encrypted)
        {
            return Err(ArcError::NeedPassword);
        }
        let pw_bytes = pw.clone().unwrap_or_default();
        let archive = if had {
            unrar::Archive::with_password(&self.first, pw_bytes.as_bytes())
        } else {
            unrar::Archive::new(&self.first)
        };
        let mut cur = archive.open_for_processing().map_err(|e| map_rar_err(e, had))?;
        let mut i = 0usize;
        loop {
            let Some(at) = cur.read_header().map_err(|e| map_rar_err(e, had))? else {
                break;
            };
            let id = i;
            i += 1;
            if id >= self.info.entries.len() {
                break;
            }
            let entry = self.info.entries[id].clone();
            if !wanted[id] || entry.kind == EntryKind::Symlink {
                if wanted[id] {
                    f(&entry, Data::Stream(&mut std::io::empty()))?;
                }
                cur = at.skip().map_err(|e| map_rar_err(e, had))?;
                continue;
            }
            if entry.kind == EntryKind::Dir {
                let flow = f(&entry, Data::Stream(&mut std::io::empty()))?;
                cur = at.skip().map_err(|e| map_rar_err(e, had))?;
                if flow == Flow::Stop || id >= last {
                    break;
                }
                continue;
            }
            let flow;
            if entry.size.unwrap_or(0) <= IN_MEMORY {
                let (data, next) = at.read().map_err(|e| map_rar_err(e, had))?;
                cur = next;
                flow = f(&entry, Data::Stream(&mut Cursor::new(data)))?;
            } else {
                let tmp = scratch.join(format!("rar-{}-{id}.part", std::process::id()));
                let _ = std::fs::remove_file(&tmp);
                cur = at.extract_to(&tmp).map_err(|e| map_rar_err(e, had))?;
                if crate::safety::is_link(&tmp) {
                    let _ = std::fs::remove_file(&tmp);
                    return Err(ArcError::Unsafe(format!(
                        "\"{}\" turned out to be a link",
                        entry.path
                    )));
                }
                flow = f(&entry, Data::File(tmp.clone()))?;
                let _ = std::fs::remove_file(&tmp);
            }
            if flow == Flow::Stop || id >= last {
                break;
            }
        }
        Ok(())
    }
}
