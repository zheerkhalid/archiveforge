//! Windows cabinet files (`.cab`): MSZIP, LZX and uncompressed folders.

use super::{Data, Detected, Flow, Reader, Visitor};
use crate::model::{normalize_path, ArcError, ArcResult, ArchiveInfo, Entry, EntryKind, Format};
use crate::multivol::MultiFile;
use std::path::{Path, PathBuf};

pub struct CabReader {
    info: ArchiveInfo,
    volumes: Vec<PathBuf>,
    /// The name as the cab crate knows it, per entry.
    names: Vec<String>,
}

fn cab_err(e: std::io::Error) -> ArcError {
    match ArcError::from(e) {
        ArcError::Io(e) if e.kind() == std::io::ErrorKind::InvalidData => ArcError::Corrupt(e.to_string()),
        other => other,
    }
}

impl CabReader {
    pub fn open(path: &Path, d: &Detected) -> ArcResult<CabReader> {
        let cab = cab::Cabinet::new(MultiFile::open(&d.volumes)?).map_err(cab_err)?;
        let mut info = ArchiveInfo {
            path: path.to_path_buf(),
            format: Some(Format::Cab),
            volumes: d.volumes.clone(),
            archive_size: super::volumes_size(&d.volumes),
            ..Default::default()
        };
        let mut names = Vec::new();
        for folder in cab.folder_entries() {
            let method = match folder.compression_type() {
                cab::CompressionType::None => "Store".to_string(),
                cab::CompressionType::MsZip => "MSZIP".to_string(),
                cab::CompressionType::Quantum(..) => "Quantum".to_string(),
                cab::CompressionType::Lzx(w) => format!("LZX {w:?}"),
            };
            for file in folder.file_entries() {
                let id = names.len();
                let mut e = Entry::new(id, normalize_path(file.name()), EntryKind::File);
                e.size = Some(file.uncompressed_size() as u64);
                e.method = method.clone();
                e.modified = file.datetime().map(|dt| {
                    let d = dt.date();
                    let t = dt.time();
                    crate::util::days_from_civil(d.year() as i64, d.month() as u32, d.day() as u32) * 86400
                        + t.hour() as i64 * 3600
                        + t.minute() as i64 * 60
                        + t.second() as i64
                        - crate::util::local_offset()
                });
                let mut attr = 0;
                if file.is_read_only() {
                    attr |= 1;
                }
                if file.is_hidden() {
                    attr |= 2;
                }
                e.attributes = attr;
                names.push(file.name().to_string());
                info.entries.push(e);
            }
        }
        info.solid = true;
        Ok(CabReader {
            info,
            volumes: d.volumes.clone(),
            names,
        })
    }
}

impl Reader for CabReader {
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
        let mut cab = cab::Cabinet::new(MultiFile::open(&self.volumes)?).map_err(cab_err)?;
        for i in 0..self.info.entries.len() {
            let entry = self.info.entries[i].clone();
            if !want(&entry) {
                continue;
            }
            let flow = match cab.read_file(&self.names[i]) {
                Ok(mut r) => f(&entry, Data::Stream(&mut r))?,
                Err(e) => f(&entry, Data::Failed(cab_err(e)))?,
            };
            if flow == Flow::Stop {
                break;
            }
        }
        Ok(())
    }
}
