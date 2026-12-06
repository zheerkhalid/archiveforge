//! 7z through `sevenz-rust2` (pure Rust): LZMA, LZMA2, PPMd, BZip2, Deflate,
//! BCJ/BCJ2 and other filters, AES-256, solid blocks and encrypted names.

use super::{Data, Detected, Flow, OpenOptions, Reader, Visitor};
use crate::model::{normalize_path, ArcError, ArcResult, ArchiveInfo, Entry, EntryKind, Format};
use crate::multivol::{Joined, MultiFile};
use sevenz_rust2::{Archive, ArchiveReader, EntryDecision, Password};
use std::collections::HashMap;
use std::path::{Path, PathBuf};

pub struct SevenZReader {
    info: ArchiveInfo,
    volumes: Vec<PathBuf>,
    offset: u64,
    /// The header password the archive was opened with.
    header_password: Option<String>,
    /// Ids by name, in order (names may repeat).
    by_name: HashMap<String, Vec<usize>>,
    /// The block each entry belongs to.
    block_of: Vec<Option<usize>>,
}

pub fn map_7z_err(e: sevenz_rust2::Error, had_password: bool) -> ArcError {
    use sevenz_rust2::Error as E;
    match e {
        E::PasswordRequired => ArcError::NeedPassword,
        E::MaybeBadPassword(_) => ArcError::WrongPassword,
        E::ChecksumVerificationFailed if had_password => ArcError::WrongPassword,
        E::ChecksumVerificationFailed => ArcError::Corrupt("a checksum does not match".into()),
        E::NextHeaderCrcMismatch => ArcError::Corrupt("the header checksum does not match".into()),
        E::BadSignature(_) => ArcError::Corrupt("this is not a valid 7z file".into()),
        E::UnsupportedCompressionMethod(m) => {
            ArcError::Unsupported(format!("This 7z uses a compression method ArchiveForge cannot read ({m})."))
        }
        E::Io(io, _) | E::FileOpen(io, _) => {
            let a = ArcError::from(io);
            if had_password && matches!(a, ArcError::Io(_)) {
                ArcError::WrongPassword
            } else {
                a
            }
        }
        E::MaxMemLimited { .. } => ArcError::Unsafe("decoding would need more memory than allowed".into()),
        other => {
            if had_password {
                ArcError::WrongPassword
            } else {
                ArcError::Corrupt(other.to_string())
            }
        }
    }
}

/// The most memory one 7z decoder (dictionary, PPMd model) or the header
/// may take, in KiB. 7-Zip's largest dictionary is 1.5 GB; without a cap a
/// few bytes of header could ask for 4 GB of PPMd model, or a header that
/// expands to many gigabytes.
pub const MEM_LIMIT_KB: usize = 1600 * 1024;

fn source(volumes: &[PathBuf], offset: u64) -> ArcResult<Joined> {
    Ok(Joined::with_offset(MultiFile::open(volumes)?, offset))
}

fn nt_unix(t: sevenz_rust2::NtTime) -> Option<i64> {
    let st: std::time::SystemTime = t.into();
    Some(crate::util::unix_of(st))
}

fn method_name(id: &[u8]) -> &'static str {
    use sevenz_rust2::EncoderMethod as M;
    match id {
        x if x == M::ID_COPY => "Copy",
        x if x == M::ID_LZMA => "LZMA",
        x if x == M::ID_LZMA2 => "LZMA2",
        x if x == M::ID_PPMD => "PPMd",
        x if x == M::ID_BCJ_X86 => "BCJ",
        x if x == M::ID_BCJ2 => "BCJ2",
        x if x == M::ID_DELTA => "Delta",
        [0x06, 0xF1, 0x07, 0x01] => "AES-256",
        [0x04, 0x01, 0x08] => "Deflate",
        [0x04, 0x01, 0x09] => "Deflate64",
        [0x04, 0x02, 0x02] => "BZip2",
        [0x04, 0xF7, 0x11, 0x01] => "Zstandard",
        [0x04, 0xF7, 0x11, 0x02] => "Brotli",
        [0x04, 0xF7, 0x11, 0x04] => "LZ4",
        _ => "Filter",
    }
}

impl SevenZReader {
    pub fn open(path: &Path, d: &Detected, opts: &OpenOptions) -> ArcResult<SevenZReader> {
        let had = opts.password.is_some();
        let pw = opts
            .password
            .as_deref()
            .map(Password::new)
            .unwrap_or_else(Password::empty);
        let mut src = source(&d.volumes, d.offset)?;
        let archive = Archive::read_with_memory_limit(&mut src, &pw, MEM_LIMIT_KB).map_err(|e| map_7z_err(e, had))?;

        let mut info = ArchiveInfo {
            path: path.to_path_buf(),
            format: Some(Format::SevenZ),
            volumes: d.volumes.clone(),
            archive_size: super::volumes_size(&d.volumes),
            solid: archive.is_solid,
            prefix_bytes: d.offset,
            ..Default::default()
        };
        // The names were only readable with the password.
        info.encrypted_names = had && Archive::read_with_memory_limit(&mut source(&d.volumes, d.offset)?, &Password::empty(), MEM_LIMIT_KB).is_err();

        let pack = archive.pack_sizes().to_vec();
        let blocks = archive.blocks.len();
        let mut files_in_block = vec![0usize; blocks];
        let block_of: Vec<Option<usize>> = archive.stream_map.file_block_index.clone();
        for b in block_of.iter().flatten() {
            if *b < blocks {
                files_in_block[*b] += 1;
            }
        }
        let mut by_name: HashMap<String, Vec<usize>> = HashMap::new();
        for (i, f) in archive.files.iter().enumerate() {
            let attr = f.windows_attributes;
            let unix = attr >> 16;
            let link = (f.has_windows_attributes && attr & 0x400 != 0)
                || (attr & 0x8000 != 0 && unix & 0o170000 == 0o120000);
            let kind = if f.is_directory {
                EntryKind::Dir
            } else if link {
                EntryKind::Symlink
            } else {
                EntryKind::File
            };
            let mut e = Entry::new(i, normalize_path(&f.name), kind);
            if !f.is_directory {
                e.size = Some(f.size);
                e.crc = f.has_crc.then_some(f.crc as u32);
            }
            if f.has_last_modified_date {
                e.modified = nt_unix(f.last_modified_date);
            }
            if f.has_creation_date {
                e.created = nt_unix(f.creation_date);
            }
            if f.has_windows_attributes {
                e.attributes = attr & 0xFFFF;
            }
            e.encrypted = archive.is_file_encrypted(i);
            if let Some(Some(b)) = block_of.get(i) {
                if let Some(block) = archive.blocks.get(*b) {
                    let names: Vec<&str> = block
                        .coders
                        .iter()
                        .rev()
                        .map(|c| method_name(c.encoder_method_id()))
                        .collect();
                    e.method = names.join(" + ");
                }
                if files_in_block[*b] == 1 && pack.len() == blocks {
                    e.packed = pack.get(*b).copied();
                }
            } else if !f.is_directory {
                e.packed = Some(0);
            }
            by_name.entry(f.name.clone()).or_default().push(i);
            info.entries.push(e);
        }
        if !info.solid && info.entries.iter().all(|e| e.is_dir() || e.packed.is_some()) {
            // Fine-grained sizes are known.
        } else if info.solid {
            info.warnings.push(
                "This is a solid archive: items are compressed together, so extracting one item means decoding the ones before it."
                    .into(),
            );
        }
        Ok(SevenZReader {
            info,
            volumes: d.volumes.clone(),
            offset: d.offset,
            header_password: opts.password.clone(),
            by_name,
            block_of,
        })
    }
}

impl Reader for SevenZReader {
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
        let pw_text = password.or(self.header_password.as_deref());
        let had = pw_text.is_some();
        let pw = pw_text.map(Password::new).unwrap_or_else(Password::empty);
        let wanted: Vec<bool> = self.info.entries.iter().map(want).collect();
        if !wanted.iter().any(|w| *w) {
            return Ok(());
        }
        if self
            .info
            .entries
            .iter()
            .zip(&wanted)
            .any(|(e, w)| *w && e.encrypted)
            && !had
        {
            return Err(ArcError::NeedPassword);
        }
        // The last wanted entry of each block: after it, the block is skipped.
        let mut last_wanted: HashMap<usize, usize> = HashMap::new();
        for (i, w) in wanted.iter().enumerate() {
            if *w {
                if let Some(Some(b)) = self.block_of.get(i) {
                    last_wanted.insert(*b, i);
                }
            }
        }
        let mut reader = ArchiveReader::new_with_memory_limit(source(&self.volumes, self.offset)?, pw, MEM_LIMIT_KB)
            .map_err(|e| map_7z_err(e, had))?;
        let threads = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(2) as u32;
        reader.set_thread_count(threads.clamp(1, 8));
        let mut seen: HashMap<String, usize> = HashMap::new();
        let mut failure: Option<ArcError> = None;
        let mut stopped = false;
        let entries = &self.info.entries;
        let by_name = &self.by_name;
        let block_of = &self.block_of;
        let result = reader.for_each_entries_with_decision(|ae, r| {
            let n = seen.entry(ae.name.clone()).or_insert(0);
            let id = by_name.get(&ae.name).and_then(|v| v.get(*n)).copied();
            *n += 1;
            let Some(id) = id else {
                return Ok(EntryDecision::Continue);
            };
            let block = block_of.get(id).copied().flatten();
            if !wanted[id] {
                let more = block
                    .and_then(|b| last_wanted.get(&b))
                    .map(|last| *last > id)
                    .unwrap_or(false);
                return Ok(if block.is_some() && !more {
                    EntryDecision::SkipBlock
                } else {
                    EntryDecision::Continue
                });
            }
            let entry = &entries[id];
            match f(entry, Data::Stream(r)) {
                // Continue (not SkipBlock) so the entry's checksum is verified.
                Ok(Flow::Continue) => Ok(EntryDecision::Continue),
                Ok(Flow::Stop) => {
                    stopped = true;
                    Ok(EntryDecision::Stop)
                }
                Err(e) => {
                    failure = Some(e);
                    Ok(EntryDecision::Stop)
                }
            }
        });
        if let Some(e) = failure {
            return Err(e);
        }
        let _ = stopped;
        result.map_err(|e| map_7z_err(e, had))
    }
}
