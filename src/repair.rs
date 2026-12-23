//! Rescuing what can be read from a damaged zip.
//!
//! The central directory at the end of a zip is what normally lists its
//! files; when it is missing (a cut-off download) or damaged, the files are
//! still there, each behind its own local header. This scans the whole file
//! for local headers, decompresses each entry, keeps the ones whose checksum
//! is right and writes them into a new, healthy zip next to the original.
//! The original is never changed.

use crate::codepage;
use crate::formats::zipcd::{self, LocalHeader, SIG_DESCRIPTOR, SIG_LOCAL};
use crate::model::{ArcError, ArcResult, Control};
use std::fs::{self, File};
use std::io::{self, BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

#[derive(Clone, Debug, Default)]
pub struct RepairReport {
    pub output: PathBuf,
    pub recovered: Vec<String>,
    /// (name, why it could not be rescued)
    pub lost: Vec<(String, String)>,
}

/// Counts bytes read through it.
struct Counting<R> {
    inner: R,
    n: u64,
}

impl<R: Read> Read for Counting<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let k = self.inner.read(buf)?;
        self.n += k as u64;
        Ok(k)
    }
}

/// Finds every local header signature (positions).
fn scan(file: &mut File, ctl: &Control) -> io::Result<Vec<u64>> {
    let len = file.seek(SeekFrom::End(0))?;
    file.seek(SeekFrom::Start(0))?;
    ctl.set_total(len * 2);
    let mut r = BufReader::with_capacity(1 << 20, &mut *file);
    let sig = SIG_LOCAL.to_le_bytes();
    let mut out = Vec::new();
    let mut buf = vec![0u8; 1 << 20];
    let mut carry: Vec<u8> = Vec::new();
    let mut base = 0u64;
    loop {
        ctl.check()?;
        let k = r.read(&mut buf)?;
        if k == 0 {
            break;
        }
        let mut chunk = std::mem::take(&mut carry);
        let start = base - chunk.len() as u64;
        chunk.extend_from_slice(&buf[..k]);
        for (i, w) in chunk.windows(4).enumerate() {
            if w == sig {
                let at = start + i as u64;
                if out.last() != Some(&at) {
                    out.push(at);
                }
            }
        }
        carry = chunk[chunk.len().saturating_sub(3)..].to_vec();
        base += k as u64;
        ctl.add_done(k as u64);
    }
    Ok(out)
}

fn read_local(file: &mut File, at: u64) -> Option<LocalHeader> {
    file.seek(SeekFrom::Start(at)).ok()?;
    let mut b = vec![0u8; 30 + 65535 * 2];
    let mut got = 0;
    while got < 30 {
        let k = file.read(&mut b[got..]).ok()?;
        if k == 0 {
            return None;
        }
        got += k;
    }
    let need = 30 + u16::from_le_bytes([b[26], b[27]]) as usize + u16::from_le_bytes([b[28], b[29]]) as usize;
    while got < need {
        let k = file.read(&mut b[got..need]).ok()?;
        if k == 0 {
            return None;
        }
        got += k;
    }
    zipcd::parse_local(&b[..need], at)
}

/// Decompresses one entry into `out`; returns (compressed length, crc, size).
fn decode_entry(file: &mut File, h: &LocalHeader, out: &mut dyn Write, ctl: &Control) -> Result<(u64, u32, u64), String> {
    file.seek(SeekFrom::Start(h.data_at)).map_err(|e| e.to_string())?;
    let file_len = file.metadata().map(|m| m.len()).unwrap_or(0);
    let known = !h.has_descriptor() || h.compressed > 0;
    let limit = if known {
        h.compressed
    } else {
        // The compressed data itself says where it ends.
        file_len.saturating_sub(h.data_at)
    };
    if h.data_at.saturating_add(limit) > file_len {
        return Err("its data is cut off".into());
    }
    let src = Counting {
        inner: BufReader::new((&mut *file).take(limit)),
        n: 0,
    };
    let mut crc = crc32fast::Hasher::new();
    let mut size = 0u64;
    let declared = if h.has_descriptor() { u64::MAX } else { h.size };
    let mut sink = |buf: &[u8]| -> io::Result<()> {
        crc.update(buf);
        size += buf.len() as u64;
        if size > declared {
            return Err(io::Error::other("it is larger than the archive says"));
        }
        out.write_all(buf)
    };
    let used = match h.method {
        0 => {
            if !known {
                return Err("stored without a size; cannot tell where it ends".into());
            }
            let mut s = src;
            let mut buf = vec![0u8; 256 * 1024];
            loop {
                ctl.check().map_err(|e| e.to_string())?;
                let k = s.read(&mut buf).map_err(|e| e.to_string())?;
                if k == 0 {
                    break;
                }
                sink(&buf[..k]).map_err(|e| e.to_string())?;
            }
            s.n
        }
        8 => {
            let mut d = flate2::read::DeflateDecoder::new(src);
            let mut buf = vec![0u8; 256 * 1024];
            loop {
                ctl.check().map_err(|e| e.to_string())?;
                let k = d.read(&mut buf).map_err(|_| "its compressed data is damaged".to_string())?;
                if k == 0 {
                    break;
                }
                sink(&buf[..k]).map_err(|e| e.to_string())?;
            }
            // The decoder may have read ahead; the stream's own end is what counts.
            d.total_in()
        }
        m => return Err(format!("its compression ({}) cannot be rescued", zipcd::method_name(m))),
    };
    let got = crc.finalize();
    Ok((used, got, size))
}

/// The CRC an entry should have: from its header, or from the data
/// descriptor after the data.
fn expected_crc(file: &mut File, h: &LocalHeader, data_end: u64) -> Option<u32> {
    if !h.has_descriptor() || h.crc != 0 {
        return Some(h.crc);
    }
    file.seek(SeekFrom::Start(data_end)).ok()?;
    let mut b = [0u8; 8];
    file.read_exact(&mut b).ok()?;
    if u32::from_le_bytes(b[..4].try_into().ok()?) == SIG_DESCRIPTOR {
        Some(u32::from_le_bytes(b[4..8].try_into().ok()?))
    } else {
        Some(u32::from_le_bytes(b[..4].try_into().ok()?))
    }
}

/// The default name for the rescued copy.
pub fn output_for(src: &Path) -> PathBuf {
    let dir = src.parent().map(Path::to_path_buf).unwrap_or_default();
    let stem = crate::extract::archive_stem(src);
    crate::util::unique_path(&dir.join(format!("{stem} (repaired).zip")), |p| p.exists())
}

pub fn repair_zip(src: &Path, output: &Path, ctl: &Control) -> ArcResult<RepairReport> {
    let mut file = File::open(src)?;
    let starts = scan(&mut file, ctl)?;
    if starts.is_empty() {
        return Err(ArcError::Corrupt("no zip entries were found in the file".into()));
    }
    let headers: Vec<LocalHeader> = starts.iter().filter_map(|at| read_local(&mut file, *at)).collect();
    let names: Vec<&[u8]> = headers.iter().filter(|h| h.flags & (1 << 11) == 0).map(|h| h.name.as_slice()).collect();
    let cp = codepage::detect(names);
    let tmp = crate::create::temp_name(output);
    let mut report = RepairReport {
        output: output.to_path_buf(),
        ..Default::default()
    };
    let scratch = crate::sys::work_dir("repair");
    let result = (|| -> ArcResult<()> {
        let mut zw = zip::ZipWriter::new(io::BufWriter::new(File::create(&tmp)?));
        fs::create_dir_all(&scratch)?;
        let mut seen = std::collections::HashSet::new();
        // Up to here the file belongs to entries already rescued: headers in
        // between are those of a zip packed inside this one.
        let mut covered = 0u64;
        for h in &headers {
            ctl.check()?;
            if h.at < covered {
                continue;
            }
            let name = if h.flags & (1 << 11) != 0 {
                String::from_utf8_lossy(&h.name).into_owned()
            } else {
                codepage::decode(&h.name, cp).unwrap_or_else(|| String::from_utf8_lossy(&h.name).into_owned())
            };
            let name = name.replace('\\', "/");
            ctl.set_current(&name);
            if h.flags & 1 != 0 {
                report.lost.push((name, "it is encrypted".into()));
                continue;
            }
            if name.ends_with('/') {
                if seen.insert(name.clone()) {
                    let _ = zw.add_directory(name.clone(), zip::write::SimpleFileOptions::default());
                }
                continue;
            }
            let part = scratch.join("entry.bin");
            let mut out = io::BufWriter::new(File::create(&part)?);
            let decoded = decode_entry(&mut file, h, &mut out, ctl);
            drop(out);
            match decoded {
                Ok((used, crc, size)) => {
                    let expect = expected_crc(&mut file, h, h.data_at + used);
                    if expect != Some(crc) {
                        report.lost.push((name, "its checksum does not match".into()));
                        continue;
                    }
                    if !h.has_descriptor() && h.size != size {
                        report.lost.push((name, "its size does not match".into()));
                        continue;
                    }
                    covered = h.data_at + used;
                    let mut unique = name.clone();
                    let mut n = 2;
                    while !seen.insert(unique.clone()) {
                        let (stem, ext) = crate::util::split_ext(&name);
                        unique = format!("{stem} ({n}){ext}");
                        n += 1;
                    }
                    let mut o = zip::write::SimpleFileOptions::default()
                        .compression_method(zip::CompressionMethod::Deflated)
                        .large_file(size >= 0xFFFF_0000);
                    if let Some(t) = crate::util::dos_to_unix(h.dos_date, h.dos_time) {
                        let _ = t;
                        if let Ok(dt) = zip::DateTime::try_from((h.dos_date, h.dos_time)) {
                            o = o.last_modified_time(dt);
                        }
                    }
                    zw.start_file(unique.as_str(), o).map_err(crate::formats::zipfmt::map_zip_err)?;
                    io::copy(&mut File::open(&part)?, &mut zw)?;
                    report.recovered.push(unique);
                }
                Err(why) => report.lost.push((name, why)),
            }
            ctl.add_done(h.compressed);
        }
        let mut w = zw.finish().map_err(crate::formats::zipfmt::map_zip_err)?;
        w.flush()?;
        Ok(())
    })();
    let _ = fs::remove_dir_all(&scratch);
    match result {
        Ok(()) if report.recovered.is_empty() => {
            let _ = fs::remove_file(&tmp);
            Err(ArcError::Corrupt("no file could be rescued".into()))
        }
        Ok(()) => {
            crate::create::replace_file(&tmp, output)?;
            Ok(report)
        }
        Err(e) => {
            let _ = fs::remove_file(&tmp);
            Err(e)
        }
    }
}
