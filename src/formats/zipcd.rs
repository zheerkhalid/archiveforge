//! A small reader for the zip central directory: raw names and extra fields
//! (which the decoding of legacy names needs), the joining of spanned zips
//! (`.z01` … `.zip`), and the local-header scan used to salvage damaged zips.

use std::io::{Read, Seek, SeekFrom};

pub const SIG_LOCAL: u32 = 0x0403_4b50;
pub const SIG_CENTRAL: u32 = 0x0201_4b50;
pub const SIG_EOCD: u32 = 0x0605_4b50;
pub const SIG_EOCD64: u32 = 0x0606_4b50;
pub const SIG_LOCATOR64: u32 = 0x0706_4b50;
pub const SIG_DESCRIPTOR: u32 = 0x0807_4b50;

fn u16_at(b: &[u8], i: usize) -> u16 {
    u16::from_le_bytes([b[i], b[i + 1]])
}
fn u32_at(b: &[u8], i: usize) -> u32 {
    u32::from_le_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]])
}
fn u64_at(b: &[u8], i: usize) -> u64 {
    u64::from_le_bytes(b[i..i + 8].try_into().unwrap())
}

#[derive(Clone, Debug, Default)]
pub struct CdEntry {
    pub made_by: u16,
    pub flags: u16,
    pub method: u16,
    pub dos_time: u16,
    pub dos_date: u16,
    pub crc: u32,
    pub compressed: u64,
    pub size: u64,
    pub disk: u32,
    pub local_offset: u64,
    pub internal_attr: u16,
    pub external_attr: u32,
    pub name: Vec<u8>,
    pub extra: Vec<u8>,
    pub comment: Vec<u8>,
}

impl CdEntry {
    pub fn is_utf8(&self) -> bool {
        self.flags & (1 << 11) != 0
    }

    pub fn encrypted(&self) -> bool {
        self.flags & 1 != 0
    }

    /// Extra fields as (id, data).
    pub fn extras(&self) -> Vec<(u16, &[u8])> {
        parse_extras(&self.extra)
    }

    /// The UTF-8 name from an Info-ZIP Unicode Path field (0x7075), if it
    /// belongs to this name (its CRC matches the stored name).
    pub fn unicode_path(&self) -> Option<String> {
        for (id, d) in self.extras() {
            if id == 0x7075 && d.len() > 5 && d[0] == 1 {
                let crc = u32_at(d, 1);
                if crc == crc32fast::hash(&self.name) {
                    return String::from_utf8(d[5..].to_vec()).ok();
                }
            }
        }
        None
    }

    /// (modified, created) in seconds since 1970 from the NTFS (0x000A) or
    /// extended timestamp (0x5455) fields.
    pub fn precise_times(&self) -> (Option<i64>, Option<i64>) {
        for (id, d) in self.extras() {
            if id == 0x000A && d.len() >= 32 {
                // reserved(4), then tags.
                let mut i = 4;
                while i + 4 <= d.len() {
                    let tag = u16_at(d, i);
                    let size = u16_at(d, i + 2) as usize;
                    if tag == 1 && size >= 24 && i + 4 + 24 <= d.len() {
                        let m = crate::util::filetime_to_unix(u64_at(d, i + 4));
                        let c = crate::util::filetime_to_unix(u64_at(d, i + 20));
                        return (m, c);
                    }
                    i += 4 + size;
                }
            }
        }
        for (id, d) in self.extras() {
            if id == 0x5455 && d.len() >= 5 && d[0] & 1 != 0 {
                return (Some(u32_at(d, 1) as i32 as i64), None);
            }
        }
        (None, None)
    }

    /// The real compression method and AES key size when the AES field
    /// (0x9901) is present.
    pub fn aes(&self) -> Option<(u16, u16)> {
        for (id, d) in self.extras() {
            if id == 0x9901 && d.len() >= 7 {
                let bits = match d[4] {
                    1 => 128,
                    2 => 192,
                    _ => 256,
                };
                return Some((u16_at(d, 5), bits));
            }
        }
        None
    }

    pub fn host_unix(&self) -> bool {
        self.made_by >> 8 == 3
    }

    pub fn is_symlink(&self) -> bool {
        let unix = self.external_attr >> 16;
        (self.host_unix() && unix & 0o170000 == 0o120000) || (!self.host_unix() && self.external_attr & 0x400 != 0)
    }

    pub fn is_dir_name(&self) -> bool {
        self.name.ends_with(b"/") || self.name.ends_with(b"\\")
    }
}

pub fn parse_extras(extra: &[u8]) -> Vec<(u16, &[u8])> {
    let mut out = Vec::new();
    let mut i = 0;
    while i + 4 <= extra.len() {
        let id = u16_at(extra, i);
        let len = u16_at(extra, i + 2) as usize;
        if i + 4 + len > extra.len() {
            break;
        }
        out.push((id, &extra[i + 4..i + 4 + len]));
        i += 4 + len;
    }
    out
}

pub fn method_name(m: u16) -> &'static str {
    match m {
        0 => "Store",
        1 => "Shrink",
        2..=5 => "Reduce",
        6 => "Implode",
        8 => "Deflate",
        9 => "Deflate64",
        12 => "BZip2",
        14 => "LZMA",
        93 => "Zstandard",
        95 => "XZ",
        98 => "PPMd",
        99 => "AES",
        _ => "Unknown",
    }
}

/// The end of the central directory.
#[derive(Clone, Debug, Default)]
pub struct Eocd {
    /// Position of the EOCD record in the stream.
    pub at: u64,
    pub this_disk: u32,
    pub cd_disk: u32,
    pub entries: u64,
    pub cd_size: u64,
    pub cd_offset: u64,
    pub comment: Vec<u8>,
    pub zip64: bool,
    /// Where the zip64 record really is (its stated place is wrong when the
    /// zip sits behind a self-extractor).
    pub zip64_at: Option<u64>,
}

/// Finds the end-of-central-directory record (searching the last 64 KB).
pub fn find_eocd<R: Read + Seek>(r: &mut R) -> std::io::Result<Option<Eocd>> {
    let len = r.seek(SeekFrom::End(0))?;
    if len < 22 {
        return Ok(None);
    }
    let window = len.min(65_557 + 22);
    r.seek(SeekFrom::Start(len - window))?;
    let mut buf = vec![0u8; window as usize];
    r.read_exact(&mut buf)?;
    let base = len - window;
    let mut i = buf.len() - 22;
    loop {
        if u32_at(&buf, i) == SIG_EOCD {
            let clen = u16_at(&buf, i + 20) as usize;
            if i + 22 + clen <= buf.len() {
                let mut e = Eocd {
                    at: base + i as u64,
                    this_disk: u16_at(&buf, i + 4) as u32,
                    cd_disk: u16_at(&buf, i + 6) as u32,
                    entries: u16_at(&buf, i + 10) as u64,
                    cd_size: u32_at(&buf, i + 12) as u64,
                    cd_offset: u32_at(&buf, i + 16) as u64,
                    comment: buf[i + 22..i + 22 + clen].to_vec(),
                    zip64: false,
                    zip64_at: None,
                };
                // Zip64 locator just before.
                if i >= 20 && u32_at(&buf, i - 20) == SIG_LOCATOR64 {
                    let rec = u64_at(&buf, i - 20 + 8);
                    let rec_disk = u32_at(&buf, i - 20 + 4);
                    e.zip64 = true;
                    // The record offset is relative to its disk; for a
                    // single file that is the stream itself.
                    if rec_disk == 0 || e.this_disk == 0 {
                        let before = (base + i as u64).saturating_sub(20 + 56);
                        let found = read_eocd64(r, rec)
                            .map(|z| (rec, z))
                            .or_else(|_| read_eocd64(r, before).map(|z| (before, z)));
                        if let Ok((at, z)) = found {
                            e.zip64_at = Some(at);
                            e.this_disk = z.0;
                            e.cd_disk = z.1;
                            e.entries = z.2;
                            e.cd_size = z.3;
                            e.cd_offset = z.4;
                        }
                    } else {
                        e.cd_disk = u32::MAX; // resolved by the caller
                        let _ = rec;
                    }
                }
                return Ok(Some(e));
            }
        }
        if i == 0 {
            return Ok(None);
        }
        i -= 1;
    }
}

/// (this disk, cd disk, entries, cd size, cd offset)
pub fn read_eocd64<R: Read + Seek>(r: &mut R, at: u64) -> std::io::Result<(u32, u32, u64, u64, u64)> {
    r.seek(SeekFrom::Start(at))?;
    let mut b = [0u8; 56];
    r.read_exact(&mut b)?;
    if u32_at(&b, 0) != SIG_EOCD64 {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "no zip64 record"));
    }
    Ok((u32_at(&b, 16), u32_at(&b, 20), u64_at(&b, 32), u64_at(&b, 40), u64_at(&b, 48)))
}

/// Parses central directory bytes.
pub fn parse_central(cd: &[u8], limit: usize) -> Vec<CdEntry> {
    let mut out = Vec::new();
    let mut i = 0;
    while i + 46 <= cd.len() && out.len() < limit {
        if u32_at(cd, i) != SIG_CENTRAL {
            break;
        }
        let nlen = u16_at(cd, i + 28) as usize;
        let xlen = u16_at(cd, i + 30) as usize;
        let clen = u16_at(cd, i + 32) as usize;
        if i + 46 + nlen + xlen + clen > cd.len() {
            break;
        }
        let mut e = CdEntry {
            made_by: u16_at(cd, i + 4),
            flags: u16_at(cd, i + 8),
            method: u16_at(cd, i + 10),
            dos_time: u16_at(cd, i + 12),
            dos_date: u16_at(cd, i + 14),
            crc: u32_at(cd, i + 16),
            compressed: u32_at(cd, i + 20) as u64,
            size: u32_at(cd, i + 24) as u64,
            disk: u16_at(cd, i + 34) as u32,
            internal_attr: u16_at(cd, i + 36),
            external_attr: u32_at(cd, i + 38),
            local_offset: u32_at(cd, i + 42) as u64,
            name: cd[i + 46..i + 46 + nlen].to_vec(),
            extra: cd[i + 46 + nlen..i + 46 + nlen + xlen].to_vec(),
            comment: cd[i + 46 + nlen + xlen..i + 46 + nlen + xlen + clen].to_vec(),
        };
        apply_zip64(&mut e);
        out.push(e);
        i += 46 + nlen + xlen + clen;
    }
    out
}

fn apply_zip64(e: &mut CdEntry) {
    let extra = e.extra.clone();
    for (id, d) in parse_extras(&extra) {
        if id != 1 {
            continue;
        }
        let mut p = 0;
        let take = |p: &mut usize| -> Option<u64> {
            if *p + 8 <= d.len() {
                let v = u64_at(d, *p);
                *p += 8;
                Some(v)
            } else {
                None
            }
        };
        if e.size == 0xFFFF_FFFF {
            if let Some(v) = take(&mut p) {
                e.size = v;
            }
        }
        if e.compressed == 0xFFFF_FFFF {
            if let Some(v) = take(&mut p) {
                e.compressed = v;
            }
        }
        if e.local_offset == 0xFFFF_FFFF {
            if let Some(v) = take(&mut p) {
                e.local_offset = v;
            }
        }
        if e.disk == 0xFFFF && p + 4 <= d.len() {
            e.disk = u32_at(d, p);
        }
    }
}

/// Reads the whole central directory of a (single-stream) zip.
pub fn read_directory<R: Read + Seek>(r: &mut R) -> std::io::Result<Option<(Eocd, Vec<CdEntry>)>> {
    let Some(eocd) = find_eocd(r)? else {
        return Ok(None);
    };
    // Self-extractors and other prefixes shift every offset: the directory
    // really ends where the EOCD starts.
    let end = if eocd.zip64 { eocd.zip64_at } else { Some(eocd.at) };
    let (cd_start, shift) = match end {
        Some(end) => {
            let real = end.saturating_sub(eocd.cd_size);
            (real, real.saturating_sub(eocd.cd_offset))
        }
        None => (eocd.cd_offset, 0),
    };
    if eocd.cd_size > 512 * 1024 * 1024 {
        return Ok(None);
    }
    r.seek(SeekFrom::Start(cd_start))?;
    let mut cd = vec![0u8; eocd.cd_size as usize];
    r.read_exact(&mut cd)?;
    let mut entries = parse_central(&cd, 10_000_000);
    for e in &mut entries {
        e.local_offset = e.local_offset.saturating_add(shift);
    }
    Ok(Some((eocd, entries)))
}

/// Builds a corrected central directory for a spanned zip whose parts are
/// read one after the other: every offset becomes an offset in the joined
/// stream and every disk number 0. The result is appended (in memory) after
/// the parts. `part_starts` gives where each part begins.
pub fn join_spanned<R: Read + Seek>(r: &mut R, part_starts: &[u64]) -> std::io::Result<Vec<u8>> {
    let bad = |m: &str| std::io::Error::new(std::io::ErrorKind::InvalidData, m.to_string());
    let total = r.seek(SeekFrom::End(0))?;
    let last_start = *part_starts.last().ok_or_else(|| bad("no parts"))?;
    let eocd = find_eocd(r)?.ok_or_else(|| bad("the last part has no zip directory"))?;
    let abs = |disk: u32, off: u64| -> std::io::Result<u64> {
        part_starts
            .get(disk as usize)
            .map(|s| s + off)
            .ok_or_else(|| bad("an entry points to a part that is missing"))
    };
    let (cd_disk, cd_offset, cd_size, count) = if eocd.zip64 {
        // The locator's record offset is relative to the disk it names.
        r.seek(SeekFrom::Start(eocd.at - 20))?;
        let mut loc = [0u8; 20];
        r.read_exact(&mut loc)?;
        let rec = abs(u32_at(&loc, 4), u64_at(&loc, 8))?;
        let z = read_eocd64(r, rec)?;
        (z.1, z.4, z.3, z.2)
    } else {
        (eocd.cd_disk, eocd.cd_offset, eocd.cd_size, eocd.entries)
    };
    let _ = last_start;
    let start = abs(cd_disk, cd_offset)?;
    if start + cd_size > total || cd_size > 512 * 1024 * 1024 {
        return Err(bad("the zip directory is incomplete"));
    }
    r.seek(SeekFrom::Start(start))?;
    let mut cd = vec![0u8; cd_size as usize];
    r.read_exact(&mut cd)?;
    let entries = parse_central(&cd, count as usize + 1);

    let mut out = Vec::new();
    for e in &entries {
        let offset = abs(e.disk, e.local_offset)?;
        // Rebuild the zip64 field so it carries exactly what is needed.
        let need_size = e.size >= 0xFFFF_FFFF;
        let need_comp = e.compressed >= 0xFFFF_FFFF;
        let need_off = offset >= 0xFFFF_FFFF;
        let mut z64 = Vec::new();
        if need_size {
            z64.extend_from_slice(&e.size.to_le_bytes());
        }
        if need_comp {
            z64.extend_from_slice(&e.compressed.to_le_bytes());
        }
        if need_off {
            z64.extend_from_slice(&offset.to_le_bytes());
        }
        let mut extra = Vec::new();
        for (id, d) in e.extras() {
            if id != 1 {
                extra.extend_from_slice(&id.to_le_bytes());
                extra.extend_from_slice(&(d.len() as u16).to_le_bytes());
                extra.extend_from_slice(d);
            }
        }
        if !z64.is_empty() {
            extra.extend_from_slice(&1u16.to_le_bytes());
            extra.extend_from_slice(&(z64.len() as u16).to_le_bytes());
            extra.extend_from_slice(&z64);
        }
        out.extend_from_slice(&SIG_CENTRAL.to_le_bytes());
        out.extend_from_slice(&e.made_by.to_le_bytes());
        out.extend_from_slice(&(if z64.is_empty() { 20u16 } else { 45 }).to_le_bytes());
        out.extend_from_slice(&e.flags.to_le_bytes());
        out.extend_from_slice(&e.method.to_le_bytes());
        out.extend_from_slice(&e.dos_time.to_le_bytes());
        out.extend_from_slice(&e.dos_date.to_le_bytes());
        out.extend_from_slice(&e.crc.to_le_bytes());
        let c32 = if need_comp { 0xFFFF_FFFF } else { e.compressed as u32 };
        let s32 = if need_size { 0xFFFF_FFFF } else { e.size as u32 };
        out.extend_from_slice(&c32.to_le_bytes());
        out.extend_from_slice(&s32.to_le_bytes());
        out.extend_from_slice(&(e.name.len() as u16).to_le_bytes());
        out.extend_from_slice(&(extra.len() as u16).to_le_bytes());
        out.extend_from_slice(&(e.comment.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // disk
        out.extend_from_slice(&e.internal_attr.to_le_bytes());
        out.extend_from_slice(&e.external_attr.to_le_bytes());
        let o32 = if need_off { 0xFFFF_FFFF } else { offset as u32 };
        out.extend_from_slice(&o32.to_le_bytes());
        out.extend_from_slice(&e.name);
        out.extend_from_slice(&extra);
        out.extend_from_slice(&e.comment);
    }
    let new_cd_offset = total;
    let new_cd_size = out.len() as u64;
    let n = entries.len() as u64;
    if n >= 0xFFFF || new_cd_offset >= 0xFFFF_FFFF || new_cd_size >= 0xFFFF_FFFF {
        let rec_at = new_cd_offset + new_cd_size;
        out.extend_from_slice(&SIG_EOCD64.to_le_bytes());
        out.extend_from_slice(&44u64.to_le_bytes());
        out.extend_from_slice(&45u16.to_le_bytes());
        out.extend_from_slice(&45u16.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&n.to_le_bytes());
        out.extend_from_slice(&n.to_le_bytes());
        out.extend_from_slice(&new_cd_size.to_le_bytes());
        out.extend_from_slice(&new_cd_offset.to_le_bytes());
        out.extend_from_slice(&SIG_LOCATOR64.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&rec_at.to_le_bytes());
        out.extend_from_slice(&1u32.to_le_bytes());
    }
    out.extend_from_slice(&SIG_EOCD.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    let n16 = n.min(0xFFFF) as u16;
    out.extend_from_slice(&n16.to_le_bytes());
    out.extend_from_slice(&n16.to_le_bytes());
    out.extend_from_slice(&(new_cd_size.min(0xFFFF_FFFF) as u32).to_le_bytes());
    out.extend_from_slice(&(new_cd_offset.min(0xFFFF_FFFF) as u32).to_le_bytes());
    let comment = &eocd.comment[..eocd.comment.len().min(0xFFFF)];
    out.extend_from_slice(&(comment.len() as u16).to_le_bytes());
    out.extend_from_slice(comment);
    Ok(out)
}

/// A local file header found while scanning a damaged zip.
#[derive(Clone, Debug)]
pub struct LocalHeader {
    pub at: u64,
    pub flags: u16,
    pub method: u16,
    pub dos_time: u16,
    pub dos_date: u16,
    pub crc: u32,
    pub compressed: u64,
    pub size: u64,
    pub name: Vec<u8>,
    pub extra: Vec<u8>,
    pub data_at: u64,
}

impl LocalHeader {
    pub fn has_descriptor(&self) -> bool {
        self.flags & 8 != 0
    }
}

/// Parses a local header at the start of `b` (`at` is its stream position).
pub fn parse_local(b: &[u8], at: u64) -> Option<LocalHeader> {
    if b.len() < 30 || u32_at(b, 0) != SIG_LOCAL {
        return None;
    }
    let nlen = u16_at(b, 26) as usize;
    let xlen = u16_at(b, 28) as usize;
    if b.len() < 30 + nlen + xlen || nlen == 0 {
        return None;
    }
    let mut h = LocalHeader {
        at,
        flags: u16_at(b, 6),
        method: u16_at(b, 8),
        dos_time: u16_at(b, 10),
        dos_date: u16_at(b, 12),
        crc: u32_at(b, 14),
        compressed: u32_at(b, 18) as u64,
        size: u32_at(b, 22) as u64,
        name: b[30..30 + nlen].to_vec(),
        extra: b[30 + nlen..30 + nlen + xlen].to_vec(),
        data_at: at + 30 + nlen as u64 + xlen as u64,
    };
    for (id, d) in parse_extras(&h.extra) {
        if id == 1 && d.len() >= 16 {
            if h.size == 0xFFFF_FFFF {
                h.size = u64_at(d, 0);
            }
            if h.compressed == 0xFFFF_FFFF {
                h.compressed = u64_at(d, 8);
            }
        }
    }
    Some(h)
}
