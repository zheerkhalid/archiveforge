//! Integration tests. Every archive here is made by the tests themselves
//! (including the malicious ones) in a scratch folder on D: (see
//! `util::scratch_dir`); nothing outside that folder is read or written,
//! except the RAR samples shipped inside the `unrar` crate's source, which
//! are copied in.

use crate::create::{self, CreateOptions, SevenMethod, Solid, ZipMethod};
use crate::extract::{self, Choice, Collision, ExtractOptions, FolderMode, Prompt};
use crate::formats::{self, OpenOptions};
use crate::model::{ArcError, Control, Entry, EntryKind, Format};
use crate::safety::{Concern, Limits};
use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str) -> Scratch {
        Scratch(crate::util::scratch_dir(tag))
    }
    fn p(&self, rel: &str) -> PathBuf {
        self.0.join(rel)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        if !std::thread::panicking() {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
}

/// A prompt with fixed answers that counts the questions.
struct TestPrompt {
    passwords: Mutex<Vec<String>>,
    choice: Choice,
    consent: bool,
    asked_password: AtomicUsize,
    asked_risk: AtomicUsize,
    asked_collision: AtomicUsize,
}

impl TestPrompt {
    fn new() -> TestPrompt {
        TestPrompt {
            passwords: Mutex::new(Vec::new()),
            choice: Choice::Skip,
            consent: false,
            asked_password: AtomicUsize::new(0),
            asked_risk: AtomicUsize::new(0),
            asked_collision: AtomicUsize::new(0),
        }
    }
    fn with_passwords(list: &[&str]) -> TestPrompt {
        let t = TestPrompt::new();
        *t.passwords.lock().unwrap() = list.iter().rev().map(|s| s.to_string()).collect();
        t
    }
}

impl Prompt for TestPrompt {
    fn password(&self, _: &Path, _: bool) -> Option<String> {
        self.asked_password.fetch_add(1, Ordering::SeqCst);
        self.passwords.lock().unwrap().pop()
    }
    fn collision(&self, _: &Path, _: &Entry) -> (Choice, bool) {
        self.asked_collision.fetch_add(1, Ordering::SeqCst);
        (self.choice, true)
    }
    fn risks(&self, _: &[Concern]) -> bool {
        self.asked_risk.fetch_add(1, Ordering::SeqCst);
        self.consent
    }
}

/// Names that exercise Unicode handling: Kurdish (Sorani), Arabic, others.
const NAMES: [&str; 6] = [
    "readme.txt",
    "کوردی/وێنەی هەولێر.txt",
    "عربي/ملف تجريبي.md",
    "mixed/Résumé ñ 日本.txt",
    "deep/a/b/c/d/e/leaf.bin",
    "empty.txt",
];

fn content_for(name: &str) -> Vec<u8> {
    if name == "empty.txt" {
        return Vec::new();
    }
    if name.ends_with(".bin") {
        // Semi-random, poorly compressible.
        let mut x: u32 = 0x1234_5678;
        return (0..300_000)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 17;
                x ^= x << 5;
                (x >> 7) as u8
            })
            .collect();
    }
    format!("Content of {name}\n").repeat(500).into_bytes()
}

/// Writes the sample tree into `dir/src` and returns that folder.
fn sample_tree(dir: &Path) -> PathBuf {
    let src = dir.join("src");
    for n in NAMES {
        let p = src.join(n);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(&p, content_for(n)).unwrap();
    }
    fs::create_dir_all(src.join("empty folder")).unwrap();
    src
}

/// relative path -> content (None for folders)
fn read_tree(root: &Path) -> BTreeMap<String, Option<Vec<u8>>> {
    let mut out = BTreeMap::new();
    fn walk(base: &Path, dir: &Path, out: &mut BTreeMap<String, Option<Vec<u8>>>) {
        for e in fs::read_dir(dir).unwrap().flatten() {
            let p = e.path();
            let rel = p.strip_prefix(base).unwrap().to_string_lossy().replace('\\', "/");
            if p.is_dir() {
                out.insert(rel, None);
                walk(base, &p, out);
            } else {
                out.insert(rel, Some(fs::read(&p).unwrap()));
            }
        }
    }
    walk(root, root, &mut out);
    out
}

fn files_only(t: &BTreeMap<String, Option<Vec<u8>>>) -> BTreeMap<String, Vec<u8>> {
    t.iter().filter_map(|(k, v)| v.clone().map(|v| (k.clone(), v))).collect()
}

fn make(target: &Path, inputs: &[PathBuf], opts: &CreateOptions) -> create::Created {
    let (items, skipped) = create::plan(inputs, opts).unwrap();
    assert!(skipped.is_empty(), "{skipped:?}");
    create::create(target, &items, opts, &Control::new()).unwrap()
}

fn extract_all(archive: &Path, dest: &Path, password: Option<&str>) -> Result<extract::Report, ArcError> {
    let mut r = formats::open(
        archive,
        &OpenOptions {
            password: password.map(String::from),
            codepage: None,
        },
    )?;
    let mut o = ExtractOptions::new(dest);
    o.folder = FolderMode::Never;
    o.password = password.map(String::from);
    o.collision = Collision::Overwrite;
    extract::extract(r.as_mut(), &o, &TestPrompt::new(), &Control::new())
}

fn opts(format: Format) -> CreateOptions {
    CreateOptions {
        format,
        ..Default::default()
    }
}

// ---------------------------------------------------------------------------
// Hand-made archives (for legacy and malicious cases no writer would make)
// ---------------------------------------------------------------------------

fn crc_table() -> [u32; 256] {
    let mut t = [0u32; 256];
    for (i, v) in t.iter_mut().enumerate() {
        let mut c = i as u32;
        for _ in 0..8 {
            c = if c & 1 != 0 { 0xEDB8_8320 ^ (c >> 1) } else { c >> 1 };
        }
        *v = c;
    }
    t
}

/// The traditional PKWARE ("ZipCrypto") cipher, to make test archives.
struct ZipCrypto {
    k: [u32; 3],
    t: [u32; 256],
}

impl ZipCrypto {
    fn new(password: &[u8]) -> ZipCrypto {
        let mut z = ZipCrypto {
            k: [0x1234_5678, 0x2345_6789, 0x3456_7890],
            t: crc_table(),
        };
        for b in password {
            z.update(*b);
        }
        z
    }
    fn crc(&self, crc: u32, b: u8) -> u32 {
        self.t[((crc ^ b as u32) & 0xff) as usize] ^ (crc >> 8)
    }
    fn update(&mut self, b: u8) {
        self.k[0] = self.crc(self.k[0], b);
        self.k[1] = self.k[1].wrapping_add(self.k[0] & 0xff).wrapping_mul(134_775_813).wrapping_add(1);
        self.k[2] = self.crc(self.k[2], (self.k[1] >> 24) as u8);
    }
    fn stream_byte(&self) -> u8 {
        let t = (self.k[2] | 2) & 0xffff;
        ((t.wrapping_mul(t ^ 1)) >> 8) as u8
    }
    fn encrypt(&mut self, data: &[u8]) -> Vec<u8> {
        data.iter()
            .map(|p| {
                let c = p ^ self.stream_byte();
                self.update(*p);
                c
            })
            .collect()
    }
}

struct RawEntry {
    name: Vec<u8>,
    data: Vec<u8>,
    /// Stored as-is (0) or deflated (8).
    method: u16,
    /// Bit 11 = UTF-8 names.
    flags: u16,
    /// Upper 16 bits: Unix mode; made_by 3 (Unix) when set.
    unix_mode: Option<u32>,
    zipcrypto: Option<&'static str>,
    /// Lie about the uncompressed size in the headers.
    claimed_size: Option<u32>,
    /// Point at the data of an earlier entry (overlapping-files bomb).
    reuse_of: Option<usize>,
}

impl RawEntry {
    fn stored(name: &str, data: &[u8]) -> RawEntry {
        RawEntry {
            name: name.as_bytes().to_vec(),
            data: data.to_vec(),
            method: 0,
            flags: if name.is_ascii() { 0 } else { 1 << 11 },
            unix_mode: None,
            zipcrypto: None,
            claimed_size: None,
            reuse_of: None,
        }
    }
    fn raw_name(name: Vec<u8>, data: &[u8]) -> RawEntry {
        RawEntry {
            name,
            ..RawEntry::stored("x", data)
        }
    }
}

fn deflate(data: &[u8]) -> Vec<u8> {
    let mut e = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
    e.write_all(data).unwrap();
    e.finish().unwrap()
}

/// Builds a zip by hand. With `part_size`, the result is a classic spanned
/// set (`.z01`, `.z02`, …, `.zip`), returned as separate parts.
fn raw_zip(entries: &[RawEntry], part_size: Option<usize>) -> Vec<Vec<u8>> {
    let mut body = Vec::new();
    if part_size.is_some() {
        body.extend_from_slice(&0x0807_4b50u32.to_le_bytes());
    }
    struct Done {
        off: usize,
        crc: u32,
        comp: u32,
        size: u32,
        method: u16,
        flags: u16,
    }
    let mut done: Vec<Done> = Vec::new();
    for e in entries {
        if let Some(i) = e.reuse_of {
            let d = &done[i];
            done.push(Done { off: d.off, crc: d.crc, comp: d.comp, size: d.size, method: d.method, flags: d.flags });
            continue;
        }
        let crc = crc32fast::hash(&e.data);
        let mut payload = if e.method == 8 { deflate(&e.data) } else { e.data.clone() };
        let mut flags = e.flags;
        if let Some(pw) = e.zipcrypto {
            flags |= 1;
            let mut z = ZipCrypto::new(pw.as_bytes());
            let mut header: Vec<u8> = (0..11u8).map(|i| i.wrapping_mul(37).wrapping_add(5)).collect();
            header.push((crc >> 24) as u8);
            let mut enc = z.encrypt(&header);
            enc.extend(z.encrypt(&payload));
            payload = enc;
        }
        let size = e.claimed_size.unwrap_or(e.data.len() as u32);
        let off = body.len();
        body.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        body.extend_from_slice(&20u16.to_le_bytes());
        body.extend_from_slice(&flags.to_le_bytes());
        body.extend_from_slice(&e.method.to_le_bytes());
        body.extend_from_slice(&0x6000u16.to_le_bytes()); // time
        body.extend_from_slice(&0x5A21u16.to_le_bytes()); // date 2025-01-01
        body.extend_from_slice(&crc.to_le_bytes());
        body.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        body.extend_from_slice(&size.to_le_bytes());
        body.extend_from_slice(&(e.name.len() as u16).to_le_bytes());
        body.extend_from_slice(&0u16.to_le_bytes());
        body.extend_from_slice(&e.name);
        body.extend_from_slice(&payload);
        done.push(Done { off, crc, comp: payload.len() as u32, size, method: e.method, flags });
    }
    let data_len = body.len();
    let parts_before_cd = match part_size {
        Some(p) => data_len.div_ceil(p),
        None => 0,
    };
    let mut cd = Vec::new();
    for (e, d) in entries.iter().zip(&done) {
        let (disk, local) = match part_size {
            Some(p) => (d.off / p, d.off % p),
            None => (0, d.off),
        };
        let made_by: u16 = if e.unix_mode.is_some() { (3 << 8) | 20 } else { 20 };
        cd.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        cd.extend_from_slice(&made_by.to_le_bytes());
        cd.extend_from_slice(&20u16.to_le_bytes());
        cd.extend_from_slice(&d.flags.to_le_bytes());
        cd.extend_from_slice(&d.method.to_le_bytes());
        cd.extend_from_slice(&0x6000u16.to_le_bytes());
        cd.extend_from_slice(&0x5A21u16.to_le_bytes());
        cd.extend_from_slice(&d.crc.to_le_bytes());
        cd.extend_from_slice(&d.comp.to_le_bytes());
        cd.extend_from_slice(&d.size.to_le_bytes());
        cd.extend_from_slice(&(e.name.len() as u16).to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&(disk as u16).to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&(e.unix_mode.unwrap_or(0) << 16).to_le_bytes());
        cd.extend_from_slice(&(local as u32).to_le_bytes());
        cd.extend_from_slice(&e.name);
    }
    let (this_disk, cd_off) = match part_size {
        Some(_) => (parts_before_cd, 0),
        None => (0, data_len),
    };
    let mut tail = cd.clone();
    tail.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    tail.extend_from_slice(&(this_disk as u16).to_le_bytes());
    tail.extend_from_slice(&(this_disk as u16).to_le_bytes());
    tail.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    tail.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    tail.extend_from_slice(&(cd.len() as u32).to_le_bytes());
    tail.extend_from_slice(&(cd_off as u32).to_le_bytes());
    tail.extend_from_slice(&0u16.to_le_bytes());
    match part_size {
        None => {
            body.extend_from_slice(&tail);
            vec![body]
        }
        Some(p) => {
            let mut parts: Vec<Vec<u8>> = body.chunks(p).map(|c| c.to_vec()).collect();
            parts.push(tail);
            parts
        }
    }
}

fn write_zip_file(path: &Path, entries: &[RawEntry]) {
    fs::write(path, &raw_zip(entries, None)[0]).unwrap();
}

/// A tar header block by hand (the tar crate refuses unsafe names).
fn tar_block(name: &str, kind: u8, link: &str, size: usize) -> [u8; 512] {
    let mut h = [0u8; 512];
    h[..name.len()].copy_from_slice(name.as_bytes());
    h[100..108].copy_from_slice(b"0000644\0");
    h[108..116].copy_from_slice(b"0000000\0");
    h[116..124].copy_from_slice(b"0000000\0");
    h[124..136].copy_from_slice(format!("{size:011o}\0").as_bytes());
    h[136..148].copy_from_slice(b"14727646000\0");
    h[156] = kind;
    h[157..157 + link.len()].copy_from_slice(link.as_bytes());
    h[257..263].copy_from_slice(b"ustar\0");
    h[263..265].copy_from_slice(b"00");
    h[148..156].copy_from_slice(b"        ");
    let sum: u32 = h.iter().map(|b| *b as u32).sum();
    h[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
    h
}

fn raw_tar(entries: &[(&str, u8, &str, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    for (name, kind, link, data) in entries {
        out.extend_from_slice(&tar_block(name, *kind, link, data.len()));
        out.extend_from_slice(data);
        out.resize(out.len().div_ceil(512) * 512, 0);
    }
    out.resize(out.len() + 1024, 0);
    out
}

/// A small ISO 9660 image with a Joliet tree (Unicode names).
fn raw_iso() -> Vec<u8> {
    const S: usize = 2048;
    let mut img = vec![0u8; S * 26];
    fn both32(v: u32) -> [u8; 8] {
        let mut b = [0u8; 8];
        b[..4].copy_from_slice(&v.to_le_bytes());
        b[4..].copy_from_slice(&v.to_be_bytes());
        b
    }
    fn record(lba: u32, len: u32, dir: bool, name: &[u8]) -> Vec<u8> {
        let mut r = vec![0u8; 33 + name.len() + (1 - name.len() % 2)];
        r[0] = r.len() as u8;
        r[2..10].copy_from_slice(&both32(lba));
        r[10..18].copy_from_slice(&both32(len));
        r[18..25].copy_from_slice(&[125, 1, 2, 3, 4, 5, 0]);
        r[25] = if dir { 2 } else { 0 };
        r[28..32].copy_from_slice(&[1, 0, 0, 1]);
        r[32] = name.len() as u8;
        r[33..33 + name.len()].copy_from_slice(name);
        r
    }
    fn utf16be(s: &str) -> Vec<u8> {
        s.encode_utf16().flat_map(|u| u.to_be_bytes()).collect()
    }
    let hello = b"Hello from an ISO image.\n";
    let note = "تێبینی".repeat(300).into_bytes();
    // Descriptors.
    for (sector, kind) in [(16usize, 1u8), (17, 2), (18, 255)] {
        let vd = &mut img[sector * S..(sector + 1) * S];
        vd[0] = kind;
        vd[1..6].copy_from_slice(b"CD001");
        vd[6] = 1;
        if kind != 255 {
            vd[80..88].copy_from_slice(&both32(26));
            vd[128..130].copy_from_slice(&2048u16.to_le_bytes());
            vd[130..132].copy_from_slice(&2048u16.to_be_bytes());
            let root = if kind == 1 { record(20, 2048, true, &[0]) } else { record(21, 2048, true, &[0]) };
            vd[156..156 + root.len()].copy_from_slice(&root);
        }
        if kind == 2 {
            vd[88..91].copy_from_slice(b"%/E");
        }
    }
    let put_dir = |img: &mut Vec<u8>, sector: usize, recs: Vec<Vec<u8>>| {
        let mut at = sector * S;
        for r in recs {
            img[at..at + r.len()].copy_from_slice(&r);
            at += r.len();
        }
    };
    put_dir(&mut img, 20, vec![
        record(20, 2048, true, &[0]),
        record(20, 2048, true, &[1]),
        record(24, hello.len() as u32, false, b"HELLO.TXT;1"),
    ]);
    put_dir(&mut img, 21, vec![
        record(21, 2048, true, &[0]),
        record(21, 2048, true, &[1]),
        record(22, 2048, true, &utf16be("بەڵگەکان")),
        record(24, hello.len() as u32, false, &utf16be("hello.txt;1")),
    ]);
    put_dir(&mut img, 22, vec![
        record(22, 2048, true, &[0]),
        record(21, 2048, true, &[1]),
        record(25, note.len() as u32, false, &utf16be("تێبینی.txt;1")),
    ]);
    img[24 * S..24 * S + hello.len()].copy_from_slice(hello);
    img.resize(25 * S + note.len().div_ceil(S) * S, 0);
    img[25 * S..25 * S + note.len()].copy_from_slice(&note);
    img
}

/// Nothing named `evil*` may exist anywhere in `root` outside `inside`.
fn assert_no_escape(root: &Path, inside: &Path) {
    fn walk(dir: &Path, inside: &Path, bad: &mut Vec<PathBuf>) {
        for e in fs::read_dir(dir).into_iter().flatten().flatten() {
            let p = e.path();
            if p.starts_with(inside) {
                continue;
            }
            if e.file_name().to_string_lossy().to_lowercase().contains("evil") {
                bad.push(p.clone());
            }
            if p.is_dir() {
                walk(&p, inside, bad);
            }
        }
    }
    let mut bad = Vec::new();
    walk(root, inside, &mut bad);
    assert!(bad.is_empty(), "files escaped the destination: {bad:?}");
}

// ---------------------------------------------------------------------------
// Round trips
// ---------------------------------------------------------------------------

#[test]
fn round_trip_every_writable_multi_file_format() {
    let s = Scratch::new("roundtrip");
    let src = sample_tree(&s.0);
    let want = read_tree(&src);
    let cases: Vec<(&str, CreateOptions)> = vec![
        ("deflate.zip", opts(Format::Zip)),
        ("store.zip", CreateOptions { level: 0, ..opts(Format::Zip) }),
        ("zstd.zip", CreateOptions { zip_method: ZipMethod::Zstd, ..opts(Format::Zip) }),
        ("bzip2.zip", CreateOptions { zip_method: ZipMethod::Bzip2, ..opts(Format::Zip) }),
        ("xz.zip", CreateOptions { zip_method: ZipMethod::Xz, ..opts(Format::Zip) }),
        ("solid.7z", opts(Format::SevenZ)),
        ("nonsolid.7z", CreateOptions { solid: Solid::Off, ..opts(Format::SevenZ) }),
        ("blocks.7z", CreateOptions { solid: Solid::Block(64 * 1024), level: 9, ..opts(Format::SevenZ) }),
        ("fast.7z", CreateOptions { level: 1, threads: 1, ..opts(Format::SevenZ) }),
        ("store.7z", CreateOptions { level: 0, ..opts(Format::SevenZ) }),
        ("lzma.7z", CreateOptions { sevenz_method: SevenMethod::Lzma, ..opts(Format::SevenZ) }),
        ("ppmd.7z", CreateOptions { sevenz_method: SevenMethod::Ppmd, ..opts(Format::SevenZ) }),
        ("bzip2.7z", CreateOptions { sevenz_method: SevenMethod::Bzip2, ..opts(Format::SevenZ) }),
        ("deflate.7z", CreateOptions { sevenz_method: SevenMethod::Deflate, ..opts(Format::SevenZ) }),
        ("copy.7z", CreateOptions { sevenz_method: SevenMethod::Copy, ..opts(Format::SevenZ) }),
        ("plain.tar", opts(Format::Tar)),
        ("gz.tar.gz", opts(Format::TarGz)),
        ("bz.tar.bz2", opts(Format::TarBz2)),
        ("xz.tar.xz", opts(Format::TarXz)),
        ("zst.tar.zst", opts(Format::TarZst)),
        ("lz4.tar.lz4", opts(Format::TarLz4)),
    ];
    for (name, o) in cases {
        let target = s.p(name);
        let made = make(&target, std::slice::from_ref(&src), &o);
        assert_eq!(made.files, vec![target.clone()], "{name}");
        // The archive holds a folder "src" with everything inside.
        let dest = s.p(&format!("out-{name}"));
        let rep = extract_all(&target, &dest, None).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert!(rep.errors.is_empty() && rep.blocked.is_empty(), "{name}: {:?}", rep.errors);
        let got = read_tree(&dest.join("src"));
        assert_eq!(files_only(&got), files_only(&want), "{name}");
        assert!(got.contains_key("empty folder"), "{name}: empty folders survive");
        // Testing finds no problem.
        let mut r = formats::open(&target, &OpenOptions::default()).unwrap();
        let t = extract::test(r.as_mut(), None, &TestPrompt::new(), &Control::new()).unwrap();
        assert!(t.ok(), "{name}: {:?}", t.failed);
        assert_eq!(t.files as usize, NAMES.len(), "{name}");
        // Detected as what it is.
        assert_eq!(r.info().format, Some(o.format), "{name}");
    }
}

#[test]
fn single_file_compressors_round_trip() {
    let s = Scratch::new("single");
    let file = s.p("دەق.txt");
    let data = content_for("x.txt").repeat(40);
    fs::write(&file, &data).unwrap();
    for f in [Format::Gz, Format::Bz2, Format::Xz, Format::Zst, Format::Lz4] {
        let target = s.p(&format!("دەق.txt.{}", f.extension()));
        make(&target, std::slice::from_ref(&file), &opts(f));
        let dest = s.p(&format!("out-{}", f.extension()));
        let rep = extract_all(&target, &dest, None).unwrap();
        assert_eq!(rep.files, 1, "{f}");
        assert_eq!(fs::read(dest.join("دەق.txt")).unwrap(), data, "{f}");
    }
    // Several files cannot go into a .gz.
    let (items, _) = create::plan(&[file.clone(), s.p("دەق.txt.gz")], &opts(Format::Gz)).unwrap();
    assert!(create::create(&s.p("two.gz"), &items, &opts(Format::Gz), &Control::new()).is_err());
}

#[test]
fn dates_are_kept() {
    let s = Scratch::new("dates");
    let src = s.p("in");
    fs::create_dir_all(&src).unwrap();
    let f = src.join("old.txt");
    fs::write(&f, b"old").unwrap();
    let when = crate::util::system_time(1_262_347_200); // 2010-01-01 12:00 UTC
    fs::File::options().write(true).open(&f).unwrap().set_modified(when).unwrap();
    for format in [Format::Zip, Format::SevenZ, Format::TarGz] {
        let target = s.p(&format!("d.{}", format.extension()));
        make(&target, std::slice::from_ref(&f), &opts(format));
        let dest = s.p(&format!("out-{}", format.extension()));
        extract_all(&target, &dest, None).unwrap();
        let got = crate::util::unix_of(fs::metadata(dest.join("old.txt")).unwrap().modified().unwrap());
        assert!((got - 1_262_347_200).abs() <= 2, "{format}: {got}");
    }
}

#[test]
fn excludes_and_hidden_files_are_left_out() {
    let s = Scratch::new("excludes");
    let src = s.p("proj");
    for n in ["main.rs", "a.tmp", "node_modules/x/y.js", "build/out.o", "build/keep.txt"] {
        let p = src.join(n);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(&p, n).unwrap();
    }
    let mut o = opts(Format::Zip);
    o.excludes = vec!["*.tmp".into(), "node_modules/".into(), "build/*.o".into()];
    let target = s.p("p.zip");
    make(&target, &[src], &o);
    let r = formats::open(&target, &OpenOptions::default()).unwrap();
    let names: Vec<String> = r.info().entries.iter().map(|e| e.path.clone()).collect();
    assert!(names.contains(&"proj/main.rs".to_string()));
    assert!(names.contains(&"proj/build/keep.txt".to_string()));
    assert!(!names.iter().any(|n| n.ends_with(".tmp") || n.contains("node_modules") || n.ends_with(".o")), "{names:?}");
}

// ---------------------------------------------------------------------------
// Passwords
// ---------------------------------------------------------------------------

#[test]
fn zip_aes_passwords() {
    let s = Scratch::new("zipaes");
    let src = sample_tree(&s.0);
    let target = s.p("secret.zip");
    make(&target, std::slice::from_ref(&src), &CreateOptions { password: Some("پاسۆرد-1".into()), ..opts(Format::Zip) });
    let mut r = formats::open(&target, &OpenOptions::default()).unwrap();
    assert!(r.info().entries.iter().filter(|e| e.kind == EntryKind::File).all(|e| e.encrypted));
    assert!(r.info().entries.iter().any(|e| e.method.contains("AES")), "method shows AES");
    // No password: asked, none given.
    let p = TestPrompt::new();
    let mut o = ExtractOptions::new(s.p("none"));
    let err = extract::extract(r.as_mut(), &o, &p, &Control::new()).unwrap_err();
    assert!(matches!(err, ArcError::NeedPassword), "{err:?}");
    assert_eq!(p.asked_password.load(Ordering::SeqCst), 1);
    // Wrong, then right.
    let p = TestPrompt::with_passwords(&["wrong", "پاسۆرد-1"]);
    o.dest = s.p("ok");
    o.folder = FolderMode::Never;
    let rep = extract::extract(r.as_mut(), &o, &p, &Control::new()).unwrap();
    assert_eq!(rep.password.as_deref(), Some("پاسۆرد-1"));
    assert_eq!(files_only(&read_tree(&s.p("ok/src"))), files_only(&read_tree(&src)));
    // Only wrong ones.
    let p = TestPrompt::with_passwords(&["a", "b"]);
    o.dest = s.p("bad");
    let err = extract::extract(r.as_mut(), &o, &p, &Control::new()).unwrap_err();
    assert!(matches!(err, ArcError::WrongPassword), "{err:?}");
    // Test with the right password.
    let t = extract::test(r.as_mut(), Some("پاسۆرد-1".into()), &TestPrompt::new(), &Control::new()).unwrap();
    assert!(t.ok(), "{:?}", t.failed);
}

#[test]
fn zipcrypto_archives_open() {
    let s = Scratch::new("zipcrypto");
    let data = b"Legacy encrypted content. ".repeat(100);
    let mut e1 = RawEntry::stored("old/secret.txt", &data);
    e1.zipcrypto = Some("letmein");
    let mut e2 = RawEntry::stored("old/deflated.txt", &data);
    e2.method = 8;
    e2.zipcrypto = Some("letmein");
    let target = s.p("legacy.zip");
    write_zip_file(&target, &[e1, e2]);
    let mut r = formats::open(&target, &OpenOptions::default()).unwrap();
    assert!(r.info().entries.iter().all(|e| e.encrypted));
    let p = TestPrompt::with_passwords(&["nope", "letmein"]);
    let mut o = ExtractOptions::new(s.p("out"));
    o.folder = FolderMode::Never;
    let rep = extract::extract(r.as_mut(), &o, &p, &Control::new()).unwrap();
    assert_eq!(rep.files, 2, "{:?}", rep.errors);
    assert_eq!(fs::read(s.p("out/old/secret.txt")).unwrap(), data);
    assert_eq!(fs::read(s.p("out/old/deflated.txt")).unwrap(), data);
    let p = TestPrompt::with_passwords(&["nope", "wrong again"]);
    o.dest = s.p("out2");
    assert!(matches!(extract::extract(r.as_mut(), &o, &p, &Control::new()), Err(ArcError::WrongPassword)));
}

#[test]
fn sevenz_aes_with_hidden_names() {
    let s = Scratch::new("7zaes");
    let src = sample_tree(&s.0);
    let target = s.p("hidden.7z");
    let o = CreateOptions { password: Some("Kurdistan🌄".into()), encrypt_names: true, ..opts(Format::SevenZ) };
    make(&target, std::slice::from_ref(&src), &o);
    // Names are hidden: opening needs the password.
    assert!(matches!(formats::open(&target, &OpenOptions::default()), Err(ArcError::NeedPassword)));
    let wrong = formats::open(&target, &OpenOptions { password: Some("x".into()), codepage: None });
    assert!(matches!(wrong, Err(ArcError::WrongPassword) | Err(ArcError::Corrupt(_))), "{:?}", wrong.err());
    // Through the job helper, asking.
    let p = TestPrompt::with_passwords(&["x", "Kurdistan🌄"]);
    let (mut r, pw) = crate::jobs::open_with_password(&target, None, &p).unwrap();
    assert_eq!(pw.as_deref(), Some("Kurdistan🌄"));
    assert!(r.info().encrypted_names);
    let mut xo = ExtractOptions::new(s.p("out"));
    xo.folder = FolderMode::Never;
    xo.password = pw;
    extract::extract(r.as_mut(), &xo, &TestPrompt::new(), &Control::new()).unwrap();
    assert_eq!(files_only(&read_tree(&s.p("out/src"))), files_only(&read_tree(&src)));

    // Names visible, contents encrypted.
    let target2 = s.p("visible.7z");
    make(&target2, &[src], &CreateOptions { encrypt_names: false, ..o });
    let mut r2 = formats::open(&target2, &OpenOptions::default()).unwrap();
    assert!(r2.info().entries.iter().any(|e| e.path.contains("وێنەی هەولێر")));
    let p = TestPrompt::with_passwords(&["bad"]);
    let mut xo = ExtractOptions::new(s.p("out2"));
    xo.folder = FolderMode::Never;
    assert!(extract::extract(r2.as_mut(), &xo, &p, &Control::new()).is_err());
    assert!(!s.p("out2/src/readme.txt").exists(), "nothing half-written with a wrong password");
}

#[test]
fn passwords_cannot_go_into_tar() {
    let s = Scratch::new("tarpw");
    let f = s.p("a.txt");
    fs::write(&f, b"a").unwrap();
    let (items, _) = create::plan(&[f], &opts(Format::Tar)).unwrap();
    let o = CreateOptions { password: Some("x".into()), ..opts(Format::TarGz) };
    assert!(create::create(&s.p("a.tgz"), &items, &o, &Control::new()).is_err());
}

// ---------------------------------------------------------------------------
// Legacy names
// ---------------------------------------------------------------------------

#[test]
fn legacy_codepage_names_are_detected() {
    let s = Scratch::new("codepages");
    // Arabic-script names from an Arabic Windows PC (CP1256, no UTF-8 flag).
    let arabic = ["تقارير/التقرير السنوي.txt", "صور/كوردستان.jpg", "ملاحظات.txt"];
    let entries: Vec<RawEntry> = arabic
        .iter()
        .map(|n| RawEntry::raw_name(crate::codepage::encode(n, 1256).unwrap(), n.as_bytes()))
        .collect();
    let target = s.p("arabic-1256.zip");
    write_zip_file(&target, &entries);
    let r = formats::open(&target, &OpenOptions::default()).unwrap();
    assert_eq!(r.info().codepage, Some(1256));
    let names: Vec<&str> = r.info().entries.iter().filter(|e| !e.is_dir()).map(|e| e.path.as_str()).collect();
    for n in arabic {
        assert!(names.contains(&n), "{n} in {names:?}");
    }
    let rep = extract_all(&target, &s.p("out"), None).unwrap();
    assert_eq!(rep.files, 3);
    assert_eq!(fs::read(s.p("out/صور/كوردستان.jpg")).unwrap(), "صور/كوردستان.jpg".as_bytes());

    // Western names from an old DOS-era zip (CP437).
    let western = ["Résumé.doc", "Präsentation/Übersicht.ppt", "niño.txt"];
    let entries: Vec<RawEntry> =
        western.iter().map(|n| RawEntry::raw_name(crate::codepage::encode_437(n).unwrap(), b"x")).collect();
    let target = s.p("dos-437.zip");
    write_zip_file(&target, &entries);
    let r = formats::open(&target, &OpenOptions::default()).unwrap();
    assert_eq!(r.info().codepage, Some(437));
    assert!(r.info().entries.iter().any(|e| e.path == "Präsentation/Übersicht.ppt"));

    // UTF-8 names without the flag (common from newer tools): read as UTF-8.
    let kurdish = ["سلێمانی/وێنە.png", "هەولێر.txt"];
    let entries: Vec<RawEntry> = kurdish.iter().map(|n| RawEntry::raw_name(n.as_bytes().to_vec(), b"k")).collect();
    let target = s.p("kurdish-noflag.zip");
    write_zip_file(&target, &entries);
    let r = formats::open(&target, &OpenOptions::default()).unwrap();
    assert!(r.info().entries.iter().any(|e| e.path == "سلێمانی/وێنە.png"));

    // A chosen code page overrides detection.
    let r = formats::open(&s.p("arabic-1256.zip"), &OpenOptions { password: None, codepage: Some(1252) }).unwrap();
    assert_eq!(r.info().codepage, Some(1252));
}

// ---------------------------------------------------------------------------
// Malicious archives
// ---------------------------------------------------------------------------

#[test]
fn zip_slip_absolute_and_drive_paths_are_blocked() {
    let s = Scratch::new("zipslip");
    let entries = vec![
        RawEntry::stored("good.txt", b"fine"),
        RawEntry::stored("../evil-parent.txt", b"x"),
        RawEntry::stored("a/../../evil-nested.txt", b"x"),
        RawEntry::stored("..\\evil-backslash.txt", b"x"),
        RawEntry::stored("/evil-root.txt", b"x"),
        RawEntry::stored("C:/evil-drive.txt", b"x"),
        RawEntry::stored("C:evil-relative-drive.txt", b"x"),
        RawEntry::stored("\\\\server\\share\\evil-unc.txt", b"x"),
        RawEntry::stored("//?/C:/evil-device.txt", b"x"),
        RawEntry::stored("ok/../still-inside.txt", b"inside"),
        RawEntry::stored("CON.txt", b"reserved name"),
        RawEntry::stored("trailing dot. ", b"t"),
    ];
    let target = s.p("slip.zip");
    write_zip_file(&target, &entries);
    let out = s.p("dest/out");
    let rep = extract_all(&target, &out, None).unwrap();
    assert_no_escape(&s.0, &out);
    assert_eq!(fs::read(out.join("good.txt")).unwrap(), b"fine");
    assert!(rep.blocked.len() >= 8, "{:?}", rep.blocked);
    // Reserved and odd names are made safe, not dropped.
    assert!(out.join("_CON.txt").exists() || out.join("CON_.txt").exists() || rep.files >= 3, "{rep:?}");
    for (p, _) in &rep.blocked {
        assert!(p.contains("evil") || p.contains("still-inside"), "unexpected block: {p}");
    }
}

#[test]
fn tar_traversal_and_link_escapes_are_blocked() {
    let s = Scratch::new("tarslip");
    let outside = s.p("dest");
    let tar = raw_tar(&[
        ("fine.txt", b'0', "", b"fine"),
        ("../evil-up.txt", b'0', "", b"x"),
        ("/evil-abs.txt", b'0', "", b"x"),
        // A link pointing out, then a file "through" it.
        ("escape", b'2', "../../", b""),
        ("escape/inside-through-link.txt", b'0', "", b"x"),
        ("abslink", b'2', "C:/Windows", b""),
        ("hard", b'1', "../../evil-hard-target", b""),
        ("dir/", b'5', "", b""),
        ("dir/inner.txt", b'0', "", b"inner"),
    ]);
    let target = s.p("slip.tar");
    fs::write(&target, &tar).unwrap();
    let out = outside.join("out");
    let rep = extract_all(&target, &out, None).unwrap();
    assert_no_escape(&s.0, &out);
    assert_eq!(fs::read(out.join("fine.txt")).unwrap(), b"fine");
    assert_eq!(fs::read(out.join("dir/inner.txt")).unwrap(), b"inner");
    assert!(!out.join("escape").is_symlink(), "links are never created");
    assert!(!rep.links.is_empty(), "skipped links are reported");
    assert!(rep.blocked.len() >= 2, "{:?}", rep.blocked);
    // Also through a .tar.gz.
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    gz.write_all(&tar).unwrap();
    fs::write(s.p("slip.tgz"), gz.finish().unwrap()).unwrap();
    let out2 = outside.join("out2");
    extract_all(&s.p("slip.tgz"), &out2, None).unwrap();
    assert_no_escape(&s.0, &out2);
}

#[test]
fn zip_symlink_entries_are_not_created() {
    let s = Scratch::new("ziplink");
    let mut link = RawEntry::stored("link-to-windows", b"../../../../Windows");
    link.unix_mode = Some(0o120777);
    let through = RawEntry::stored("link-to-windows/evil.txt", b"x");
    let target = s.p("links.zip");
    write_zip_file(&target, &[link, through, RawEntry::stored("ok.txt", b"ok")]);
    let r = formats::open(&target, &OpenOptions::default()).unwrap();
    assert!(r.info().entries.iter().any(|e| e.kind == EntryKind::Symlink));
    let out = s.p("out");
    let rep = extract_all(&target, &out, None).unwrap();
    assert!(!out.join("link-to-windows").is_symlink());
    assert_eq!(rep.links.len(), 1);
    assert!(out.join("ok.txt").exists());
    assert_no_escape(&s.0, &out);
}

#[test]
fn existing_junction_in_destination_is_not_followed() {
    let s = Scratch::new("junction");
    let elsewhere = s.p("elsewhere");
    fs::create_dir_all(&elsewhere).unwrap();
    let out = s.p("out");
    fs::create_dir_all(&out).unwrap();
    let st = std::process::Command::new("cmd")
        .args(["/C", "mklink", "/J"])
        .arg(out.join("docs"))
        .arg(&elsewhere)
        .output()
        .unwrap();
    assert!(st.status.success(), "{st:?}");
    let target = s.p("j.zip");
    write_zip_file(&target, &[RawEntry::stored("docs/evil.txt", b"x"), RawEntry::stored("fine.txt", b"y")]);
    let rep = extract_all(&target, &out, None);
    assert!(fs::read_dir(&elsewhere).unwrap().next().is_none(), "nothing written through the junction");
    if let Ok(rep) = rep {
        assert!(!rep.errors.is_empty() || !rep.blocked.is_empty(), "{rep:?}");
    }
    let _ = fs::remove_dir(out.join("docs"));
}

#[test]
fn zip_bombs_are_caught() {
    let s = Scratch::new("bombs");
    // 1. Overlapping entries: refused outright.
    let zeros = vec![0u8; 4 * 1024 * 1024];
    let mut first = RawEntry::stored("bomb/0.bin", &zeros);
    first.method = 8;
    let mut entries = vec![first];
    for i in 1..50 {
        let mut e = RawEntry::stored(&format!("bomb/{i}.bin"), b"");
        e.reuse_of = Some(0);
        entries.push(e);
    }
    let target = s.p("overlap.zip");
    write_zip_file(&target, &entries);
    let r = formats::open(&target, &OpenOptions::default()).unwrap();
    assert!(r.info().overlapping);
    let err = extract_all(&target, &s.p("o1"), None).unwrap_err();
    assert!(matches!(err, ArcError::Unsafe(_)), "{err:?}");

    // 2. A very high ratio: asks; "no" stops it before anything is written.
    let mut big = RawEntry::stored("zeros.bin", &vec![0u8; 64 * 1024 * 1024]);
    big.method = 8;
    let target = s.p("ratio.zip");
    write_zip_file(&target, &[big]);
    let limits = Limits { max_ratio: 100.0, ratio_floor: 1024 * 1024, ..Limits::default() };
    let mut r = formats::open(&target, &OpenOptions::default()).unwrap();
    let mut o = ExtractOptions::new(s.p("o2"));
    o.limits = limits;
    let p = TestPrompt::new();
    assert!(matches!(extract::extract(r.as_mut(), &o, &p, &Control::new()), Err(ArcError::Cancelled)));
    assert_eq!(p.asked_risk.load(Ordering::SeqCst), 1);
    assert!(!s.p("o2/zeros.bin").exists());
    let p = TestPrompt { consent: true, ..TestPrompt::new() };
    let rep = extract::extract(r.as_mut(), &o, &p, &Control::new()).unwrap();
    assert_eq!(rep.files, 1);

    // 3. Lying sizes: the header says 1 KB but the data inflates to 64 MB.
    let mut liar = RawEntry::stored("liar.bin", &vec![0u8; 64 * 1024 * 1024]);
    liar.method = 8;
    liar.claimed_size = Some(1024);
    let target = s.p("liar.zip");
    write_zip_file(&target, &[liar]);
    let out = s.p("o3");
    let res = extract_all(&target, &out, None);
    let written = fs::metadata(out.join("liar.bin")).map(|m| m.len()).unwrap_or(0);
    assert!(written <= 1024, "wrote {written} bytes past the declared size");
    if let Ok(rep) = res { assert!(!rep.errors.is_empty(), "the lie is reported") }

    // 4. Too many entries: asks.
    let many: Vec<RawEntry> = (0..300).map(|i| RawEntry::stored(&format!("f{i}"), b"")).collect();
    let target = s.p("many.zip");
    write_zip_file(&target, &many);
    let mut r = formats::open(&target, &OpenOptions::default()).unwrap();
    let mut o = ExtractOptions::new(s.p("o4"));
    o.limits = Limits { max_entries: 100, ..Limits::default() };
    assert!(matches!(extract::extract(r.as_mut(), &o, &TestPrompt::new(), &Control::new()), Err(ArcError::Cancelled)));
}

#[test]
fn single_stream_bomb_with_unknown_size_asks() {
    let s = Scratch::new("gzbomb");
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
    let chunk = vec![0u8; 1024 * 1024];
    for _ in 0..80 {
        gz.write_all(&chunk).unwrap();
    }
    let target = s.p("bomb.bin.gz");
    fs::write(&target, gz.finish().unwrap()).unwrap();
    let mut r = formats::open(&target, &OpenOptions::default()).unwrap();
    let mut o = ExtractOptions::new(s.p("out"));
    o.limits = Limits { max_ratio: 50.0, ratio_floor: 1024 * 1024, max_total: 16 * 1024 * 1024, ..Limits::default() };
    let p = TestPrompt::new();
    let res = extract::extract(r.as_mut(), &o, &p, &Control::new());
    assert!(p.asked_risk.load(Ordering::SeqCst) >= 1, "asked about the expansion");
    assert!(res.is_err() || !res.as_ref().unwrap().errors.is_empty(), "{res:?}");
    let written = fs::metadata(s.p("out/bomb.bin")).map(|m| m.len()).unwrap_or(0);
    assert!(written <= 16 * 1024 * 1024 + 1024 * 1024, "{written}");
}

// ---------------------------------------------------------------------------
// Damaged archives and fuzzing
// ---------------------------------------------------------------------------

fn rng(seed: &mut u64) -> u64 {
    *seed ^= *seed << 13;
    *seed ^= *seed >> 7;
    *seed ^= *seed << 17;
    *seed
}

/// Opens, tests and extracts `bytes` on a thread with a time limit. Any
/// result is fine, but no panic and no hang.
fn survive(dir: &Path, name: &str, bytes: &[u8], case: &str) {
    let path = dir.join(name);
    fs::write(&path, bytes).unwrap();
    let out = dir.join(format!("{name}-out"));
    let (tx, rx) = std::sync::mpsc::channel();
    let p2 = path.clone();
    let o2 = out.clone();
    let ctl = Control::new();
    let c2 = ctl.clone();
    let h = std::thread::spawn(move || {
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            if let Ok(mut r) = formats::open(&p2, &OpenOptions { password: Some("pw".into()), codepage: None }) {
                let _ = extract::test(r.as_mut(), Some("pw".into()), &TestPrompt::new(), &c2);
                let mut o = ExtractOptions::new(&o2);
                o.collision = Collision::Overwrite;
                o.password = Some("pw".into());
                o.limits = Limits { max_total: 64 * 1024 * 1024, ..Limits::default() };
                let _ = extract::extract(r.as_mut(), &o, &TestPrompt::new(), &c2);
            }
            let _ = crate::repair::repair_zip(&p2, &o2.with_extension("rep.zip"), &c2);
        }));
        let _ = tx.send(r.is_ok());
    });
    match rx.recv_timeout(std::time::Duration::from_secs(60)) {
        Ok(true) => {
            let _ = h.join();
        }
        Ok(false) => panic!("panic on {case}"),
        Err(_) => {
            ctl.cancel();
            panic!("hang on {case}");
        }
    }
    let _ = fs::remove_dir_all(&out);
    let _ = fs::remove_file(out.with_extension("rep.zip"));
}

fn fuzz_samples(s: &Scratch) -> Vec<(String, Vec<u8>)> {
    let src = s.p("fz-src");
    fs::create_dir_all(src.join("d")).unwrap();
    fs::write(src.join("a.txt"), "سڵاو ".repeat(2000)).unwrap();
    fs::write(src.join("d/b.bin"), &content_for("x.bin")[..40_000]).unwrap();
    let mut out = Vec::new();
    let cases = [
        ("s.zip", opts(Format::Zip)),
        ("aes.zip", CreateOptions { password: Some("pw".into()), ..opts(Format::Zip) }),
        ("s.7z", opts(Format::SevenZ)),
        ("aes.7z", CreateOptions { password: Some("pw".into()), ..opts(Format::SevenZ) }),
        ("s.tar", opts(Format::Tar)),
        ("s.tar.gz", opts(Format::TarGz)),
        ("s.tar.bz2", opts(Format::TarBz2)),
        ("s.tar.xz", opts(Format::TarXz)),
        ("s.tar.zst", opts(Format::TarZst)),
        ("s.tar.lz4", opts(Format::TarLz4)),
    ];
    for (name, o) in cases {
        let t = s.p(name);
        make(&t, std::slice::from_ref(&src), &o);
        out.push((name.to_string(), fs::read(&t).unwrap()));
    }
    out.push(("s.iso".into(), raw_iso()));
    out.push(("s.cab".into(), make_cab()));
    for (name, bytes) in rar_samples() {
        out.push((name, bytes));
    }
    out
}

#[test]
fn truncated_and_corrupted_archives_never_panic_or_hang() {
    let s = Scratch::new("fuzz");
    let samples = fuzz_samples(&s);
    let dir = s.p("cases");
    fs::create_dir_all(&dir).unwrap();
    let mut seed = 0x9E37_79B9_7F4A_7C15u64;
    let mut n = 0;
    for (name, bytes) in &samples {
        // Every truncation length near the start and the end, plus random ones.
        let len = bytes.len();
        let mut cuts: Vec<usize> = (0..len.min(64)).collect();
        cuts.extend((len.saturating_sub(64)..len).step_by(3));
        for _ in 0..16 {
            cuts.push((rng(&mut seed) as usize) % len.max(1));
        }
        for cut in cuts {
            survive(&dir, name, &bytes[..cut], &format!("{name} cut at {cut}"));
            n += 1;
        }
        // Random byte changes.
        for round in 0..40 {
            let mut b = bytes.clone();
            let flips = 1 + (rng(&mut seed) % 8) as usize;
            for _ in 0..flips {
                let i = (rng(&mut seed) as usize) % b.len();
                b[i] = rng(&mut seed) as u8;
            }
            survive(&dir, name, &b, &format!("{name} flip round {round}"));
            n += 1;
        }
    }
    // Pure noise behind each format's signature.
    for magic in [
        &b"PK\x03\x04"[..],
        b"7z\xBC\xAF\x27\x1C",
        b"Rar!\x1A\x07\x01\x00",
        b"Rar!\x1A\x07\x00",
        b"\x1F\x8B\x08",
        b"BZh9",
        b"\xFD7zXZ\x00",
        b"\x28\xB5\x2F\xFD",
        b"\x04\x22\x4D\x18",
        b"MSCF\0\0\0\0",
        b"MZ",
    ] {
        for _ in 0..20 {
            let len = (rng(&mut seed) % 5000) as usize;
            let mut b = magic.to_vec();
            b.extend((0..len).map(|_| rng(&mut seed) as u8));
            survive(&dir, "noise.bin", &b, &format!("noise after {magic:?}"));
            n += 1;
        }
    }
    eprintln!("fuzzed {n} damaged archives");
    assert!(n > 1000);
}

#[test]
fn damaged_zip_is_reported_and_repaired() {
    let s = Scratch::new("repair");
    let src = sample_tree(&s.0);
    let target = s.p("whole.zip");
    make(&target, std::slice::from_ref(&src), &opts(Format::Zip));
    let bytes = fs::read(&target).unwrap();
    // Cut off the directory (an interrupted download).
    let cut = s.p("cut.zip");
    fs::write(&cut, &bytes[..bytes.len() - 300]).unwrap();
    let err = formats::open(&cut, &OpenOptions::default()).err().expect("cannot open without a directory");
    assert!(matches!(err, ArcError::Corrupt(_)), "{err:?}");
    let rep = crate::repair::repair_zip(&cut, &s.p("cut (repaired).zip"), &Control::new()).unwrap();
    assert_eq!(rep.recovered.iter().filter(|n| !n.ends_with('/')).count(), NAMES.len(), "{rep:?}");
    let out = s.p("out");
    extract_all(&s.p("cut (repaired).zip"), &out, None).unwrap();
    assert_eq!(files_only(&read_tree(&out.join("src"))), files_only(&read_tree(&src)));

    // A damaged byte inside one file: test finds it, repair rescues the rest.
    let mut b = bytes.clone();
    let r = formats::open(&target, &OpenOptions::default()).unwrap();
    let readme = r.info().entries.iter().find(|e| e.path.ends_with("readme.txt")).unwrap().clone();
    drop(r);
    let pos = bytes.windows(10).position(|w| w == b"readme.txt").unwrap() + 10 + 30;
    b[pos] ^= 0xFF;
    let bad = s.p("bad.zip");
    fs::write(&bad, &b).unwrap();
    let mut r = formats::open(&bad, &OpenOptions::default()).unwrap();
    let t = extract::test(r.as_mut(), None, &TestPrompt::new(), &Control::new()).unwrap();
    assert!(!t.ok());
    assert!(t.failed.iter().any(|(p, _)| p == &readme.path), "{:?}", t.failed);
    let rep = crate::repair::repair_zip(&bad, &s.p("bad (repaired).zip"), &Control::new()).unwrap();
    assert!(rep.lost.iter().any(|(n, _)| n.ends_with("readme.txt")), "{rep:?}");
    assert_eq!(rep.recovered.iter().filter(|n| !n.ends_with('/')).count(), NAMES.len() - 1);
    // The original is never changed.
    assert_eq!(fs::read(&bad).unwrap(), b);
}

#[test]
fn damaged_7z_and_tar_report_errors() {
    let s = Scratch::new("damaged");
    let src = sample_tree(&s.0);
    for (name, f) in [("x.7z", Format::SevenZ), ("x.tar.xz", Format::TarXz), ("x.tar.gz", Format::TarGz)] {
        let t = s.p(name);
        make(&t, std::slice::from_ref(&src), &opts(f));
        let mut b = fs::read(&t).unwrap();
        let mid = b.len() / 2;
        for i in 0..16 {
            b[mid + i] ^= 0x5A;
        }
        let bad = s.p(&format!("bad-{name}"));
        fs::write(&bad, &b).unwrap();
        let outcome = formats::open(&bad, &OpenOptions::default()).and_then(|mut r| {
            extract::test(r.as_mut(), None, &TestPrompt::new(), &Control::new())
        });
        if let Ok(t) = outcome { assert!(!t.ok(), "{name}: damage noticed") }
    }
}

// ---------------------------------------------------------------------------
// Split archives, self-extractors
// ---------------------------------------------------------------------------

#[test]
fn split_archives_round_trip() {
    let s = Scratch::new("split");
    let src = sample_tree(&s.0);
    for (name, f) in [("parts.7z", Format::SevenZ), ("parts.zip", Format::Zip), ("parts.tar.zst", Format::TarZst)] {
        let target = s.p(name);
        let o = CreateOptions { split: Some(100 * 1024), level: 1, ..opts(f) };
        let made = make(&target, std::slice::from_ref(&src), &o);
        assert!(made.files.len() >= 2, "{name}: {:?}", made.files);
        assert!(made.files[0].to_string_lossy().ends_with(".001"));
        for p in &made.files[..made.files.len() - 1] {
            assert_eq!(fs::metadata(p).unwrap().len(), 100 * 1024);
        }
        // Open from any part.
        for start in [&made.files[0], made.files.last().unwrap()] {
            let out = s.p(&format!("out-{name}-{}", crate::util::file_name(start)));
            let rep = extract_all(start, &out, None).unwrap_or_else(|e| panic!("{name}: {e}"));
            assert!(rep.errors.is_empty());
            assert_eq!(files_only(&read_tree(&out.join("src"))), files_only(&read_tree(&src)), "{name}");
        }
        // A missing part is reported, not a crash.
        fs::rename(&made.files[1], s.p("moved-away")).unwrap();
        let res = extract_all(&made.files[0], &s.p(&format!("missing-{name}")), None);
        assert!(res.is_err() || !res.unwrap().errors.is_empty(), "{name}");
        fs::rename(s.p("moved-away"), &made.files[1]).unwrap();
    }
}

#[test]
fn classic_spanned_zip_sets_are_joined() {
    let s = Scratch::new("spanned");
    let entries: Vec<RawEntry> = (0..8)
        .map(|i| {
            let mut e = RawEntry::stored(&format!("بەش/part {i}.txt"), &format!("Piece {i} ").repeat(900).into_bytes());
            e.method = if i % 2 == 0 { 8 } else { 0 };
            e
        })
        .collect();
    let parts = raw_zip(&entries, Some(9000));
    assert!(parts.len() >= 3);
    let n = parts.len();
    for (i, p) in parts.iter().enumerate() {
        let name = if i == n - 1 { "set.zip".to_string() } else { format!("set.z{:02}", i + 1) };
        fs::write(s.p(&name), p).unwrap();
    }
    for start in ["set.zip", "set.z01"] {
        let out = s.p(&format!("out-{start}"));
        let rep = extract_all(&s.p(start), &out, None).unwrap_or_else(|e| panic!("{start}: {e}"));
        assert_eq!(rep.files, 8, "{start}: {:?}", rep.errors);
        assert_eq!(
            fs::read_to_string(out.join("بەش/part 5.txt")).unwrap(),
            "Piece 5 ".repeat(900)
        );
    }
}

#[test]
fn self_extracting_archives_are_readable() {
    let s = Scratch::new("sfx");
    let src = sample_tree(&s.0);
    for f in [Format::Zip, Format::SevenZ] {
        let target = s.p(&format!("setup-{}.exe", f.extension()));
        make(&target, std::slice::from_ref(&src), &CreateOptions { sfx: true, ..opts(f) });
        let bytes = fs::read(&target).unwrap();
        assert_eq!(&bytes[..2], b"MZ");
        let d = formats::detect(&target).unwrap();
        assert_eq!(d.format, f);
        assert!(d.offset > 0);
        let out = s.p(&format!("out-{}", f.extension()));
        extract_all(&target, &out, None).unwrap();
        assert_eq!(files_only(&read_tree(&out.join("src"))), files_only(&read_tree(&src)), "{f}");
    }
}

// ---------------------------------------------------------------------------
// Other formats: RAR (read-only), CAB, ISO
// ---------------------------------------------------------------------------

/// The RAR samples that ship with the `unrar` crate's source (made with
/// WinRAR by that crate's authors; MIT/Apache-2.0).
fn rar_samples() -> Vec<(String, Vec<u8>)> {
    let home = std::env::var_os("CARGO_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("USERPROFILE").map(|h| PathBuf::from(h).join(".cargo")));
    let Some(home) = home else { return Vec::new() };
    let Ok(rd) = fs::read_dir(home.join("registry").join("src")) else { return Vec::new() };
    for reg in rd.flatten() {
        let data = reg.path().join("unrar-0.5.8").join("data");
        if data.is_dir() {
            return fs::read_dir(&data)
                .unwrap()
                .flatten()
                .filter(|e| e.file_name().to_string_lossy().ends_with(".rar"))
                .filter_map(|e| Some((e.file_name().to_string_lossy().into_owned(), fs::read(e.path()).ok()?)))
                .collect();
        }
    }
    Vec::new()
}

#[test]
fn rar_archives_list_extract_and_test() {
    let s = Scratch::new("rar");
    let samples = rar_samples();
    if samples.is_empty() {
        eprintln!("unrar samples not found; skipped");
        return;
    }
    for (name, bytes) in &samples {
        fs::write(s.p(name), bytes).unwrap();
    }
    // Plain archive with a Unicode name.
    let r = formats::open(&s.p("unicode.rar"), &OpenOptions::default()).unwrap();
    assert_eq!(r.info().format, Some(Format::Rar));
    assert!(!r.info().entries.is_empty());
    let rep = extract_all(&s.p("unicode.rar"), &s.p("u"), None).unwrap();
    assert!(rep.files >= 1 && rep.errors.is_empty(), "{rep:?}");

    let rep = extract_all(&s.p("solid.rar"), &s.p("solid"), None).unwrap();
    assert!(rep.files >= 1 && rep.errors.is_empty(), "{rep:?}");
    let r = formats::open(&s.p("solid.rar"), &OpenOptions::default()).unwrap();
    assert!(r.info().solid);

    // Encrypted contents: password "unrar".
    let mut r = formats::open(&s.p("crypted.rar"), &OpenOptions::default()).unwrap();
    assert!(r.info().entries.iter().any(|e| e.encrypted));
    let mut o = ExtractOptions::new(s.p("c-wrong"));
    o.folder = FolderMode::Never;
    let p = TestPrompt::with_passwords(&["nope"]);
    assert!(extract::extract(r.as_mut(), &o, &p, &Control::new()).is_err());
    let p = TestPrompt::with_passwords(&["nope", "unrar"]);
    o.dest = s.p("c-ok");
    let rep = extract::extract(r.as_mut(), &o, &p, &Control::new()).unwrap();
    assert!(rep.files >= 1, "{rep:?}");
    let t = extract::test(r.as_mut(), Some("unrar".into()), &TestPrompt::new(), &Control::new()).unwrap();
    assert!(t.ok(), "{:?}", t.failed);

    // Encrypted names: password "password".
    assert!(matches!(
        formats::open(&s.p("comment-hpw-password.rar"), &OpenOptions::default()),
        Err(ArcError::NeedPassword)
    ));
    let r = formats::open(
        &s.p("comment-hpw-password.rar"),
        &OpenOptions { password: Some("password".into()), codepage: None },
    )
    .unwrap();
    assert!(r.info().encrypted_names);
    assert!(!r.info().comment.is_empty() || !r.info().entries.is_empty());

    // The first part of a set whose other parts are missing: an error, no crash.
    let res = extract_all(&s.p("archive.part1.rar"), &s.p("parts"), None);
    assert!(res.is_err() || !res.unwrap().errors.is_empty());

    // Creating RAR is never offered.
    assert!(!Format::Rar.can_create());
    let f = s.p("x.txt");
    fs::write(&f, b"x").unwrap();
    let (items, _) = create::plan(&[f], &opts(Format::Zip)).unwrap();
    assert!(create::create(&s.p("x.rar"), &items, &opts(Format::Rar), &Control::new()).is_err());
}

fn make_cab() -> Vec<u8> {
    let mut b = cab::CabinetBuilder::new();
    {
        let folder = b.add_folder(cab::CompressionType::MsZip);
        folder.add_file("hello.txt");
        folder.add_file("docs/نامە.txt");
    }
    {
        let folder = b.add_folder(cab::CompressionType::None);
        folder.add_file("raw.bin");
    }
    let mut w = b.build(std::io::Cursor::new(Vec::new())).unwrap();
    let contents: [&[u8]; 3] = [b"Hello from a cabinet.\n", "نامەیەک".as_bytes(), &[7u8; 5000]];
    let mut i = 0;
    while let Some(mut f) = w.next_file().unwrap() {
        f.write_all(contents[i]).unwrap();
        i += 1;
    }
    w.finish().unwrap().into_inner()
}

#[test]
fn cab_archives_extract() {
    let s = Scratch::new("cab");
    let target = s.p("pack.cab");
    fs::write(&target, make_cab()).unwrap();
    let r = formats::open(&target, &OpenOptions::default()).unwrap();
    assert_eq!(r.info().format, Some(Format::Cab));
    let rep = extract_all(&target, &s.p("out"), None).unwrap();
    assert_eq!(rep.files, 3, "{rep:?}");
    assert_eq!(fs::read(s.p("out/hello.txt")).unwrap(), b"Hello from a cabinet.\n");
    assert_eq!(fs::read(s.p("out/raw.bin")).unwrap(), vec![7u8; 5000]);
    assert!(s.p("out/docs/نامە.txt").exists());
}

#[test]
fn iso_images_read_joliet_names() {
    let s = Scratch::new("iso");
    let target = s.p("disc.iso");
    fs::write(&target, raw_iso()).unwrap();
    let r = formats::open(&target, &OpenOptions::default()).unwrap();
    assert_eq!(r.info().format, Some(Format::Iso));
    let rep = extract_all(&target, &s.p("out"), None).unwrap();
    assert_eq!(rep.files, 2, "{rep:?}");
    assert_eq!(fs::read(s.p("out/hello.txt")).unwrap(), b"Hello from an ISO image.\n");
    assert_eq!(fs::read_to_string(s.p("out/بەڵگەکان/تێبینی.txt")).unwrap(), "تێبینی".repeat(300));
}

// ---------------------------------------------------------------------------
// Smart extraction, collisions, selections
// ---------------------------------------------------------------------------

#[test]
fn smart_folder_and_collisions() {
    let s = Scratch::new("smart");
    // Several top-level items: a folder named after the archive.
    let many = s.p("many.zip");
    write_zip_file(&many, &[RawEntry::stored("a.txt", b"a"), RawEntry::stored("b.txt", b"b")]);
    let dest = s.p("dest");
    let mut r = formats::open(&many, &OpenOptions::default()).unwrap();
    let o = ExtractOptions::new(&dest);
    let rep = extract::extract(r.as_mut(), &o, &TestPrompt::new(), &Control::new()).unwrap();
    assert_eq!(rep.dest, dest.join("many"));
    // Again: a new folder "many (2)", nothing overwritten.
    let rep = extract::extract(r.as_mut(), &o, &TestPrompt::new(), &Control::new()).unwrap();
    assert_eq!(rep.dest, dest.join("many (2)"));

    // One top-level folder: straight in.
    let one = s.p("one.zip");
    write_zip_file(&one, &[RawEntry::stored("proj/a.txt", b"a"), RawEntry::stored("proj/b.txt", b"b")]);
    let mut r = formats::open(&one, &OpenOptions::default()).unwrap();
    let rep = extract::extract(r.as_mut(), &o, &TestPrompt::new(), &Control::new()).unwrap();
    assert_eq!(rep.dest, dest);
    assert!(dest.join("proj/a.txt").exists());

    // Collisions.
    fs::write(dest.join("proj/a.txt"), b"mine").unwrap();
    let mut o = ExtractOptions::new(&dest);
    o.folder = FolderMode::Never;
    o.collision = Collision::Skip;
    let rep = extract::extract(r.as_mut(), &o, &TestPrompt::new(), &Control::new()).unwrap();
    assert_eq!(rep.skipped_existing, 2);
    assert_eq!(fs::read(dest.join("proj/a.txt")).unwrap(), b"mine");
    o.collision = Collision::Rename;
    let rep = extract::extract(r.as_mut(), &o, &TestPrompt::new(), &Control::new()).unwrap();
    assert_eq!(rep.renamed, 2);
    assert_eq!(fs::read(dest.join("proj/a (2).txt")).unwrap(), b"a");
    o.collision = Collision::Ask;
    let p = TestPrompt { choice: Choice::Overwrite, ..TestPrompt::new() };
    extract::extract(r.as_mut(), &o, &p, &Control::new()).unwrap();
    assert_eq!(p.asked_collision.load(Ordering::SeqCst), 1, "'for all' remembered");
    assert_eq!(fs::read(dest.join("proj/a.txt")).unwrap(), b"a");
    let p = TestPrompt { choice: Choice::Cancel, ..TestPrompt::new() };
    assert!(matches!(extract::extract(r.as_mut(), &o, &p, &Control::new()), Err(ArcError::Cancelled)));

    // Only some entries, relative to a folder inside the archive.
    let mut o = ExtractOptions::new(s.p("sel"));
    o.folder = FolderMode::Never;
    let b_id = r.info().entries.iter().find(|e| e.path == "proj/b.txt").unwrap().id;
    o.only = Some(vec![b_id]);
    o.base = Some("proj".into());
    let rep = extract::extract(r.as_mut(), &o, &TestPrompt::new(), &Control::new()).unwrap();
    assert_eq!(rep.files, 1);
    assert!(s.p("sel/b.txt").exists() && !s.p("sel/a.txt").exists());
}

#[test]
fn cancel_leaves_no_partial_files() {
    let s = Scratch::new("cancel");
    let src = s.p("big");
    fs::create_dir_all(&src).unwrap();
    for i in 0..4 {
        fs::write(src.join(format!("{i}.bin")), content_for("x.bin").repeat(30)).unwrap();
    }
    let target = s.p("big.7z");
    make(&target, &[src], &CreateOptions { level: 1, ..opts(Format::SevenZ) });
    let mut r = formats::open(&target, &OpenOptions::default()).unwrap();
    let ctl = Control::new();
    let c2 = ctl.clone();
    let t = std::thread::spawn(move || {
        while c2.done() == 0 {
            std::thread::yield_now();
        }
        c2.cancel();
    });
    let mut o = ExtractOptions::new(s.p("out"));
    o.folder = FolderMode::Never;
    let res = extract::extract(r.as_mut(), &o, &TestPrompt::new(), &ctl);
    t.join().unwrap();
    assert!(matches!(res, Err(ArcError::Cancelled)), "{res:?}");
    // No temporary or half-written files remain.
    let left = read_tree(&s.p("out"));
    assert!(!left.keys().any(|k| k.contains(".archiveforge-") || k.ends_with(".part")), "{left:?}");
}

#[test]
fn web_mark_is_copied_to_extracted_files() {
    let s = Scratch::new("motw");
    let target = s.p("download.zip");
    write_zip_file(&target, &[RawEntry::stored("script.js", b"alert(1)")]);
    let ads = format!("{}:Zone.Identifier", target.display());
    if fs::write(&ads, "[ZoneTransfer]\r\nZoneId=3\r\n").is_err() {
        eprintln!("this drive has no alternate data streams; skipped");
        return;
    }
    extract_all(&target, &s.p("out"), None).unwrap();
    let mark = fs::read_to_string(format!("{}:Zone.Identifier", s.p("out/script.js").display())).unwrap();
    assert!(mark.contains("ZoneId=3"));
}

// ---------------------------------------------------------------------------
// Changing and converting archives
// ---------------------------------------------------------------------------

#[test]
fn update_add_replace_and_remove() {
    let s = Scratch::new("update");
    let src = sample_tree(&s.0);
    let extra = s.p("extra");
    fs::create_dir_all(&extra).unwrap();
    fs::write(extra.join("new.txt"), b"new file").unwrap();
    let p = TestPrompt::new();
    for f in [Format::Zip, Format::SevenZ, Format::TarGz] {
        let target = s.p(&format!("u.{}", f.extension()));
        make(&target, std::slice::from_ref(&src), &opts(f));
        // Add into a folder of the archive.
        let (items, _) = create::plan(&[extra.join("new.txt")], &opts(f)).unwrap();
        crate::update::rewrite(&target, &items, Some("src/added"), &[], &opts(f), None, &p, &Control::new()).unwrap();
        // Replace readme.txt.
        let readme = s.p("readme.txt");
        fs::write(&readme, b"replaced").unwrap();
        let (items, _) = create::plan(&[readme], &opts(f)).unwrap();
        crate::update::rewrite(&target, &items, Some("src"), &[], &opts(f), None, &p, &Control::new()).unwrap();
        // Remove a folder.
        crate::update::rewrite(&target, &[], None, &["src/deep".into()], &opts(f), None, &p, &Control::new()).unwrap();
        let out = s.p(&format!("out-{}", f.extension()));
        extract_all(&target, &out, None).unwrap();
        let got = files_only(&read_tree(&out));
        assert_eq!(got.get("src/added/new.txt").map(|v| v.as_slice()), Some(&b"new file"[..]), "{f}");
        assert_eq!(got.get("src/readme.txt").map(|v| v.as_slice()), Some(&b"replaced"[..]), "{f}");
        assert!(!got.keys().any(|k| k.starts_with("src/deep")), "{f}");
        assert!(got.contains_key("src/کوردی/وێنەی هەولێر.txt"), "{f}");
    }
    // Encrypted zip entries stay encrypted when other files are added.
    let target = s.p("enc.zip");
    make(&target, std::slice::from_ref(&src), &CreateOptions { password: Some("pw".into()), ..opts(Format::Zip) });
    let (items, _) = create::plan(&[extra.join("new.txt")], &opts(Format::Zip)).unwrap();
    crate::update::rewrite(&target, &items, None, &[], &opts(Format::Zip), None, &p, &Control::new()).unwrap();
    let r = formats::open(&target, &OpenOptions::default()).unwrap();
    assert!(r.info().entries.iter().find(|e| e.path == "src/readme.txt").unwrap().encrypted);
    assert!(!r.info().entries.iter().find(|e| e.path == "new.txt").unwrap().encrypted);
    // Formats that cannot be changed say so.
    fs::write(s.p("x.iso"), raw_iso()).unwrap();
    assert!(crate::update::rewrite(&s.p("x.iso"), &items, None, &[], &opts(Format::Zip), None, &p, &Control::new()).is_err());
}

#[test]
fn convert_between_formats() {
    let s = Scratch::new("convert");
    let src = sample_tree(&s.0);
    let zip = s.p("a.zip");
    make(&zip, std::slice::from_ref(&src), &CreateOptions { password: Some("old".into()), ..opts(Format::Zip) });
    let target = s.p("a.7z");
    let o = CreateOptions { password: Some("new".into()), ..opts(Format::SevenZ) };
    let made = crate::convert::convert(&zip, &target, &o, Some("old".into()), &TestPrompt::new(), &Control::new()).unwrap();
    assert_eq!(made.files, vec![target.clone()]);
    let out = s.p("out");
    extract_all(&target, &out, Some("new")).unwrap();
    assert_eq!(files_only(&read_tree(&out.join("src"))), files_only(&read_tree(&src)));
    // tar.gz -> zip
    let tgz = s.p("b.tar.gz");
    make(&tgz, std::slice::from_ref(&src), &opts(Format::TarGz));
    let z = s.p("b.zip");
    crate::convert::convert(&tgz, &z, &opts(Format::Zip), None, &TestPrompt::new(), &Control::new()).unwrap();
    let out = s.p("out2");
    extract_all(&z, &out, None).unwrap();
    assert_eq!(files_only(&read_tree(&out.join("src"))), files_only(&read_tree(&src)));
}

#[test]
fn queue_runs_jobs_with_progress() {
    let s = Scratch::new("queue");
    let src = sample_tree(&s.0);
    let (tx, rx) = std::sync::mpsc::channel();
    let mut q = crate::jobs::Queue::new(tx, std::sync::Arc::new(|| {}));
    let target = s.p("q.7z");
    let id = q.push(crate::jobs::JobKind::Create {
        target: target.clone(),
        inputs: vec![src.clone()],
        opts: opts(Format::SevenZ),
        email: false,
    });
    let mut xo = ExtractOptions::new(s.p("out"));
    xo.folder = FolderMode::Never;
    let id2 = q.push(crate::jobs::JobKind::Extract { archive: target.clone(), opts: xo, delete_after: false, open_after: false });
    let id3 = q.push(crate::jobs::JobKind::Checksum { files: vec![target.clone()] });
    let start = std::time::Instant::now();
    while q.busy() {
        assert!(start.elapsed().as_secs() < 120, "queue stuck");
        assert!(rx.try_recv().is_err(), "no questions expected");
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    let v = q.snapshot();
    for want in [id, id2, id3] {
        let j = v.iter().find(|j| j.id == want).unwrap();
        assert_eq!(j.state, crate::jobs::JobState::Done, "{}: {}", j.title, j.outcome());
    }
    assert_eq!(files_only(&read_tree(&s.p("out/src"))), files_only(&read_tree(&src)));
    let sums = match &v.iter().find(|j| j.id == id3).unwrap().result {
        Some(crate::jobs::JobResult::Sums(s)) => s.clone(),
        other => panic!("{other:?}"),
    };
    assert_eq!(sums[0].size, fs::metadata(&target).unwrap().len());
    // A job asking for a password reaches the window and waits.
    let enc = s.p("enc.zip");
    make(&enc, std::slice::from_ref(&src), &CreateOptions { password: Some("x".into()), ..opts(Format::Zip) });
    q.push(crate::jobs::JobKind::Test { archive: enc, password: None });
    match rx.recv_timeout(std::time::Duration::from_secs(30)).unwrap() {
        crate::jobs::Ask::Password { reply, .. } => reply.send(Some("x".into())).unwrap(),
        _ => panic!("expected a password question"),
    }
    while q.busy() {
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    let last = q.snapshot().pop().unwrap();
    assert_eq!(last.state, crate::jobs::JobState::Done, "{}", last.outcome());
}

// ---------------------------------------------------------------------------
// Interoperability with Windows' own tar.exe (libarchive), read-only
// ---------------------------------------------------------------------------

#[test]
fn windows_tar_reads_our_archives() {
    let tar = PathBuf::from(std::env::var("SystemRoot").unwrap_or("C:\\Windows".into())).join("System32\\tar.exe");
    if !tar.exists() {
        eprintln!("tar.exe not found; skipped");
        return;
    }
    let s = Scratch::new("interop");
    let src = sample_tree(&s.0);
    for (name, o) in [
        ("i.zip", opts(Format::Zip)),
        ("i.7z", CreateOptions { solid: Solid::Off, ..opts(Format::SevenZ) }),
        ("i.tar", opts(Format::Tar)),
        ("i.tar.gz", opts(Format::TarGz)),
        ("i.tar.bz2", opts(Format::TarBz2)),
        ("i.tar.xz", opts(Format::TarXz)),
        ("i.tar.zst", opts(Format::TarZst)),
    ] {
        let target = s.p(name);
        make(&target, std::slice::from_ref(&src), &o);
        let out = s.p(&format!("tar-out-{name}"));
        fs::create_dir_all(&out).unwrap();
        let st = std::process::Command::new(&tar).arg("-xf").arg(&target).arg("-C").arg(&out).output().unwrap();
        if !st.status.success() {
            let err = String::from_utf8_lossy(&st.stderr);
            // Older tar.exe builds lack some filters; that is tar.exe, not us.
            let only_names = err.lines().all(|l| l.trim().is_empty() || l.contains("unreadable filename") || l.contains("Error exit delayed"));
            if !only_names && (err.contains("not supported") || err.contains("Unrecognized") || err.contains("filter")) {
                eprintln!("{name}: tar.exe cannot read this kind: {err}");
                continue;
            }
            // tar.exe converts names to the ANSI code page and skips
            // names that do not fit (Arabic and Kurdish on a Western PC).
            assert!(only_names, "{name}: tar.exe failed: {err}");
        }
        let got = files_only(&read_tree(&out.join("src")));
        let want = files_only(&read_tree(&src));
        for (k, v) in &want {
            if k.is_ascii() {
                assert_eq!(got.get(k), Some(v), "{name}: {k}");
            }
        }
        assert_eq!(got.get("readme.txt"), want.get("readme.txt"), "{name}");
        assert_eq!(got.get("deep/a/b/c/d/e/leaf.bin"), want.get("deep/a/b/c/d/e/leaf.bin"), "{name}");
    }
    // And we read what tar.exe makes.
    let plain = s.p("ascii");
    fs::create_dir_all(plain.join("sub")).unwrap();
    fs::write(plain.join("a.txt"), "aaa ".repeat(1000)).unwrap();
    fs::write(plain.join("sub/b.bin"), content_for("x.bin")).unwrap();
    for (name, flag) in [("by-tar.tgz", "-czf"), ("by-tar.zip", "-acf"), ("by-tar.tar.xz", "-cJf"), ("by-tar.tar.bz2", "-cjf")] {
        let made = s.p(name);
        let st = std::process::Command::new(&tar).arg(flag).arg(&made).arg("-C").arg(&s.0).arg("ascii").output().unwrap();
        assert!(st.status.success(), "{name}: {}", String::from_utf8_lossy(&st.stderr));
        let out = s.p(&format!("ours-{name}"));
        extract_all(&made, &out, None).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(files_only(&read_tree(&out.join("ascii"))), files_only(&read_tree(&plain)), "{name}");
    }
}

// ---------------------------------------------------------------------------
// Command line
// ---------------------------------------------------------------------------

#[test]
fn command_line_round_trip() {
    let s = Scratch::new("cli");
    let src = sample_tree(&s.0);
    let a = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
    let target = s.p("c.7z");
    let t = target.to_string_lossy().to_string();
    let srcs = src.to_string_lossy().to_string();
    assert_eq!(crate::cli::run(&a(&["a", &t, &srcs, "-p", "pw", "-l", "3", "--exclude", "*.bin"])), 0);
    assert_eq!(crate::cli::run(&a(&["l", &t, "-p", "pw"])), 0);
    assert_eq!(crate::cli::run(&a(&["t", &t, "-p", "pw"])), 0);
    assert_eq!(crate::cli::run(&a(&["t", &t, "-p", "wrong"])), 1);
    let out = s.p("out").to_string_lossy().to_string();
    assert_eq!(crate::cli::run(&a(&["x", &t, "-o", &out, "-p", "pw", "--folder", "never"])), 0);
    assert!(s.p("out/src/readme.txt").exists());
    assert!(!s.p("out/src/deep/a/b/c/d/e/leaf.bin").exists(), "excluded");
    let z = s.p("c.zip").to_string_lossy().to_string();
    assert_eq!(crate::cli::run(&a(&["c", &t, &z, "-p", "pw"])), 0);
    assert_eq!(crate::cli::run(&a(&["hash", &z])), 0);
    assert_eq!(crate::cli::run(&a(&["x", &s.p("missing.zip").to_string_lossy()])), 1);
    assert_eq!(crate::cli::run(&a(&["bogus"])), 1);
}



// ---------------------------------------------------------------------------
// Data safety regressions (1.0.1 review)
// ---------------------------------------------------------------------------

/// Every file under `root` (relative, `/`-separated), skipping `inside`.
fn files_outside(root: &Path, inside: &Path) -> Vec<String> {
    fn walk(base: &Path, dir: &Path, inside: &Path, out: &mut Vec<String>) {
        for e in fs::read_dir(dir).into_iter().flatten().flatten() {
            let p = e.path();
            if p.starts_with(inside) {
                continue;
            }
            out.push(p.strip_prefix(base).unwrap().to_string_lossy().replace('\\', "/"));
            if p.is_dir() && !crate::safety::is_link(&p) {
                walk(base, &p, inside, out);
            }
        }
    }
    let mut out = Vec::new();
    walk(root, root, inside, &mut out);
    out.sort();
    out
}

#[test]
fn overwrite_keeps_the_old_file_when_the_new_one_fails() {
    let s = Scratch::new("overwrite-safe");
    // A stored entry whose data no longer matches its checksum.
    let marker = b"NEW-CONTENT-THAT-GETS-DAMAGED-0123456789";
    let target = s.p("damaged.zip");
    write_zip_file(&target, &[RawEntry::stored("doc.txt", marker), RawEntry::stored("ok.txt", b"fine")]);
    let mut bytes = fs::read(&target).unwrap();
    let at = bytes.windows(marker.len()).position(|w| w == marker).unwrap();
    bytes[at + 5] ^= 0x55;
    fs::write(&target, &bytes).unwrap();

    let out = s.p("out");
    fs::create_dir_all(&out).unwrap();
    fs::write(out.join("doc.txt"), b"the user's own precious file").unwrap();
    let rep = extract_all(&target, &out, None).unwrap();
    assert_eq!(rep.errors.len(), 1, "{rep:?}");
    assert_eq!(
        fs::read(out.join("doc.txt")).unwrap(),
        b"the user's own precious file",
        "a failed replacement must not destroy the existing file"
    );
    assert_eq!(fs::read(out.join("ok.txt")).unwrap(), b"fine");

    // The same with a wrong password on a stream format (7z, aborts): the
    // old file survives.
    let src = s.p("src");
    fs::create_dir_all(&src).unwrap();
    fs::write(src.join("doc.txt"), b"secret new").unwrap();
    let sz = s.p("enc.7z");
    make(&sz, &[src.join("doc.txt")], &CreateOptions { password: Some("right".into()), ..opts(Format::SevenZ) });
    let r = extract_all(&sz, &out, Some("wrong"));
    assert!(r.is_err(), "{r:?}");
    assert_eq!(fs::read(out.join("doc.txt")).unwrap(), b"the user's own precious file");

    // Cancelling while replacing keeps the old file too.
    let mut rd = formats::open(&s.p("enc.7z"), &OpenOptions { password: Some("right".into()), codepage: None }).unwrap();
    let ctl = Control::new();
    ctl.cancel();
    let mut o = ExtractOptions::new(&out);
    o.folder = FolderMode::Never;
    o.collision = Collision::Overwrite;
    o.password = Some("right".into());
    assert!(extract::extract(rd.as_mut(), &o, &TestPrompt::new(), &ctl).is_err());
    assert_eq!(fs::read(out.join("doc.txt")).unwrap(), b"the user's own precious file");

    // A successful replacement works, also over a read-only file.
    let mut perm = fs::metadata(out.join("doc.txt")).unwrap().permissions();
    perm.set_readonly(true);
    fs::set_permissions(out.join("doc.txt"), perm).unwrap();
    extract_all(&sz, &out, Some("right")).unwrap();
    assert_eq!(fs::read(out.join("doc.txt")).unwrap(), b"secret new");
    let left: Vec<String> = fs::read_dir(&out).unwrap().flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect();
    assert!(!left.iter().any(|n| n.contains(".archiveforge-") || n.ends_with(".part")), "{left:?}");
}

#[test]
fn replacing_a_link_in_the_destination_never_writes_through_it() {
    let s = Scratch::new("overwrite-link");
    let elsewhere = s.p("elsewhere");
    fs::create_dir_all(&elsewhere).unwrap();
    fs::write(elsewhere.join("victim.txt"), b"untouched").unwrap();
    let out = s.p("out");
    fs::create_dir_all(&out).unwrap();
    // A file symlink needs privileges; a junction does not.
    let file_link = std::os::windows::fs::symlink_file(elsewhere.join("victim.txt"), out.join("a.txt")).is_ok();
    let junction = std::process::Command::new("cmd")
        .args(["/C", "mklink", "/J"])
        .arg(out.join("b.txt"))
        .arg(&elsewhere)
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);
    let target = s.p("l.zip");
    write_zip_file(&target, &[RawEntry::stored("a.txt", b"new a"), RawEntry::stored("b.txt", b"new b")]);
    let rep = extract_all(&target, &out, None).unwrap();
    assert_eq!(fs::read(elsewhere.join("victim.txt")).unwrap(), b"untouched");
    assert_eq!(fs::read_dir(&elsewhere).unwrap().count(), 1, "nothing written into the link's target");
    if file_link {
        assert!(!out.join("a.txt").is_symlink());
        assert_eq!(fs::read(out.join("a.txt")).unwrap(), b"new a");
    }
    if junction {
        assert_eq!(fs::read(out.join("b.txt")).unwrap(), b"new b", "{rep:?}");
    }
}

#[test]
fn windows_escape_shapes_stay_inside() {
    let s = Scratch::new("escape-shapes");
    let deep = format!("{}/deep.txt", vec!["d123456789"; 40].join("/"));
    let names: Vec<String> = [
        "..\\..\\evil1.txt",
        "a/..\\..\\..\\evil2.txt",
        "a\\../..\\evil3.txt",
        "..  ./evil4.txt",
        ". ./evil5.txt",
        " ../evil6.txt",
        "..\u{0}/evil7.txt",
        "\\\\?\\C:\\evil8.txt",
        "\\\\.\\C:\\evil9.txt",
        "//?/D:/evil10.txt",
        "C:evil11.txt",
        "D:\\evil12.txt",
        "/evil13.txt",
        "\\evil14.txt",
        "\u{FF0E}\u{FF0E}/fullwidth-dots.txt",
        "CON",
        "con.txt",
        "NUL.tar.gz",
        "COM1.log",
        "lpt9",
        "AUX .txt",
        "CONIN$",
        "file.txt:hidden-stream",
        "data::$DATA",
        "PROGRA~1/short-name.txt",
        "trailing. . ",
        "Case.txt",
        "case.TXT",
        "same",
        "same/inner.txt",
    ]
    .iter()
    .map(|n| n.to_string())
    .chain([deep.clone()])
    .collect();
    let mut entries: Vec<RawEntry> = names.iter().map(|n| RawEntry::raw_name(n.as_bytes().to_vec(), n.as_bytes())).collect();
    // A folder entry then a file entry with the same name.
    entries.push(RawEntry::stored("dirfirst/", b""));
    entries.push(RawEntry::stored("dirfirst", b"file after folder"));
    let target = s.p("shapes.zip");
    write_zip_file(&target, &entries);
    let out = s.p("dest").join("out");
    let rep = extract_all(&target, &out, None);
    assert_no_escape(&s.0, &out);
    let outside = files_outside(&s.0, &out);
    assert_eq!(outside, ["dest", "shapes.zip"], "only the archive and the destination exist");
    if let Ok(rep) = &rep {
        assert!(rep.blocked.len() >= 13, "{:?}", rep.blocked);
    }
    // The tree holds no device names, streams or names Windows would alter.
    let tree = read_tree(&out);
    for k in tree.keys() {
        for c in k.split('/') {
            let up = c.to_ascii_uppercase();
            let base = up.split('.').next().unwrap().trim_end();
            assert!(!["CON", "NUL", "AUX", "PRN", "COM1", "LPT9", "CONIN$"].contains(&base), "{k}");
            assert!(!c.contains(':') && !c.ends_with('.') && !c.ends_with(' '), "{k}");
        }
    }
    assert!(tree.keys().any(|k| k.ends_with("deep.txt")), "long paths extract");
    assert!(tree.contains_key("\u{FF0E}\u{FF0E}/fullwidth-dots.txt"));

    // The same names in a tar (with links and hard links among them).
    let mut t: Vec<(&str, u8, &str, &[u8])> = names
        .iter()
        .filter(|n| n.len() < 100 && !n.contains('\u{0}'))
        .map(|n| (n.as_str(), b'0', "", n.as_bytes()))
        .collect();
    t.push(("hl-abs", b'1', "C:/Windows/win.ini", b""));
    t.push(("hl-up", b'1', "../../../evil-hard", b""));
    t.push(("sl", b'2', "\\\\?\\C:\\", b""));
    t.push(("sl/evil-through.txt", b'0', "", b"x"));
    let tar = raw_tar(&t);
    fs::write(s.p("shapes.tar"), &tar).unwrap();
    let out2 = s.p("dest").join("out2");
    let _ = extract_all(&s.p("shapes.tar"), &out2, None);
    assert_no_escape(&s.0, &s.p("dest"));
    assert_eq!(files_outside(&s.0, &s.p("dest")), ["shapes.tar", "shapes.zip"]);
    assert!(!out2.join("sl").is_symlink());
}

#[test]
fn sevenz_link_entries_are_not_created() {
    use sevenz_rust2::{ArchiveEntry, ArchiveWriter};
    let s = Scratch::new("7zlink");
    let target = s.p("l.7z");
    {
        let mut w = ArchiveWriter::create(&target).unwrap();
        let mut link = ArchiveEntry::new_file("link");
        link.has_windows_attributes = true;
        link.windows_attributes = 0x8000 | (0o120777 << 16) | 0x20;
        w.push_archive_entry(link, Some(std::io::Cursor::new(b"../../../Windows".to_vec()))).unwrap();
        let mut rp = ArchiveEntry::new_file("reparse");
        rp.has_windows_attributes = true;
        rp.windows_attributes = 0x400;
        w.push_archive_entry(rp, Some(std::io::Cursor::new(b"C:\\Windows".to_vec()))).unwrap();
        w.push_archive_entry(ArchiveEntry::new_file("ok.txt"), Some(std::io::Cursor::new(b"ok".to_vec()))).unwrap();
        w.finish().unwrap();
    }
    let out = s.p("out");
    let rep = extract_all(&target, &out, None).unwrap();
    assert_eq!(rep.links.len(), 2, "{rep:?}");
    assert!(!out.join("link").exists() && !out.join("reparse").exists());
    assert_eq!(fs::read(out.join("ok.txt")).unwrap(), b"ok");
}

#[test]
fn delete_after_only_when_everything_was_extracted() {
    let s = Scratch::new("delete-after");
    let target = s.p("a.zip");
    write_zip_file(&target, &[RawEntry::stored("a.txt", b"a"), RawEntry::stored("b.txt", b"b")]);
    let out = s.p("out");
    fs::create_dir_all(&out).unwrap();
    fs::write(out.join("a.txt"), b"kept").unwrap();
    let mut r = formats::open(&target, &OpenOptions::default()).unwrap();
    let mut o = ExtractOptions::new(&out);
    o.folder = FolderMode::Never;
    o.collision = Collision::Skip;
    let rep = extract::extract(r.as_mut(), &o, &TestPrompt::new(), &Control::new()).unwrap();
    assert_eq!(rep.skipped_existing, 1);
    assert!(!extract::complete(&rep, &o), "a skipped item keeps the archive");
    o.collision = Collision::Overwrite;
    let rep = extract::extract(r.as_mut(), &o, &TestPrompt::new(), &Control::new()).unwrap();
    assert!(extract::complete(&rep, &o));
    o.base = Some("sub".into());
    assert!(!extract::complete(&rep, &o), "part of the archive keeps it");
    o.base = None;
    o.only = Some(vec![0]);
    assert!(!extract::complete(&rep, &o));

    // Through the job: the archive is not recycled when an item was skipped.
    let job = crate::jobs::JobKind::Extract {
        archive: target.clone(),
        opts: ExtractOptions { collision: Collision::Skip, ..ExtractOptions { folder: FolderMode::Never, ..ExtractOptions::new(&out) } },
        delete_after: true,
        open_after: false,
    };
    crate::jobs::run(&job, &TestPrompt::new(), &Control::new(), &crate::jobs::PasswordPolicy::default()).unwrap();
    assert!(target.exists(), "the archive must stay when not everything was extracted");
}

#[test]
fn rewriting_never_drops_links_or_renamed_items() {
    let s = Scratch::new("update-lossless");
    let p = TestPrompt::new();
    let src = s.p("new.txt");
    fs::write(&src, b"n").unwrap();
    let (items, _) = create::plan(&[src], &opts(Format::Tar)).unwrap();
    for (name, tar) in [
        ("links.tar", raw_tar(&[("a.txt", b'0', "", b"a"), ("ln", b'2', "a.txt", b"")])),
        ("colon.tar", raw_tar(&[("a:b.txt", b'0', "", b"a")])),
        ("case.tar", raw_tar(&[("A.txt", b'0', "", b"1"), ("a.txt", b'0', "", b"2")])),
        ("unsafe.tar", raw_tar(&[("../up.txt", b'0', "", b"1"), ("ok.txt", b'0', "", b"2")])),
    ] {
        let target = s.p(name);
        fs::write(&target, &tar).unwrap();
        let r = crate::update::rewrite(&target, &items, None, &[], &opts(Format::Tar), None, &p, &Control::new());
        assert!(r.is_err(), "{name}: {r:?}");
        assert_eq!(fs::read(&target).unwrap(), tar, "{name} left unchanged");
    }
    // "./" prefixes (tar czf x.tgz ./dir) are fine.
    let target = s.p("dot.tar");
    fs::write(&target, raw_tar(&[("./", b'5', "", b""), ("./d/a.txt", b'0', "", b"a")])).unwrap();
    crate::update::rewrite(&target, &items, None, &[], &opts(Format::Tar), None, &p, &Control::new()).unwrap();
    let got = files_only(&read_tree(&{
        let out = s.p("dot-out");
        extract_all(&target, &out, None).unwrap();
        out
    }));
    assert_eq!(got.keys().collect::<Vec<_>>(), ["d/a.txt", "new.txt"]);
}

#[test]
fn convert_reports_items_it_could_not_carry_over() {
    let s = Scratch::new("convert-lossy");
    let marker = b"DATA-THAT-WILL-BE-DAMAGED-IN-THE-SOURCE";
    let src = s.p("src.zip");
    write_zip_file(&src, &[RawEntry::stored("bad.txt", marker), RawEntry::stored("good.txt", b"good")]);
    let mut bytes = fs::read(&src).unwrap();
    let at = bytes.windows(marker.len()).position(|w| w == marker).unwrap();
    bytes[at] ^= 1;
    fs::write(&src, &bytes).unwrap();
    let made = crate::convert::convert(&src, &s.p("dst.7z"), &opts(Format::SevenZ), None, &TestPrompt::new(), &Control::new()).unwrap();
    assert!(made.skipped.iter().any(|m| m.starts_with("bad.txt")), "{:?}", made.skipped);
    // So the job keeps the original.
    let job = crate::jobs::JobKind::Convert {
        src: src.clone(),
        target: s.p("dst2.7z"),
        opts: opts(Format::SevenZ),
        password: None,
        delete_after: true,
    };
    crate::jobs::run(&job, &TestPrompt::new(), &Control::new(), &crate::jobs::PasswordPolicy::default()).unwrap();
    assert!(src.exists());
}

#[test]
fn cp1256_names_win_over_cp437() {
    // Short Arabic / Kurdish names written by old Windows tools.
    for set in [
        &["ملف.txt"][..],
        &["كتاب"],
        &["صورة.jpg"],
        &["چاپ.doc"],
        &["گچ پژ"],
        &["تقرير 2024.xlsx", "ك.txt"],
    ] {
        let enc: Vec<Vec<u8>> = set.iter().filter_map(|n| crate::codepage::encode(n, 1256)).collect();
        if enc.is_empty() {
            continue;
        }
        let cp = crate::codepage::detect(enc.iter().map(|v| v.as_slice()));
        assert_eq!(cp, 1256, "{set:?}");
    }
    // A zip without the UTF-8 flag, as Windows' "Send to compressed folder"
    // made them on Arabic systems.
    let s = Scratch::new("cp1256");
    let name = "ملفات/تقرير.txt";
    let target = s.p("old.zip");
    write_zip_file(&target, &[RawEntry::raw_name(crate::codepage::encode(name, 1256).unwrap(), b"x")]);
    let r = formats::open(&target, &OpenOptions::default()).unwrap();
    assert_eq!(r.info().entries[0].path, name);
    assert_eq!(r.info().codepage, Some(1256));
    // UTF-8 names without the flag are still UTF-8.
    let target = s.p("utf8.zip");
    write_zip_file(&target, &[RawEntry::raw_name("وێنەی هەولێر.txt".as_bytes().to_vec(), b"x")]);
    let r = formats::open(&target, &OpenOptions::default()).unwrap();
    assert_eq!(r.info().entries[0].path, "وێنەی هەولێر.txt");
}

#[test]
fn hostile_names_fuzz_never_escape() {
    let s = Scratch::new("name-fuzz");
    let tokens = [
        "..", ".", " ", "\\", "/", ":", "CON", "nul", "COM1", "~1", "PROGRA~1", "\u{FF0E}", "\u{2024}", "a", "b.txt",
        "\u{202E}", "C:", "\\\\?\\", "$DATA", "*", "?", "\u{0}", "\t", "．", "\u{200D}", "..\\", "../", "...",
    ];
    let mut seed = 0xA5A5_1234_DEAD_BEEFu64;
    for round in 0..40 {
        let mut entries = Vec::new();
        let mut tar_names: Vec<String> = Vec::new();
        for i in 0..25 {
            let n = 1 + (rng(&mut seed) % 7) as usize;
            let mut name = String::new();
            for _ in 0..n {
                name.push_str(tokens[(rng(&mut seed) as usize) % tokens.len()]);
            }
            name.push_str(&format!("evil{i}"));
            if name.len() < 99 && !name.contains('\u{0}') {
                tar_names.push(name.clone());
            }
            entries.push(RawEntry::raw_name(name.into_bytes(), b"x"));
        }
        let z = s.p(&format!("f{round}.zip"));
        write_zip_file(&z, &entries);
        let out = s.p("dest").join(format!("z{round}"));
        let _ = extract_all(&z, &out, None);
        let t = s.p(&format!("f{round}.tar"));
        let tar_entries: Vec<(&str, u8, &str, &[u8])> = tar_names
            .iter()
            .enumerate()
            .map(|(i, n)| (n.as_str(), if i % 5 == 4 { b'1' } else { b'0' }, if i % 5 == 4 { tar_names[0].as_str() } else { "" }, &b"x"[..]))
            .collect();
        fs::write(&t, raw_tar(&tar_entries)).unwrap();
        let out2 = s.p("dest").join(format!("t{round}"));
        let _ = extract_all(&t, &out2, None);
        let outside: Vec<String> = files_outside(&s.0, &s.p("dest"))
            .into_iter()
            .filter(|n| !n.starts_with('f') && n != "dest")
            .collect();
        assert!(outside.is_empty(), "round {round}: {outside:?}");
        let in_dest: Vec<String> = files_outside(&s.p("dest"), &s.p("dest").join("__none__"))
            .into_iter()
            .filter(|n| !n.starts_with('z') && !n.starts_with('t'))
            .collect();
        assert!(in_dest.is_empty(), "round {round}: {in_dest:?}");
    }
}

#[test]
fn temp_files_of_a_crashed_run_are_removed_at_the_next_start() {
    let s = Scratch::new("stale-temp");
    // A process that has ended: its id is free (or reused, which keeps the folder).
    let mut child = std::process::Command::new("cmd").args(["/C", "exit"]).spawn().unwrap();
    let dead = child.id();
    child.wait().unwrap();
    let orphan = s.p(&format!("open-{dead}-0-1796500000"));
    fs::create_dir_all(&orphan).unwrap();
    fs::write(orphan.join("decrypted secret.txt"), b"plain text from a protected archive").unwrap();
    let mine = s.p(&format!("preview-{}-0-1796500000", std::process::id()));
    fs::create_dir_all(&mine).unwrap();
    assert!(!crate::sys::process_alive(dead) || dead == 0);
    assert!(crate::sys::process_alive(std::process::id()));
    crate::sys::clean_stale_temp_in(&s.0);
    assert!(!orphan.exists(), "a dead run's files are removed");
    assert!(mine.exists(), "this run's files stay");
}

/// Cancel latency on a large archive: `ARCHIVEFORGE_BENCH=<archive> cargo
/// test --release -- --ignored cancel_latency --nocapture`.
#[test]
#[ignore]
fn cancel_latency() {
    let Some(path) = std::env::var_os("ARCHIVEFORGE_BENCH").map(PathBuf::from) else { return };
    let s = Scratch::new("cancel-bench");
    let mut r = formats::open(&path, &OpenOptions::default()).unwrap();
    let ctl = Control::new();
    let c2 = ctl.clone();
    let when = std::sync::Arc::new(Mutex::new(None));
    let w2 = when.clone();
    let t = std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_secs(2));
        *w2.lock().unwrap() = Some(std::time::Instant::now());
        c2.cancel();
    });
    let mut o = ExtractOptions::new(s.p("out"));
    o.collision = Collision::Overwrite;
    let res = extract::extract(r.as_mut(), &o, &TestPrompt::new(), &ctl);
    let latency = when.lock().unwrap().map(|w| w.elapsed());
    t.join().unwrap();
    eprintln!("result {:?}, done {} MB, cancel latency {latency:?}", res.map(|_| ()), ctl.done() >> 20);
    let left = read_tree(&s.p("out"));
    assert!(left.values().all(|v| v.is_none()), "no files left: {:?}", left.keys().collect::<Vec<_>>());
}

// ---------------------------------------------------------------------------
// Regressions from the 1.1.0 review
// ---------------------------------------------------------------------------

/// Extracts everything straight into `dest` with the given collision rule.
fn extract_with(archive: &Path, dest: &Path, collision: Collision) -> extract::Report {
    let mut r = formats::open(archive, &OpenOptions::default()).unwrap();
    let mut o = ExtractOptions::new(dest);
    o.folder = FolderMode::Never;
    o.collision = collision;
    extract::extract(r.as_mut(), &o, &TestPrompt::new(), &Control::new()).unwrap()
}

#[test]
#[allow(clippy::permissions_set_readonly_false)]
fn downloaded_mark_reaches_read_only_files_and_dates_stay() {
    use std::os::windows::fs::OpenOptionsExt;
    let s = Scratch::new("motw-ro");
    let src = s.p("tool.js");
    fs::write(&src, b"alert(1)").unwrap();
    let old = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_500_000_000);
    fs::OpenOptions::new().write(true).open(&src).unwrap().set_modified(old).unwrap();
    let mut p = fs::metadata(&src).unwrap().permissions();
    p.set_readonly(true);
    fs::set_permissions(&src, p.clone()).unwrap();
    // 7z stores the read-only attribute.
    let target = s.p("download.7z");
    make(&target, std::slice::from_ref(&src), &opts(Format::SevenZ));
    p.set_readonly(false);
    fs::set_permissions(&src, p).unwrap();
    fs::write(format!("{}:Zone.Identifier", target.display()), "[ZoneTransfer]\r\nZoneId=3\r\n").unwrap();
    extract_all(&target, &s.p("out"), None).unwrap();
    let got = s.p("out/tool.js");
    let m = fs::metadata(&got).unwrap();
    assert!(m.permissions().readonly());
    let mark = fs::read_to_string(format!("{}:Zone.Identifier", got.display())).expect("the mark must be there");
    assert!(mark.contains("ZoneId=3"));
    assert_eq!(crate::util::unix_of(m.modified().unwrap()), 1_500_000_000, "the mark must not change the date");
    let mut p = m.permissions();
    p.set_readonly(false);
    fs::set_permissions(&got, p).unwrap();

    // A file that is open in another program is reported; the others go on.
    let tar = s.p("t.tar");
    fs::write(&tar, raw_tar(&[("a.txt", b'0', "", b"1"), ("b.txt", b'0', "", b"2"), ("c.txt", b'0', "", b"3")])).unwrap();
    let out = s.p("busy");
    fs::create_dir_all(&out).unwrap();
    fs::write(out.join("b.txt"), b"in use").unwrap();
    let lock = fs::OpenOptions::new().read(true).share_mode(0).open(out.join("b.txt")).unwrap();
    let rep = extract_with(&tar, &out, Collision::Overwrite);
    assert_eq!((rep.files, rep.errors.len()), (2, 1), "{rep:?}");
    drop(lock);
    assert_eq!(fs::read(out.join("b.txt")).unwrap(), b"in use");
    assert_eq!(fs::read(out.join("c.txt")).unwrap(), b"3");
}

#[test]
fn gz_files_in_several_pieces_unpack() {
    let s = Scratch::new("gz-members");
    let gz = |d: &[u8]| {
        let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        e.write_all(d).unwrap();
        e.finish().unwrap()
    };
    // As rotated logs and bgzip files are: the recorded size is only that
    // of the last piece (here 0).
    let mut bytes = gz(b"first half, ");
    bytes.extend(gz(b"second half"));
    bytes.extend(gz(b""));
    let target = s.p("log.txt.gz");
    fs::write(&target, bytes).unwrap();
    extract_all(&target, &s.p("out"), None).unwrap();
    assert_eq!(fs::read(s.p("out/log.txt")).unwrap(), b"first half, second half");
    let mut r = formats::open(&target, &OpenOptions::default()).unwrap();
    let t = extract::test(r.as_mut(), None, &TestPrompt::new(), &Control::new()).unwrap();
    assert!(t.ok(), "{t:?}");
}

#[test]
fn one_unreadable_zip_item_does_not_stop_the_others() {
    let s = Scratch::new("zip-partial");
    let target = s.p("mixed.zip");
    // Method 1 ("Shrink") cannot be read; one name appears twice.
    let odd = RawEntry { method: 1, ..RawEntry::stored("old.txt", b"shrunk") };
    write_zip_file(
        &target,
        &[RawEntry::stored("a.txt", b"a"), odd, RawEntry::stored("two.txt", b"first"), RawEntry::stored("two.txt", b"second one"), RawEntry::stored("z.txt", b"z")],
    );
    let rep = extract_with(&target, &s.p("out"), Collision::Skip);
    assert_eq!(rep.files, 3, "{rep:?}");
    let failed: Vec<&str> = rep.errors.iter().map(|(p, _)| p.as_str()).collect();
    assert_eq!(failed, ["old.txt", "two.txt"], "every missing item is reported");
    assert_eq!(fs::read(s.p("out/two.txt")).unwrap(), b"second one");
    assert_eq!(fs::read(s.p("out/z.txt")).unwrap(), b"z");
    let mut r = formats::open(&target, &OpenOptions::default()).unwrap();
    let t = extract::test(r.as_mut(), None, &TestPrompt::new(), &Control::new()).unwrap();
    assert_eq!((t.files, t.failed.len()), (3, 2));
}

#[test]
fn names_that_clash_on_windows_are_both_kept() {
    let s = Scratch::new("case-clash");
    let tar = s.p("linux.tar");
    let entries: &[(&str, u8, &str, &[u8])] =
        &[("Read.txt", b'0', "", b"upper"), ("read.txt", b'0', "", b"lower"), ("log", b'0', "", b"old"), ("log", b'0', "", b"new")];
    fs::write(&tar, raw_tar(entries)).unwrap();
    for (n, c) in [Collision::Overwrite, Collision::Skip].into_iter().enumerate() {
        let out = s.p(&format!("out{n}"));
        let rep = extract_with(&tar, &out, c);
        assert_eq!((rep.renamed, rep.skipped_existing), (1, 0), "{c:?}: {rep:?}");
        assert_eq!(fs::read(out.join("Read.txt")).unwrap(), b"upper", "{c:?}");
        assert_eq!(fs::read(out.join("read (2).txt")).unwrap(), b"lower", "{c:?}");
        // The later copy in a tar is the newer version.
        assert_eq!(fs::read(out.join("log")).unwrap(), b"new", "{c:?}");
    }
}

#[test]
fn hard_links_work_when_a_sub_folder_is_extracted() {
    let s = Scratch::new("hardlink-base");
    let tar = s.p("h.tar");
    fs::write(&tar, raw_tar(&[("./d/a.txt", b'0', "", b"data"), ("./d/b.txt", b'1', "./d/a.txt", b"")])).unwrap();
    let mut r = formats::open(&tar, &OpenOptions::default()).unwrap();
    assert_eq!(r.info().entries[0].path, "d/a.txt", "\"./\" is not a folder");
    let mut o = ExtractOptions::new(s.p("out"));
    o.folder = FolderMode::Never;
    o.base = Some("d".into());
    let rep = extract::extract(r.as_mut(), &o, &TestPrompt::new(), &Control::new()).unwrap();
    assert!(rep.errors.is_empty(), "{rep:?}");
    assert_eq!(fs::read(s.p("out/b.txt")).unwrap(), b"data");
    // "tar czf x.tgz ." with several items still gets a folder of its own.
    let many = s.p("many.tar");
    fs::write(&many, raw_tar(&[("./", b'5', "", b""), ("./a", b'0', "", b"1"), ("./b", b'0', "", b"2")])).unwrap();
    let mut r = formats::open(&many, &OpenOptions::default()).unwrap();
    let rep = extract::extract(r.as_mut(), &ExtractOptions::new(s.p("smart")), &TestPrompt::new(), &Control::new()).unwrap();
    assert_eq!(rep.dest, s.p("smart").join("many"));
}

#[test]
fn a_cancelled_password_leaves_no_empty_folder() {
    let s = Scratch::new("pw-folder");
    let src = sample_tree(&s.0);
    let target = s.p("locked.zip");
    make(&target, &[src.join("readme.txt"), src.join("deep")], &CreateOptions { password: Some("pw".into()), ..opts(Format::Zip) });
    let dest = s.p("dest");
    let mut r = formats::open(&target, &OpenOptions::default()).unwrap();
    let e = extract::extract(r.as_mut(), &ExtractOptions::new(&dest), &TestPrompt::with_passwords(&["wrong"]), &Control::new());
    assert!(matches!(e, Err(ArcError::WrongPassword)), "{e:?}");
    assert_eq!(fs::read_dir(&dest).unwrap().count(), 0);
}

#[test]
fn a_new_split_set_replaces_the_old_one_only_when_complete() {
    let s = Scratch::new("split-replace");
    let big = s.p("big.bin");
    let small = s.p("small.bin");
    fs::write(&big, content_for("x.bin")).unwrap();
    fs::write(&small, &content_for("x.bin")[..100_000]).unwrap();
    let o = CreateOptions { split: Some(64 * 1024), level: 0, ..opts(Format::Zip) };
    let target = s.p("set.zip");
    assert!(make(&target, std::slice::from_ref(&big), &o).files.len() >= 5);
    let before = files_only(&read_tree(&s.0));
    // Cancelled: every part of the old set is as it was.
    let (items, _) = create::plan(std::slice::from_ref(&small), &o).unwrap();
    let ctl = Control::new();
    let mut w = crate::multivol::VolumeWriter::new(&target, 64 * 1024).unwrap();
    w.write_all(&[7u8; 100_000]).unwrap();
    w.discard();
    ctl.cancel();
    assert!(create::create(&target, &items, &o, &ctl).is_err());
    assert_eq!(files_only(&read_tree(&s.0)), before);
    // Complete: no part of the old, longer set is left to be read with it.
    let made = make(&target, std::slice::from_ref(&small), &o);
    assert_eq!(made.files.len(), 2);
    let rep = extract_with(&made.files[0], &s.p("out"), Collision::Skip);
    assert_eq!((rep.files, rep.errors.len()), (1, 0));
    assert_eq!(fs::read(s.p("out/small.bin")).unwrap(), fs::read(&small).unwrap());
    assert!(!s.p("set.zip.003").exists());
}

#[test]
fn locked_files_are_left_out_and_reported() {
    use std::os::windows::fs::OpenOptionsExt;
    let s = Scratch::new("locked");
    let dir = s.p("docs");
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("free.txt"), b"free").unwrap();
    fs::write(dir.join("locked.txt"), b"locked").unwrap();
    let lock = fs::OpenOptions::new().read(true).share_mode(0).open(dir.join("locked.txt")).unwrap();
    for f in [Format::Zip, Format::SevenZ, Format::TarGz] {
        let target = s.p(&format!("l.{}", f.extension()));
        let made = make(&target, std::slice::from_ref(&dir), &opts(f));
        assert_eq!(made.unreadable, 1, "{f}");
        assert!(made.skipped[0].starts_with("docs/locked.txt"), "{:?}", made.skipped);
        let out = s.p(&format!("out-{f}"));
        extract_all(&target, &out, None).unwrap();
        assert_eq!(files_only(&read_tree(&out)).into_iter().collect::<Vec<_>>(), [("docs/free.txt".to_string(), b"free".to_vec())]);
        // The same when adding to an archive.
        let (items, _) = create::plan(std::slice::from_ref(&dir), &opts(f)).unwrap();
        let made = crate::update::rewrite(&target, &items, None, &[], &opts(f), None, &TestPrompt::new(), &Control::new()).unwrap();
        assert_eq!(made.unreadable, 1, "{f}");
    }
    // Only locked files: an error with the reason, and no archive.
    let e = create::plan(&[dir.join("locked.txt")], &opts(Format::Zip)).map(|(i, _)| create::create(&s.p("none.zip"), &i, &opts(Format::Zip), &Control::new()));
    assert!(e.unwrap().unwrap_err().to_string().contains("locked.txt"));
    assert!(!s.p("none.zip").exists());
    drop(lock);
}

#[test]
fn same_names_from_two_folders_and_whole_drives_get_usable_names() {
    let s = Scratch::new("same-name");
    for d in ["one", "two"] {
        fs::create_dir_all(s.p(d)).unwrap();
        fs::write(s.p(d).join("Report.txt"), d).unwrap();
    }
    for f in [Format::Zip, Format::SevenZ, Format::Tar] {
        let target = s.p(&format!("both.{}", f.extension()));
        make(&target, &[s.p("one/Report.txt"), s.p("two/Report.txt")], &opts(f));
        let out = s.p(&format!("out-{f}"));
        extract_all(&target, &out, None).unwrap();
        assert_eq!(fs::read(out.join("Report.txt")).unwrap(), b"one", "{f}");
        assert_eq!(fs::read(out.join("Report (2).txt")).unwrap(), b"two", "{f}");
    }
    assert_eq!(create::suggest_name(&[PathBuf::from("Q:\\")], Format::Zip), PathBuf::from("Q:\\Q.zip"));
}

/// A file that grows while it is read must not break a tar.
#[test]
fn growing_files_keep_a_tar_whole() {
    let s = Scratch::new("growing");
    let dir = s.p("logs");
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("a.log"), vec![b'x'; 30_000_000]).unwrap();
    fs::write(dir.join("b.txt"), b"after").unwrap();
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let (s2, log) = (stop.clone(), dir.join("a.log"));
    let writer = std::thread::spawn(move || {
        let mut f = fs::OpenOptions::new().append(true).open(log).unwrap();
        while !s2.load(Ordering::SeqCst) {
            f.write_all(&[b'y'; 10_000]).unwrap();
        }
    });
    let target = s.p("logs.tar");
    let r = create::plan(&[dir], &opts(Format::Tar)).map(|(i, _)| create::create(&target, &i, &opts(Format::Tar), &Control::new()));
    stop.store(true, Ordering::SeqCst);
    writer.join().unwrap();
    r.unwrap().unwrap();
    let rep = extract_with(&target, &s.p("out"), Collision::Skip);
    assert_eq!(rep.files, 2);
    assert_eq!(fs::read(s.p("out/logs/b.txt")).unwrap(), b"after");
}

#[test]
fn legacy_names_can_be_removed_and_their_code_page_chosen() {
    let s = Scratch::new("legacy-change");
    let target = s.p("old.zip");
    let enc = |n: &str| crate::codepage::encode(n, 1256).unwrap();
    write_zip_file(
        &target,
        &[RawEntry::raw_name(enc("ملفات/تقرير.txt"), b"1"), RawEntry::raw_name(enc("ملفات/صورة.jpg"), b"2")],
    );
    let p = TestPrompt::new();
    let new = s.p("هەولێر.txt");
    fs::write(&new, b"3").unwrap();
    let (items, _) = create::plan(&[new], &opts(Format::Zip)).unwrap();
    crate::update::rewrite(&target, &items, None, &["ملفات/صورة.jpg".into()], &opts(Format::Zip), None, &p, &Control::new()).unwrap();
    let r = formats::open(&target, &OpenOptions::default()).unwrap();
    let names: Vec<&str> = r.info().entries.iter().map(|e| e.path.as_str()).collect();
    assert_eq!(names, ["ملفات/تقرير.txt", "هەولێر.txt"], "removed, and the other name still reads right");
    // Nothing to remove is an error, not "updated".
    let before = fs::read(&target).unwrap();
    assert!(crate::update::rewrite(&target, &[], None, &["nope".into()], &opts(Format::Zip), None, &p, &Control::new()).is_err());
    assert_eq!(fs::read(&target).unwrap(), before);

    // Another code page can be chosen, for zip and tar, and extraction uses it.
    let zip = s.p("cyr.zip");
    write_zip_file(&zip, &[RawEntry::raw_name(crate::codepage::encode("Отчёт.txt", 1251).unwrap(), b"r")]);
    let mut o = ExtractOptions::new(s.p("cyr"));
    o.folder = FolderMode::Never;
    o.codepage = Some(1256);
    let job = |o: ExtractOptions| crate::jobs::JobKind::Extract { archive: zip.clone(), opts: o, delete_after: false, open_after: false };
    crate::jobs::run(&job(o.clone()), &p, &Control::new(), &Default::default()).unwrap();
    assert!(!s.p("cyr/Отчёт.txt").exists());
    o.codepage = Some(1251);
    crate::jobs::run(&job(o), &p, &Control::new(), &Default::default()).unwrap();
    assert!(s.p("cyr/Отчёт.txt").exists());
}

#[test]
fn files_added_to_an_encrypted_zip_are_encrypted() {
    let s = Scratch::new("add-encrypted");
    let src = sample_tree(&s.0);
    let target = s.p("enc.zip");
    make(&target, std::slice::from_ref(&src), &CreateOptions { password: Some("pw".into()), ..opts(Format::Zip) });
    fs::write(s.p("secret.txt"), b"secret").unwrap();
    let job = crate::jobs::JobKind::Change {
        archive: target.clone(),
        inputs: vec![s.p("secret.txt")],
        base: None,
        remove: Vec::new(),
        opts: opts(Format::Zip),
        password: None,
    };
    let before = fs::read(&target).unwrap();
    // No password: nothing is added in the clear.
    let r = crate::jobs::run(&job, &TestPrompt::new(), &Control::new(), &Default::default());
    assert!(matches!(r, Err(ArcError::NeedPassword)), "{r:?}");
    assert_eq!(fs::read(&target).unwrap(), before);
    // A mistyped one is noticed.
    let p = TestPrompt::with_passwords(&["wrong", "pw"]);
    crate::jobs::run(&job, &p, &Control::new(), &Default::default()).unwrap();
    let r = formats::open(&target, &OpenOptions::default()).unwrap();
    assert!(r.info().entries.iter().all(|e| e.is_dir() || e.encrypted));
    extract_all(&target, &s.p("out"), Some("pw")).unwrap();
    assert_eq!(fs::read(s.p("out/secret.txt")).unwrap(), b"secret");
}

#[test]
fn passwords_are_only_saved_when_ticked_and_correct() {
    let s = Scratch::new("remember");
    let src = sample_tree(&s.0);
    let target = s.p("e.zip");
    make(&target, std::slice::from_ref(&src), &CreateOptions { password: Some("right".into()), ..opts(Format::Zip) });
    let dir = s.p("data");
    let pol = crate::jobs::PasswordPolicy { remember: true, try_saved: false, dir: dir.clone() };
    let run = |tick: bool| {
        let (tx, rx) = std::sync::mpsc::channel();
        let prompt = crate::jobs::AskPrompt::new(tx, std::sync::Arc::new(|| {}), Vec::new(), Control::new());
        let job = crate::jobs::JobKind::Test { archive: target.clone(), password: None };
        std::thread::scope(|sc| {
            let h = sc.spawn(|| crate::jobs::run(&job, &prompt, &Control::new(), &pol).map(|_| ()));
            for pw in ["wrong", "right"] {
                if let crate::jobs::Ask::Password { reply, keep, .. } = rx.recv().unwrap() {
                    keep.store(tick, Ordering::SeqCst);
                    reply.send(Some(pw.into())).unwrap();
                }
            }
            h.join().unwrap().unwrap();
        });
        crate::passwords::Vault::load(&dir).passwords()
    };
    assert!(run(false).is_empty(), "not ticked: not saved");
    assert_eq!(run(true), ["right"]);
}

#[test]
fn repair_ignores_zips_inside_the_zip() {
    let s = Scratch::new("repair-nested");
    let inner = raw_zip(&[RawEntry::stored("inner.txt", b"inside")], None).remove(0);
    let mut bytes = raw_zip(&[RawEntry::stored("nested.zip", &inner), RawEntry::stored("b.txt", b"b")], None).remove(0);
    bytes.truncate(bytes.len() - 60);
    let src = s.p("cut.zip");
    fs::write(&src, bytes).unwrap();
    let rep = crate::repair::repair_zip(&src, &s.p("fixed.zip"), &Control::new()).unwrap();
    assert_eq!(rep.recovered, ["nested.zip", "b.txt"]);
    extract_all(&s.p("fixed.zip"), &s.p("out"), None).unwrap();
    assert_eq!(fs::read(s.p("out/nested.zip")).unwrap(), inner);
}

#[test]
fn big_zips_behind_a_program_list_their_files() {
    // 70,000 entries need the zip64 directory, whose stated place is wrong
    // once a self-extractor is put in front.
    let s = Scratch::new("zip64-sfx");
    let mut w = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    let o = zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
    for i in 0..70_000 {
        w.start_file(format!("{i}.txt"), o).unwrap();
    }
    w.write_all(b"last").unwrap();
    let zip = w.finish().unwrap().into_inner();
    let mut bytes = b"MZ".to_vec();
    bytes.resize(5000, 0x90);
    bytes.extend(&zip);
    for (name, data) in [("plain.zip", &zip), ("sfx.exe", &bytes)] {
        fs::write(s.p(name), data).unwrap();
        let mut r = formats::open(&s.p(name), &OpenOptions::default()).unwrap();
        assert_eq!(r.info().entries.len(), 70_000, "{name}");
        let got = formats::read_entry(r.as_mut(), 69_999, None, &s.0, 100).unwrap();
        assert_eq!(got, b"last", "{name}");
    }
}

#[test]
fn a_converted_archive_may_use_the_drive_of_its_target() {
    let s = Scratch::new("workdir");
    let near = s.p("x.7z");
    let normal = crate::sys::work_dir_for("t", 10, &near);
    assert!(normal.starts_with(crate::sys::temp_root()));
    let _ = fs::remove_dir(&normal);
    // More than any drive has: falls back to the temp folder, and extraction
    // then reports the missing space.
    let huge = crate::sys::work_dir_for("t", u64::MAX, &near);
    assert!(huge.starts_with(crate::sys::temp_root()));
    let _ = fs::remove_dir(&huge);
}

#[test]
fn removing_next_to_non_latin_names_works_in_every_format() {
    let s = Scratch::new("remove-rtl");
    let dir = s.p("d");
    fs::create_dir_all(&dir).unwrap();
    for n in ["ab.txt", "a", "وێنەی هەولێر.txt", "日本語のファイル.txt"] {
        fs::write(dir.join(n), n).unwrap();
    }
    for f in [Format::Zip, Format::SevenZ, Format::TarGz] {
        let target = s.p(&format!("r.{}", f.extension()));
        make(&target, std::slice::from_ref(&dir), &opts(f));
        // Lengths that end inside a letter of the other names.
        for gone in ["d/a", "d/ab.txt", "d/وێنەی هەولێر.txt"] {
            crate::update::rewrite(&target, &[], None, &[gone.into()], &opts(f), None, &TestPrompt::new(), &Control::new()).unwrap();
        }
        let r = formats::open(&target, &OpenOptions::default()).unwrap();
        let left: Vec<&str> = r.info().entries.iter().filter(|e| !e.is_dir()).map(|e| e.path.as_str()).collect();
        assert_eq!(left, ["d/日本語のファイル.txt"], "{f}");
    }
}

#[test]
fn absurd_dates_in_an_archive_do_not_stop_the_job() {
    let s = Scratch::new("absurd-dates");
    let target = s.p("dates.tar");
    let mut b = tar::Builder::new(fs::File::create(&target).unwrap());
    let times = [i64::MIN as u64, (-20_000_000_000i64) as u64, i64::MAX as u64, u64::MAX, 1_262_347_200];
    for (i, t) in times.iter().enumerate() {
        let mut h = tar::Header::new_gnu();
        h.set_size(4);
        h.set_mode(0o644);
        h.set_mtime(*t);
        h.set_cksum();
        b.append_data(&mut h, format!("f{i}.txt"), &b"data"[..]).unwrap();
    }
    b.into_inner().unwrap();
    for e in &formats::open(&target, &OpenOptions::default()).unwrap().info().entries {
        if let Some(m) = e.modified {
            crate::util::local_date_text(m); // as the browser shows it
            crate::util::unix_to_dos(m);
            crate::util::unix_to_filetime(m);
        }
    }
    let dest = s.p("out");
    let rep = extract_all(&target, &dest, None).unwrap();
    assert_eq!(rep.files, times.len() as u64);
    let good = fs::metadata(dest.join("f4.txt")).unwrap().modified().unwrap();
    assert!((crate::util::unix_of(good) - 1_262_347_200).abs() <= 2);
    // Such dates also survive being packed again. (Before 1970 only in release
    // builds: the tar crate's subtraction trips the debug overflow check.)
    for n in ["f0.txt", "f1.txt", "f3.txt"] {
        fs::remove_file(dest.join(n)).unwrap();
    }
    for f in [Format::Zip, Format::SevenZ, Format::TarGz] {
        make(&s.p(&format!("again.{}", f.extension())), std::slice::from_ref(&dest), &opts(f));
    }
}
