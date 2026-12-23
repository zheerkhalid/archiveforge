//! Keeping extraction inside the chosen folder, and spotting archives built
//! to fill the disk.
//!
//! Every stored path goes through [`check_path`] before anything is written:
//! absolute paths, drive letters, network paths and `..` are refused (the
//! entry is skipped and reported), and each name is made valid on Windows
//! (`:` would otherwise write a hidden alternate data stream, `CON` would
//! open a device). Folders are created one by one by [`make_dirs`], which
//! refuses to pass through a link or junction, so even a destination that
//! already contains a link cannot be used to escape. Archived symbolic links
//! are never created.

use crate::model::{ArchiveInfo, EntryKind};
use crate::util::human_size;
use std::path::{Path, PathBuf};

/// Why an entry's path cannot be used.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Blocked {
    Absolute,
    DriveOrNetwork,
    ParentDir,
    Empty,
}

impl Blocked {
    pub fn text(&self) -> &'static str {
        match self {
            Blocked::Absolute => "its path starts at the root of a drive",
            Blocked::DriveOrNetwork => "its path names a drive or a network location",
            Blocked::ParentDir => "its path climbs out of the destination folder (..)",
            Blocked::Empty => "it has no name",
        }
    }
}

const RESERVED: [&str; 4] = ["CON", "PRN", "AUX", "NUL"];

fn is_reserved(component: &str) -> bool {
    let base = component.split('.').next().unwrap_or("").trim_end().to_ascii_uppercase();
    if RESERVED.contains(&base.as_str()) || base == "CONIN$" || base == "CONOUT$" {
        return true;
    }
    for prefix in ["COM", "LPT"] {
        if let Some(rest) = base.strip_prefix(prefix) {
            let mut chars = rest.chars();
            if let (Some(c), None) = (chars.next(), chars.next()) {
                if c.is_ascii_digit() || matches!(c, '¹' | '²' | '³') {
                    return true;
                }
            }
        }
    }
    false
}

/// Makes one path component valid on Windows.
pub fn clean_component(name: &str) -> String {
    let mut out: String = name
        .chars()
        .map(|c| {
            if matches!(c, '<' | '>' | ':' | '"' | '|' | '?' | '*' | '/' | '\\') || (c as u32) < 32 {
                '_'
            } else {
                c
            }
        })
        .collect();
    // Windows drops trailing dots and spaces, which could merge two names.
    while out.ends_with('.') || out.ends_with(' ') {
        out.pop();
    }
    if out.is_empty() {
        out.push('_');
    }
    if is_reserved(&out) {
        out.insert(0, '_');
    }
    // 255 UTF-16 units per component; keep the extension.
    if out.encode_utf16().count() > 255 {
        let (stem, ext) = crate::util::split_ext(&out);
        let ext: String = ext.chars().take(20).collect();
        let mut stem: String = stem.to_string();
        while stem.encode_utf16().count() + ext.encode_utf16().count() > 255 {
            stem.pop();
        }
        out = format!("{stem}{ext}");
    }
    out
}

/// Checks a stored path and returns its cleaned components.
pub fn check_path(raw: &str) -> Result<Vec<String>, Blocked> {
    let p = raw.replace('\\', "/");
    if p.starts_with("//") {
        return Err(Blocked::DriveOrNetwork);
    }
    if p.starts_with('/') {
        return Err(Blocked::Absolute);
    }
    let bytes = p.as_bytes();
    if bytes.len() >= 2 && bytes[1] == b':' && bytes[0].is_ascii_alphabetic() {
        return Err(Blocked::DriveOrNetwork);
    }
    let mut parts = Vec::new();
    for c in p.split('/') {
        match c {
            "" | "." => continue,
            ".." => return Err(Blocked::ParentDir),
            _ => {
                // "..." and ". ." collapse to ".." on Windows after trailing
                // dots and spaces are dropped.
                if c.trim_end_matches(['.', ' ']).is_empty() {
                    return Err(Blocked::ParentDir);
                }
                parts.push(clean_component(c));
            }
        }
    }
    if parts.is_empty() {
        return Err(Blocked::Empty);
    }
    Ok(parts)
}

/// Whether a path on disk is a link, junction or other reparse point.
pub fn is_link(path: &Path) -> bool {
    match std::fs::symlink_metadata(path) {
        Ok(m) => {
            if m.file_type().is_symlink() {
                return true;
            }
            #[cfg(windows)]
            {
                use std::os::windows::fs::MetadataExt;
                m.file_attributes() & 0x400 != 0
            }
            #[cfg(not(windows))]
            {
                false
            }
        }
        Err(_) => false,
    }
}

/// Creates `root/parts...` folder by folder, refusing to go through links.
/// `root` itself must exist (it may be anything the user chose).
pub fn make_dirs(root: &Path, parts: &[String]) -> std::io::Result<PathBuf> {
    let mut cur = root.to_path_buf();
    for part in parts {
        cur.push(part);
        match std::fs::symlink_metadata(&cur) {
            Ok(m) => {
                if is_link(&cur) {
                    return Err(crate::model::tagged_io(crate::model::TagKind::Unsafe(format!(
                        "\"{}\" in the destination is a link; nothing is written through links",
                        cur.display()
                    ))));
                }
                if !m.is_dir() {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::AlreadyExists,
                        format!("\"{}\" exists and is not a folder", cur.display()),
                    ));
                }
            }
            Err(_) => std::fs::create_dir(&cur).or_else(|e| {
                if cur.is_dir() && !is_link(&cur) {
                    Ok(())
                } else {
                    Err(e)
                }
            })?,
        }
    }
    Ok(cur)
}

/// Limits that ask before a suspicious archive is extracted.
#[derive(Clone, Copy, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct Limits {
    /// Ask when the archive would expand to more than this.
    pub max_total: u64,
    /// Ask when it expands more than this many times its own size (only for
    /// totals over `ratio_floor`).
    pub max_ratio: f64,
    pub ratio_floor: u64,
    /// Ask when it holds more entries than this.
    pub max_entries: usize,
}

impl Default for Limits {
    fn default() -> Limits {
        Limits {
            max_total: 20 * 1024 * 1024 * 1024,
            max_ratio: 200.0,
            ratio_floor: 512 * 1024 * 1024,
            max_entries: 200_000,
        }
    }
}

/// Something worth asking about before extracting.
#[derive(Clone, Debug, PartialEq)]
pub enum Concern {
    /// Several zip entries share the same compressed data: the trick of
    /// the worst zip bombs. Always refused.
    Overlapping,
    HighRatio { ratio: f64, total: u64 },
    Huge { total: u64 },
    ManyEntries { count: usize },
    /// The archive holds links, which are skipped.
    Links { count: usize },
    /// Paths that try to leave the destination; those entries are skipped.
    UnsafePaths { count: usize, example: String },
}

impl Concern {
    pub fn text(&self) -> String {
        match self {
            Concern::Overlapping => "Several entries share the same compressed data. This is how the most extreme zip bombs are built, so the archive is not extracted.".into(),
            Concern::HighRatio { ratio, total } => format!(
                "It would expand to {} ({ratio:.0} times its own size). Archives built to fill a disk look like this.",
                human_size(*total)
            ),
            Concern::Huge { total } => format!("It would expand to {}.", human_size(*total)),
            Concern::ManyEntries { count } => format!("It holds {count} items."),
            Concern::Links { count } => format!(
                "It contains {count} link{} (shortcuts to other places). Links are skipped for safety.",
                if *count == 1 { "" } else { "s" }
            ),
            Concern::UnsafePaths { count, example } => format!(
                "{count} item{} would be written outside the destination folder (for example \"{example}\"). {} skipped.",
                if *count == 1 { "" } else { "s" },
                if *count == 1 { "It is" } else { "They are" }
            ),
        }
    }

    /// Whether the user must agree before going on (the rest are notices).
    pub fn needs_consent(&self) -> bool {
        matches!(
            self,
            Concern::HighRatio { .. } | Concern::Huge { .. } | Concern::ManyEntries { .. }
        )
    }

    pub fn is_fatal(&self) -> bool {
        matches!(self, Concern::Overlapping)
    }
}

/// Looks at an archive's directory (before anything is extracted). `only`
/// limits the check to selected entry ids.
pub fn assess(info: &ArchiveInfo, limits: &Limits, only: Option<&[usize]>) -> Vec<Concern> {
    let mut out = Vec::new();
    if info.overlapping {
        out.push(Concern::Overlapping);
    }
    let only: Option<std::collections::HashSet<usize>> = only.map(|o| o.iter().copied().collect());
    let selected = |id: usize| only.as_ref().map(|o| o.contains(&id)).unwrap_or(true);
    let entries: Vec<_> = info.entries.iter().filter(|e| selected(e.id)).collect();
    let total = crate::model::total_of(entries.iter().filter_map(|e| e.size));
    let packed = info.archive_size.max(1);
    let ratio = total as f64 / packed as f64;
    if total > limits.ratio_floor && ratio > limits.max_ratio {
        out.push(Concern::HighRatio { ratio, total });
    } else if total > limits.max_total {
        out.push(Concern::Huge { total });
    }
    if entries.len() > limits.max_entries {
        out.push(Concern::ManyEntries {
            count: entries.len(),
        });
    }
    let links = entries
        .iter()
        .filter(|e| e.kind == EntryKind::Symlink)
        .count();
    if links > 0 {
        out.push(Concern::Links { count: links });
    }
    let bad: Vec<_> = entries
        .iter()
        .filter(|e| match check_path(&e.path) {
            Ok(_) => false,
            // "./": the destination itself, harmless.
            Err(Blocked::Empty) => e.kind != EntryKind::Dir,
            Err(_) => true,
        })
        .collect();
    if let Some(first) = bad.first() {
        out.push(Concern::UnsafePaths {
            count: bad.len(),
            example: first.path.clone(),
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Entry;

    #[test]
    fn traversal_and_absolute_paths_are_blocked() {
        for bad in [
            "../evil.txt",
            "a/../../evil.txt",
            "..\\..\\Windows\\evil.dll",
            "/etc/passwd",
            "\\Windows\\System32\\x.dll",
            "C:/Users/Public/x.txt",
            "c:evil.txt",
            "//server/share/x",
            "\\\\server\\share\\x",
            "a/.../b",
            "a/. ./b",
        ] {
            assert!(check_path(bad).is_err(), "{bad} must be blocked");
        }
        assert_eq!(check_path("a/./b//c.txt").unwrap(), ["a", "b", "c.txt"]);
        assert_eq!(check_path("ok/x..y.txt").unwrap(), ["ok", "x..y.txt"]);
    }

    #[test]
    fn windows_names_are_made_valid() {
        assert_eq!(clean_component("notes.txt:hidden"), "notes.txt_hidden");
        assert_eq!(clean_component("CON"), "_CON");
        assert_eq!(clean_component("nul.txt"), "_nul.txt");
        assert_eq!(clean_component("com1"), "_com1");
        assert_eq!(clean_component("COM10"), "COM10");
        assert_eq!(clean_component("name. . "), "name");
        assert_eq!(clean_component("a<b>c?.txt"), "a_b_c_.txt");
        assert_eq!(clean_component("وێنە.jpg"), "وێنە.jpg");
        let long = "x".repeat(300) + ".txt";
        let c = clean_component(&long);
        assert_eq!(c.encode_utf16().count(), 255);
        assert!(c.ends_with(".txt"));
    }

    #[test]
    fn make_dirs_refuses_links() {
        let root = crate::util::scratch_dir("safety-links");
        let inside = make_dirs(&root, &["a".into(), "b".into()]).unwrap();
        assert!(inside.is_dir());
        // A junction inside the destination pointing elsewhere.
        let outside = crate::util::scratch_dir("safety-outside");
        let link = root.join("j");
        let made = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(&link)
            .arg(&outside)
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);
        if made {
            assert!(is_link(&link));
            let err = make_dirs(&root, &["j".into(), "x".into()]).unwrap_err();
            let arc: crate::model::ArcError = err.into();
            assert!(matches!(arc, crate::model::ArcError::Unsafe(_)), "{arc}");
            assert!(!outside.join("x").exists());
            let _ = std::fs::remove_dir(&link);
        }
        let _ = std::fs::remove_dir_all(&root);
        let _ = std::fs::remove_dir_all(&outside);
    }

    #[test]
    fn assess_flags_bombs_and_links() {
        let mut info = ArchiveInfo {
            archive_size: 10 * 1024 * 1024,
            ..Default::default()
        };
        let mut e = Entry::new(0, "big.bin", EntryKind::File);
        e.size = Some(5 * 1024 * 1024 * 1024);
        info.entries.push(e);
        let mut l = Entry::new(1, "link", EntryKind::Symlink);
        l.link_target = Some("/etc".into());
        info.entries.push(l);
        info.entries.push(Entry::new(2, "../x", EntryKind::File));
        let c = assess(&info, &Limits::default(), None);
        assert!(matches!(c[0], Concern::HighRatio { .. }));
        assert!(c.iter().any(|c| matches!(c, Concern::Links { count: 1 })));
        assert!(c.iter().any(|c| matches!(c, Concern::UnsafePaths { count: 1, .. })));
        assert!(assess(&info, &Limits::default(), Some(&[1])).iter().all(|c| !c.needs_consent()));
        info.overlapping = true;
        assert!(assess(&info, &Limits::default(), None)[0].is_fatal());
    }
}
