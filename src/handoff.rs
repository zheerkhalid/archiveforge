//! Passing paths to the window that is already open.
//!
//! Explorer starts one copy of ArchiveForge per selected item. The first
//! copy opens the window; the others drop their path (and what to do with
//! it) into the inbox folder and exit, and the window picks them up. So
//! "Add to .zip" on forty selected files gives one archive, not forty.

use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

/// Notes older than this are from a copy that died; they are discarded.
const STALE: Duration = Duration::from_secs(120);

pub fn inbox_dir(app_dir: &Path) -> PathBuf {
    app_dir.join("inbox")
}

/// Leaves paths for the window that is already open. `verb` is what to do
/// (`open`, `extract-here`, `add-zip`, ...).
pub fn send(app_dir: &Path, verb: &str, paths: &[PathBuf]) -> Result<(), String> {
    let dir = inbox_dir(app_dir);
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let now = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let name = format!("{now:x}-{}", std::process::id());
    let mut body = verb.to_string();
    for p in paths {
        body.push('\n');
        body.push_str(&p.to_string_lossy());
    }
    // Write under a temporary name first so the window never reads half a note.
    let tmp = dir.join(format!("{name}.part"));
    std::fs::write(&tmp, body).map_err(|e| e.to_string())?;
    std::fs::rename(&tmp, dir.join(format!("{name}.txt"))).map_err(|e| e.to_string())
}

/// Collects (and removes) the notes left by other copies: (verb, path).
pub fn drain(app_dir: &Path) -> Vec<(String, PathBuf)> {
    let dir = inbox_dir(app_dir);
    let Ok(rd) = std::fs::read_dir(&dir) else {
        return Vec::new();
    };
    let mut notes: Vec<(SystemTime, PathBuf)> = rd
        .flatten()
        .filter_map(|e| {
            let path = e.path();
            let modified = e.metadata().ok()?.modified().ok()?;
            Some((modified, path))
        })
        .collect();
    notes.sort();
    let now = SystemTime::now();
    let mut out = Vec::new();
    for (modified, path) in notes {
        let age = now.duration_since(modified).unwrap_or_default();
        let is_note = path.extension().map(|x| x == "txt").unwrap_or(false);
        if is_note && age <= STALE {
            if let Ok(text) = std::fs::read_to_string(&path) {
                let mut lines = text.lines();
                let verb = lines.next().unwrap_or("open").trim().to_string();
                out.extend(
                    lines
                        .filter(|l| !l.trim().is_empty())
                        .map(|l| (verb.clone(), PathBuf::from(l))),
                );
            }
            let _ = std::fs::remove_file(&path);
        } else if age > STALE {
            let _ = std::fs::remove_file(&path);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn notes_arrive_once() {
        let dir = crate::util::scratch_dir("handoff");
        send(&dir, "add-zip", &[PathBuf::from(r"C:\a\وێنە.jpg")]).unwrap();
        send(&dir, "extract-here", &[PathBuf::from(r"C:\b.zip"), PathBuf::from(r"C:\c.7z")]).unwrap();
        let got = drain(&dir);
        assert_eq!(got.len(), 3);
        assert_eq!(got[0], ("add-zip".to_string(), PathBuf::from(r"C:\a\وێنە.jpg")));
        assert_eq!(got[2], ("extract-here".to_string(), PathBuf::from(r"C:\c.7z")));
        assert!(drain(&dir).is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
