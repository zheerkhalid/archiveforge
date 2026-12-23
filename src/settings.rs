//! Settings, saved as JSON in `%LOCALAPPDATA%\ArchiveForge\settings.json`.

use crate::create::CreateOptions;
use crate::extract::{Collision, FolderMode};
use crate::safety::Limits;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize, Default)]
pub enum ThemeChoice {
    #[default]
    System,
    Dark,
    Light,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    pub theme: ThemeChoice,
    // Extracting
    pub folder_mode: FolderMode,
    pub collision: Collision,
    pub keep_dates: bool,
    pub open_folder_after: bool,
    /// Move the archive to the Recycle Bin after a clean extraction.
    pub delete_after: bool,
    /// Copy the "downloaded from the internet" mark to extracted files.
    pub keep_web_mark: bool,
    pub limits: Limits,
    /// The last "extract to" folder.
    pub last_dest: Option<PathBuf>,
    // Creating
    pub create: CreateOptions,
    /// The custom part size typed last (bytes).
    pub custom_split: u64,
    // Passwords (both off until the user turns them on)
    pub remember_passwords: bool,
    pub try_saved_passwords: bool,
    // Notifications when a job finishes while the window is in the background
    pub notify: bool,
    /// Recently opened archives, newest first.
    pub recent: Vec<PathBuf>,
}

impl Default for Settings {
    fn default() -> Settings {
        Settings {
            theme: ThemeChoice::System,
            folder_mode: FolderMode::Smart,
            collision: Collision::Ask,
            keep_dates: true,
            open_folder_after: true,
            delete_after: false,
            keep_web_mark: true,
            limits: Limits::default(),
            last_dest: None,
            create: CreateOptions::default(),
            custom_split: 1024 * 1024 * 1024,
            remember_passwords: false,
            try_saved_passwords: false,
            notify: true,
            recent: Vec::new(),
        }
    }
}

impl Settings {
    pub fn load(dir: &Path) -> Settings {
        crate::util::load_json(&dir.join("settings.json"))
    }

    pub fn save(&self, dir: &Path) -> Result<(), String> {
        std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
        let text = serde_json::to_string_pretty(self).map_err(|e| e.to_string())?;
        let tmp = dir.join("settings.json.tmp");
        std::fs::write(&tmp, text).map_err(|e| e.to_string())?;
        std::fs::rename(&tmp, dir.join("settings.json")).map_err(|e| e.to_string())
    }

    pub fn add_recent(&mut self, path: &Path) {
        self.recent.retain(|p| p != path);
        self.recent.insert(0, path.to_path_buf());
        self.recent.truncate(12);
    }
}

/// `%LOCALAPPDATA%\ArchiveForge` (or `ARCHIVEFORGE_DATA`).
pub fn app_dir() -> PathBuf {
    if let Some(dir) = std::env::var_os("ARCHIVEFORGE_DATA").filter(|d| !d.is_empty()) {
        return PathBuf::from(dir);
    }
    std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir)
        .join("ArchiveForge")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_defaults() {
        let dir = crate::util::scratch_dir("settings");
        let mut s = Settings::default();
        assert!(!s.remember_passwords && !s.try_saved_passwords);
        s.collision = Collision::Rename;
        s.create.level = 9;
        s.create.password = Some("never saved".into());
        s.add_recent(Path::new("D:\\a.zip"));
        s.add_recent(Path::new("D:\\b.7z"));
        s.add_recent(Path::new("D:\\a.zip"));
        s.save(&dir).unwrap();
        let text = std::fs::read_to_string(dir.join("settings.json")).unwrap();
        assert!(!text.contains("never saved"), "passwords are not stored in settings");
        let back = Settings::load(&dir);
        assert_eq!(back.collision, Collision::Rename);
        assert_eq!(back.create.level, 9);
        assert_eq!(back.recent, vec![PathBuf::from("D:\\a.zip"), PathBuf::from("D:\\b.7z")]);
        std::fs::write(dir.join("settings.json"), "{\"theme\":\"Dark\",\"zzz\":1}").unwrap();
        let partial = Settings::load(&dir);
        assert_eq!(partial.theme, ThemeChoice::Dark);
        assert!(partial.keep_dates);
        // A damaged file is kept aside, not lost with the next save.
        std::fs::write(dir.join("settings.json"), "{\"theme\":\"Da").unwrap();
        assert_eq!(Settings::load(&dir).theme, ThemeChoice::System);
        assert_eq!(std::fs::read_to_string(dir.join("settings.json.damaged")).unwrap(), "{\"theme\":\"Da");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
