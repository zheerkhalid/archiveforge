//! The optional Explorer integration: an "ArchiveForge" submenu on archives
//! (Open, Extract here, Extract to a folder, Extract to…, Test) and on any
//! file or folder (Add to .zip, Add to .7z, Add to archive…, Compress and
//! email), plus optional "Open with" entries for archive types.
//!
//! Everything is written per user under `HKCU\Software\Classes`: no
//! administrator rights, no other account affected, and nothing is taken
//! away from other programs (archive types only gain an "Open with" choice;
//! the default program is left alone). All writes go through a
//! [`Registry`] so the same code can run against an in-memory dry run,
//! which is what the tests and `--register-menu --dry-run` use.

use std::collections::BTreeMap;
use std::path::Path;

pub const CLASSES: &str = "Software\\Classes";
/// The key that holds the archive submenu's commands.
pub const ARCHIVE_MENU: &str = "ArchiveForge.ArchiveMenu";
/// The key that holds the "add" submenu's commands.
pub const ADD_MENU: &str = "ArchiveForge.AddMenu";
pub const PROGID: &str = "ArchiveForge.Archive";

/// Archive types that get the archive submenu.
pub const EXTENSIONS: [&str; 22] = [
    ".zip", ".7z", ".rar", ".tar", ".gz", ".tgz", ".bz2", ".tbz2", ".xz", ".txz", ".zst", ".tzst",
    ".lz4", ".cab", ".iso", ".001", ".z01", ".zipx", ".jar", ".apk", ".epub", ".lzh",
];

/// What the integration writes to.
pub trait Registry {
    fn set(&mut self, key: &str, name: &str, value: &str) -> Result<(), String>;
    fn get(&self, key: &str, name: &str) -> Option<String>;
    fn exists(&self, key: &str) -> bool;
    fn delete_tree(&mut self, key: &str) -> Result<(), String>;
    fn delete_value(&mut self, key: &str, name: &str) -> Result<(), String>;
    /// No sub keys and no values.
    fn is_empty(&self, key: &str) -> bool;
}

/// The real registry, current user only.
pub struct RealRegistry;

impl Registry for RealRegistry {
    fn set(&mut self, key: &str, name: &str, value: &str) -> Result<(), String> {
        use winreg::enums::HKEY_CURRENT_USER;
        let hkcu = winreg::RegKey::predef(HKEY_CURRENT_USER);
        let (k, _) = hkcu
            .create_subkey(key)
            .map_err(|e| format!("Could not write the Explorer entry: {e}"))?;
        k.set_value(name, &value.to_string())
            .map_err(|e| format!("Could not write the Explorer entry: {e}"))
    }

    fn get(&self, key: &str, name: &str) -> Option<String> {
        use winreg::enums::HKEY_CURRENT_USER;
        winreg::RegKey::predef(HKEY_CURRENT_USER)
            .open_subkey(key)
            .ok()?
            .get_value(name)
            .ok()
    }

    fn exists(&self, key: &str) -> bool {
        use winreg::enums::HKEY_CURRENT_USER;
        winreg::RegKey::predef(HKEY_CURRENT_USER).open_subkey(key).is_ok()
    }

    fn delete_tree(&mut self, key: &str) -> Result<(), String> {
        use winreg::enums::HKEY_CURRENT_USER;
        match winreg::RegKey::predef(HKEY_CURRENT_USER).delete_subkey_all(key) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(format!("Could not remove the Explorer entry: {e}")),
        }
    }

    fn delete_value(&mut self, key: &str, name: &str) -> Result<(), String> {
        use winreg::enums::{HKEY_CURRENT_USER, KEY_READ, KEY_WRITE};
        if let Ok(k) = winreg::RegKey::predef(HKEY_CURRENT_USER).open_subkey_with_flags(key, KEY_READ | KEY_WRITE) {
            match k.delete_value(name) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(format!("Could not remove the Explorer entry: {e}")),
            }
        }
        Ok(())
    }

    fn is_empty(&self, key: &str) -> bool {
        use winreg::enums::HKEY_CURRENT_USER;
        winreg::RegKey::predef(HKEY_CURRENT_USER)
            .open_subkey(key)
            .map(|k| k.enum_keys().next().is_none() && k.enum_values().next().is_none())
            .unwrap_or(false)
    }
}

/// An in-memory registry that records what would be written.
#[derive(Default, Debug)]
pub struct DryRun {
    pub keys: BTreeMap<String, BTreeMap<String, String>>,
    pub log: Vec<String>,
}

impl DryRun {
    fn norm(key: &str) -> String {
        key.to_ascii_lowercase()
    }
}

impl Registry for DryRun {
    fn set(&mut self, key: &str, name: &str, value: &str) -> Result<(), String> {
        self.log.push(format!("SET HKCU\\{key} [{}] = {value}", if name.is_empty() { "(default)" } else { name }));
        // Parents exist too.
        let mut acc = String::new();
        for part in key.split('\\') {
            if !acc.is_empty() {
                acc.push('\\');
            }
            acc.push_str(part);
            self.keys.entry(Self::norm(&acc)).or_default();
        }
        self.keys.entry(Self::norm(key)).or_default().insert(name.to_string(), value.to_string());
        Ok(())
    }

    fn get(&self, key: &str, name: &str) -> Option<String> {
        self.keys.get(&Self::norm(key))?.get(name).cloned()
    }

    fn exists(&self, key: &str) -> bool {
        self.keys.contains_key(&Self::norm(key))
    }

    fn delete_tree(&mut self, key: &str) -> Result<(), String> {
        let k = Self::norm(key);
        let prefix = format!("{k}\\");
        let before = self.keys.len();
        self.keys.retain(|x, _| x != &k && !x.starts_with(&prefix));
        if self.keys.len() != before {
            self.log.push(format!("DELETE HKCU\\{key}"));
        }
        Ok(())
    }

    fn delete_value(&mut self, key: &str, name: &str) -> Result<(), String> {
        if let Some(m) = self.keys.get_mut(&Self::norm(key)) {
            if m.remove(name).is_some() {
                self.log.push(format!("DELETE VALUE HKCU\\{key} [{name}]"));
            }
        }
        Ok(())
    }

    fn is_empty(&self, key: &str) -> bool {
        let k = Self::norm(key);
        let prefix = format!("{k}\\");
        self.keys.get(&k).map(|v| v.is_empty()).unwrap_or(false) && !self.keys.keys().any(|x| x.starts_with(&prefix))
    }
}

/// The command line Explorer runs.
pub fn command_line(exe: &Path, arguments: &str) -> String {
    format!("\"{}\" {arguments}", exe.display())
}

/// (sub key, label, arguments, icon glyph index)
fn archive_commands() -> [(&'static str, &'static str, &'static str); 5] {
    [
        ("01open", "Open in ArchiveForge", "--menu open \"%1\""),
        ("02here", "Extract here (smart)", "--menu extract-here \"%1\""),
        ("03folder", "Extract to a folder named after the archive", "--menu extract-folder \"%1\""),
        ("04to", "Extract to…", "--menu extract-to \"%1\""),
        ("05test", "Test archive", "--menu test \"%1\""),
    ]
}

fn add_commands(email: bool) -> Vec<(&'static str, &'static str, &'static str)> {
    let mut v = vec![
        ("01zip", "Add to .zip", "--menu add-zip \"%1\""),
        ("02sevenz", "Add to .7z", "--menu add-7z \"%1\""),
        ("03ask", "Add to archive…", "--menu add-ask \"%1\""),
    ];
    if email {
        v.push(("04email", "Compress to .zip and email", "--menu email \"%1\""));
    }
    v
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Integration {
    pub menu: bool,
    pub email: bool,
    /// "Open with ArchiveForge" for archive types (the default program is kept).
    pub open_with: bool,
}

fn write_submenu(
    reg: &mut dyn Registry,
    holder: &str,
    exe: &Path,
    commands: &[(&str, &str, &str)],
) -> Result<(), String> {
    let base = format!("{CLASSES}\\{holder}\\shell");
    for (key, label, args) in commands {
        let k = format!("{base}\\{key}");
        reg.set(&k, "MUIVerb", label)?;
        reg.set(&k, "Icon", &format!("\"{}\",0", exe.display()))?;
        reg.set(&format!("{k}\\command"), "", &command_line(exe, args))?;
    }
    Ok(())
}

fn write_parent(reg: &mut dyn Registry, key: &str, exe: &Path, holder: &str) -> Result<(), String> {
    reg.set(key, "MUIVerb", "ArchiveForge")?;
    reg.set(key, "Icon", &format!("\"{}\",0", exe.display()))?;
    reg.set(key, "ExtendedSubCommandsKey", holder)?;
    // One copy per selected item; the copies hand their paths to the first.
    reg.set(key, "MultiSelectModel", "Player")
}

/// Adds (or refreshes) the chosen parts and removes the others.
pub fn register(reg: &mut dyn Registry, exe: &Path, what: Integration) -> Result<(), String> {
    unregister(reg)?;
    if what.menu {
        write_submenu(reg, ARCHIVE_MENU, exe, &archive_commands())?;
        write_submenu(reg, ADD_MENU, exe, &add_commands(what.email))?;
        for ext in EXTENSIONS {
            let key = format!("{CLASSES}\\SystemFileAssociations\\{ext}\\shell\\ArchiveForge");
            write_parent(reg, &key, exe, ARCHIVE_MENU)?;
        }
        for class in ["*", "Directory"] {
            let key = format!("{CLASSES}\\{class}\\shell\\ArchiveForge.Add");
            write_parent(reg, &key, exe, ADD_MENU)?;
        }
    }
    if what.open_with {
        let p = format!("{CLASSES}\\{PROGID}");
        reg.set(&p, "", "Archive (ArchiveForge)")?;
        reg.set(&format!("{p}\\DefaultIcon"), "", &format!("\"{}\",0", exe.display()))?;
        reg.set(&format!("{p}\\shell\\open\\command"), "", &command_line(exe, "\"%1\""))?;
        for ext in EXTENSIONS {
            reg.set(&format!("{CLASSES}\\{ext}\\OpenWithProgids"), PROGID, "")?;
        }
    }
    Ok(())
}

/// Removes everything ArchiveForge added, and keys that were only created
/// to hold it. Other programs' entries are never touched.
pub fn unregister(reg: &mut dyn Registry) -> Result<(), String> {
    reg.delete_tree(&format!("{CLASSES}\\{ARCHIVE_MENU}"))?;
    reg.delete_tree(&format!("{CLASSES}\\{ADD_MENU}"))?;
    reg.delete_tree(&format!("{CLASSES}\\{PROGID}"))?;
    let mut parents = Vec::new();
    for ext in EXTENSIONS {
        let shell = format!("{CLASSES}\\SystemFileAssociations\\{ext}\\shell");
        reg.delete_tree(&format!("{shell}\\ArchiveForge"))?;
        parents.push(shell);
        parents.push(format!("{CLASSES}\\SystemFileAssociations\\{ext}"));
        let owp = format!("{CLASSES}\\{ext}\\OpenWithProgids");
        reg.delete_value(&owp, PROGID)?;
        parents.push(owp);
        parents.push(format!("{CLASSES}\\{ext}"));
    }
    for class in ["*", "Directory"] {
        let shell = format!("{CLASSES}\\{class}\\shell");
        reg.delete_tree(&format!("{shell}\\ArchiveForge.Add"))?;
        parents.push(shell);
        parents.push(format!("{CLASSES}\\{class}"));
    }
    parents.push(format!("{CLASSES}\\SystemFileAssociations"));
    for p in parents {
        if reg.exists(&p) && reg.is_empty(&p) {
            reg.delete_tree(&p)?;
        }
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MenuStatus {
    Off,
    On,
    /// Registered for an ArchiveForge.exe somewhere else (a moved portable copy).
    OtherCopy,
}

pub fn status(reg: &dyn Registry, exe: &Path) -> MenuStatus {
    let key = format!("{CLASSES}\\{ARCHIVE_MENU}\\shell\\02here\\command");
    match reg.get(&key, "") {
        None => MenuStatus::Off,
        Some(line) if line.eq_ignore_ascii_case(&command_line(exe, "--menu extract-here \"%1\"")) => MenuStatus::On,
        Some(_) => MenuStatus::OtherCopy,
    }
}

pub fn open_with_status(reg: &dyn Registry) -> bool {
    reg.exists(&format!("{CLASSES}\\{PROGID}\\shell\\open\\command"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dry_run_register_and_unregister() {
        let mut reg = DryRun::default();
        let exe = Path::new("C:\\Apps\\Archive Forge\\ArchiveForge.exe");
        // Something that belongs to another program must survive.
        reg.set(&format!("{CLASSES}\\.zip\\OpenWithProgids"), "OtherTool.zip", "").unwrap();
        reg.set(&format!("{CLASSES}\\*\\shell\\OtherTool"), "", "Other").unwrap();
        assert_eq!(status(&reg, exe), MenuStatus::Off);

        let all = Integration { menu: true, email: true, open_with: true };
        register(&mut reg, exe, all).unwrap();
        register(&mut reg, exe, all).unwrap();
        assert_eq!(status(&reg, exe), MenuStatus::On);
        assert_eq!(status(&reg, Path::new("D:\\x\\ArchiveForge.exe")), MenuStatus::OtherCopy);
        assert!(open_with_status(&reg));
        let cmd = reg
            .get(&format!("{CLASSES}\\{ARCHIVE_MENU}\\shell\\02here\\command"), "")
            .unwrap();
        assert_eq!(cmd, "\"C:\\Apps\\Archive Forge\\ArchiveForge.exe\" --menu extract-here \"%1\"");
        assert_eq!(
            reg.get(&format!("{CLASSES}\\SystemFileAssociations\\.7z\\shell\\ArchiveForge"), "ExtendedSubCommandsKey")
                .as_deref(),
            Some(ARCHIVE_MENU)
        );
        assert!(reg.exists(&format!("{CLASSES}\\{ADD_MENU}\\shell\\04email\\command")));
        // Every write is under HKCU\Software\Classes.
        assert!(reg.log.iter().filter(|l| l.starts_with("SET")).all(|l| l.starts_with("SET HKCU\\Software\\Classes\\")));

        // Email off: that entry goes.
        register(&mut reg, exe, Integration { menu: true, email: false, open_with: false }).unwrap();
        assert!(!reg.exists(&format!("{CLASSES}\\{ADD_MENU}\\shell\\04email")));
        assert!(!open_with_status(&reg));

        unregister(&mut reg).unwrap();
        assert_eq!(status(&reg, exe), MenuStatus::Off);
        assert!(reg.get(&format!("{CLASSES}\\.zip\\OpenWithProgids"), "OtherTool.zip").is_some());
        assert!(reg.exists(&format!("{CLASSES}\\*\\shell\\OtherTool")));
        assert!(!reg.exists(&format!("{CLASSES}\\SystemFileAssociations")), "empty parents are tidied");
        assert!(!reg.exists(&format!("{CLASSES}\\.7z")));
    }
}
