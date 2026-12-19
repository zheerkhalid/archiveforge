//! Remembered archive passwords (opt-in).
//!
//! Each password is encrypted with Windows DPAPI for the current user
//! (`CryptProtectData`), so the file is useless on another account or PC.
//! When the user allows it, ArchiveForge tries the saved passwords before
//! asking.

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Saved {
    /// A name to recognise it by (the archive it was first used for).
    pub label: String,
    /// The DPAPI-protected password, hex.
    pub blob: String,
    pub added: i64,
    pub uses: u32,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct Vault {
    pub items: Vec<Saved>,
}

const ENTROPY: &[u8] = b"ArchiveForge.Passwords.v1";

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}

#[cfg(windows)]
pub fn protect(data: &[u8]) -> Option<Vec<u8>> {
    use windows::Win32::Foundation::{LocalFree, HLOCAL};
    use windows::Win32::Security::Cryptography::{
        CryptProtectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };
    let input = CRYPT_INTEGER_BLOB {
        cbData: data.len() as u32,
        pbData: data.as_ptr() as *mut u8,
    };
    let entropy = CRYPT_INTEGER_BLOB {
        cbData: ENTROPY.len() as u32,
        pbData: ENTROPY.as_ptr() as *mut u8,
    };
    let mut out = CRYPT_INTEGER_BLOB::default();
    // SAFETY: the blobs point at live buffers; the output is freed below.
    unsafe {
        CryptProtectData(&input, None, Some(&entropy), None, None, CRYPTPROTECT_UI_FORBIDDEN, &mut out).ok()?;
        let v = std::slice::from_raw_parts(out.pbData, out.cbData as usize).to_vec();
        let _ = LocalFree(HLOCAL(out.pbData as *mut _));
        Some(v)
    }
}

#[cfg(windows)]
pub fn unprotect(data: &[u8]) -> Option<Vec<u8>> {
    use windows::Win32::Foundation::{LocalFree, HLOCAL};
    use windows::Win32::Security::Cryptography::{
        CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };
    let input = CRYPT_INTEGER_BLOB {
        cbData: data.len() as u32,
        pbData: data.as_ptr() as *mut u8,
    };
    let entropy = CRYPT_INTEGER_BLOB {
        cbData: ENTROPY.len() as u32,
        pbData: ENTROPY.as_ptr() as *mut u8,
    };
    let mut out = CRYPT_INTEGER_BLOB::default();
    // SAFETY: as in `protect`.
    unsafe {
        CryptUnprotectData(&input, None, Some(&entropy), None, None, CRYPTPROTECT_UI_FORBIDDEN, &mut out).ok()?;
        let v = std::slice::from_raw_parts(out.pbData, out.cbData as usize).to_vec();
        let _ = LocalFree(HLOCAL(out.pbData as *mut _));
        Some(v)
    }
}

#[cfg(not(windows))]
pub fn protect(_data: &[u8]) -> Option<Vec<u8>> {
    None
}

#[cfg(not(windows))]
pub fn unprotect(_data: &[u8]) -> Option<Vec<u8>> {
    None
}

impl Vault {
    pub fn file(dir: &Path) -> PathBuf {
        dir.join("passwords.json")
    }

    pub fn load(dir: &Path) -> Vault {
        std::fs::read_to_string(Self::file(dir))
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default()
    }

    pub fn save(&self, dir: &Path) -> Result<(), String> {
        std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
        let text = serde_json::to_string_pretty(self).map_err(|e| e.to_string())?;
        let tmp = dir.join("passwords.json.tmp");
        std::fs::write(&tmp, text).map_err(|e| e.to_string())?;
        std::fs::rename(&tmp, Self::file(dir)).map_err(|e| e.to_string())
    }

    /// All passwords in the order to try them (most used first).
    pub fn passwords(&self) -> Vec<String> {
        let mut v: Vec<&Saved> = self.items.iter().collect();
        v.sort_by(|a, b| b.uses.cmp(&a.uses).then(b.added.cmp(&a.added)));
        v.iter()
            .filter_map(|s| unhex(&s.blob))
            .filter_map(|b| unprotect(&b))
            .filter_map(|b| String::from_utf8(b).ok())
            .collect()
    }

    pub fn contains(&self, password: &str) -> bool {
        self.passwords().iter().any(|p| p == password)
    }

    /// Adds a password (or counts a use of a known one).
    pub fn remember(&mut self, password: &str, label: &str) -> Result<(), String> {
        if password.is_empty() {
            return Ok(());
        }
        for s in &mut self.items {
            let same = unhex(&s.blob)
                .and_then(|b| unprotect(&b))
                .map(|b| b == password.as_bytes())
                .unwrap_or(false);
            if same {
                s.uses += 1;
                return Ok(());
            }
        }
        let blob = protect(password.as_bytes()).ok_or("Windows could not protect the password.")?;
        self.items.push(Saved {
            label: label.to_string(),
            blob: hex(&blob),
            added: crate::util::now_unix(),
            uses: 1,
        });
        Ok(())
    }

    /// Reveals one password (to show it on request).
    pub fn reveal(&self, index: usize) -> Option<String> {
        let s = self.items.get(index)?;
        String::from_utf8(unprotect(&unhex(&s.blob)?)?).ok()
    }

    pub fn remove(&mut self, index: usize) {
        if index < self.items.len() {
            self.items.remove(index);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dpapi_round_trip() {
        let dir = crate::util::scratch_dir("vault");
        let mut v = Vault::default();
        v.remember("s3cret-وشە", "a.zip").unwrap();
        v.remember("other", "b.7z").unwrap();
        v.remember("other", "b.7z").unwrap();
        v.save(&dir).unwrap();
        let text = std::fs::read_to_string(Vault::file(&dir)).unwrap();
        assert!(!text.contains("s3cret"), "the file holds no plain password");
        let back = Vault::load(&dir);
        assert_eq!(back.items.len(), 2);
        assert_eq!(back.passwords(), vec!["other".to_string(), "s3cret-وشە".to_string()]);
        assert_eq!(back.reveal(0).as_deref(), Some("s3cret-وشە"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
