//! Checksums of files: CRC32, SHA-256 and BLAKE3, computed in one pass.

use crate::model::{ArcResult, Control};
use sha2::Digest;
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sums {
    pub path: PathBuf,
    pub size: u64,
    pub crc32: String,
    pub sha256: String,
    pub blake3: String,
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// All three sums of what `r` yields.
pub fn of_reader(r: &mut dyn Read, ctl: &Control) -> std::io::Result<(u64, String, String, String)> {
    let mut crc = crc32fast::Hasher::new();
    let mut sha = sha2::Sha256::new();
    let mut b3 = blake3::Hasher::new();
    let mut buf = vec![0u8; 1024 * 1024];
    let mut n = 0u64;
    loop {
        ctl.check()?;
        let k = r.read(&mut buf)?;
        if k == 0 {
            break;
        }
        crc.update(&buf[..k]);
        sha.update(&buf[..k]);
        b3.update(&buf[..k]);
        n += k as u64;
        ctl.add_done(k as u64);
    }
    Ok((
        n,
        format!("{:08x}", crc.finalize()),
        hex(&sha.finalize()),
        b3.finalize().to_hex().to_string(),
    ))
}

pub fn of_file(path: &Path, ctl: &Control) -> ArcResult<Sums> {
    let mut f = File::open(path)?;
    let (size, crc32, sha256, blake3) = of_reader(&mut f, ctl)?;
    Ok(Sums {
        path: path.to_path_buf(),
        size,
        crc32,
        sha256,
        blake3,
    })
}

/// Text in the common `<hash> *<name>` form, one line per file.
pub fn report(sums: &[Sums], which: &str) -> String {
    let mut s = String::new();
    for x in sums {
        let h = match which {
            "crc32" => &x.crc32,
            "blake3" => &x.blake3,
            _ => &x.sha256,
        };
        s.push_str(&format!("{h} *{}\n", crate::util::file_name(&x.path)));
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_vectors() {
        let (n, crc, sha, b3) = of_reader(&mut &b"abc"[..], &Control::new()).unwrap();
        assert_eq!(n, 3);
        assert_eq!(crc, "352441c2");
        assert_eq!(sha, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        assert_eq!(b3, "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85");
    }
}
