//! Self-extracting programs: a copy of ArchiveForge.exe with a zip or 7z
//! archive appended and a 16-byte trailer that points at it. When such a
//! program starts, it shows a small "extract to" window instead of the full
//! app (see `main.rs`). The program is not signed, so Windows SmartScreen
//! may warn before it runs on another PC.

use crate::model::{ArcError, ArcResult};
use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::Path;

const MAGIC: &[u8; 8] = b"AFSFX1\0\0";

/// Where the appended archive starts, if this stream is one of our
/// self-extracting programs.
pub fn payload_offset<R: Read + Seek>(r: &mut R) -> io::Result<Option<u64>> {
    let len = r.seek(SeekFrom::End(0))?;
    if len < 16 {
        return Ok(None);
    }
    r.seek(SeekFrom::End(-16))?;
    let mut t = [0u8; 16];
    r.read_exact(&mut t)?;
    if &t[..8] != MAGIC {
        return Ok(None);
    }
    let at = u64::from_le_bytes(t[8..].try_into().unwrap());
    Ok((at < len - 16).then_some(at))
}

/// Builds `target` (an .exe) from this program and `archive`.
pub fn build(archive: &Path, target: &Path) -> ArcResult<()> {
    let exe = std::env::current_exe()?;
    let mut stub = Vec::new();
    File::open(&exe)?.read_to_end(&mut stub)?;
    // A self-extractor built from a self-extractor keeps only the program.
    if let Some(at) = payload_offset(&mut io::Cursor::new(&stub))? {
        stub.truncate(at as usize);
    }
    if stub.len() < 2 || &stub[..2] != b"MZ" {
        return Err(ArcError::Other("This copy of ArchiveForge cannot make self-extracting programs.".into()));
    }
    let tmp = crate::create::temp_name(target);
    let result = (|| -> io::Result<()> {
        let mut out = io::BufWriter::new(File::create(&tmp)?);
        out.write_all(&stub)?;
        let at = stub.len() as u64;
        io::copy(&mut File::open(archive)?, &mut out)?;
        out.write_all(MAGIC)?;
        out.write_all(&at.to_le_bytes())?;
        out.flush()?;
        Ok(())
    })();
    if let Err(e) = result {
        let _ = fs::remove_file(&tmp);
        return Err(e.into());
    }
    crate::create::replace_file(&tmp, target)?;
    Ok(())
}

/// Whether the running program carries an archive (it is a self-extractor).
pub fn running_as_sfx() -> Option<std::path::PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let mut f = File::open(&exe).ok()?;
    payload_offset(&mut f).ok()??;
    Some(exe)
}
