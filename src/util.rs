//! Small helpers: dates without a date library, sizes, durations, and the
//! scratch folders used by tests.

use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Days since 1970-01-01 for a proleptic Gregorian date.
pub fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (m as i64 + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

/// The date of a day number from [`days_from_civil`].
pub fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// `YYYY-MM-DD HH:MM` for seconds since 1970 (already shifted to local time).
pub fn date_text(secs: i64) -> String {
    let days = secs.div_euclid(86400);
    let rem = secs.rem_euclid(86400);
    let (y, m, d) = civil_from_days(days);
    format!("{y:04}-{m:02}-{d:02} {:02}:{:02}", rem / 3600, rem % 3600 / 60)
}

/// A damaged or made-up archive can hold any number as a date. Windows files
/// can carry dates from 1601 on; later than the year 9999 nothing shows them.
fn sane(unix: i64) -> i64 {
    unix.clamp(-11_644_473_599, 253_402_300_799)
}

/// Seconds since 1970 (UTC) as local `YYYY-MM-DD HH:MM`.
pub fn local_date_text(unix: i64) -> String {
    date_text(sane(unix) + local_offset())
}

/// Seconds to add to UTC to get local time, right now.
#[cfg(windows)]
pub fn local_offset() -> i64 {
    use windows::Win32::System::Time::{GetTimeZoneInformation, TIME_ZONE_INFORMATION};
    let mut tz = TIME_ZONE_INFORMATION::default();
    // SAFETY: plain out-parameter call.
    let id = unsafe { GetTimeZoneInformation(&mut tz) };
    let mut bias = tz.Bias;
    match id {
        1 => bias += tz.StandardBias,
        2 => bias += tz.DaylightBias,
        _ => {}
    }
    -(bias as i64) * 60
}

#[cfg(not(windows))]
pub fn local_offset() -> i64 {
    0
}

/// A DOS date and time (as zip and cab store it, in local time) as seconds
/// since 1970 UTC.
pub fn dos_to_unix(date: u16, time: u16) -> Option<i64> {
    let year = 1980 + (date >> 9) as i64;
    let month = ((date >> 5) & 0xF) as u32;
    let day = (date & 0x1F) as u32;
    let hour = (time >> 11) as i64;
    let minute = ((time >> 5) & 0x3F) as i64;
    let second = ((time & 0x1F) * 2) as i64;
    if !(1..=12).contains(&month) || day == 0 || hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    Some(days_from_civil(year, month, day) * 86400 + hour * 3600 + minute * 60 + second - local_offset())
}

/// Seconds since 1970 UTC as a DOS date and time in local time.
pub fn unix_to_dos(unix: i64) -> (u16, u16) {
    let local = sane(unix) + local_offset();
    let days = local.div_euclid(86400);
    let rem = local.rem_euclid(86400);
    let (y, m, d) = civil_from_days(days);
    let y = y.clamp(1980, 2107);
    let date = (((y - 1980) as u16) << 9) | ((m as u16) << 5) | d as u16;
    let time = (((rem / 3600) as u16) << 11) | ((((rem % 3600) / 60) as u16) << 5) | ((rem % 60) / 2) as u16;
    (date, time)
}

/// Windows FILETIME (100 ns since 1601) to seconds since 1970.
pub fn filetime_to_unix(ft: u64) -> Option<i64> {
    if ft == 0 {
        return None;
    }
    Some((ft / 10_000_000) as i64 - 11_644_473_600)
}

pub fn unix_to_filetime(unix: i64) -> u64 {
    ((sane(unix) + 11_644_473_600) as u64) * 10_000_000
}

pub fn unix_of(t: SystemTime) -> i64 {
    match t.duration_since(UNIX_EPOCH) {
        Ok(d) => d.as_secs() as i64,
        Err(e) => -(e.duration().as_secs() as i64),
    }
}

pub fn system_time(unix: i64) -> SystemTime {
    let unix = sane(unix);
    if unix >= 0 {
        UNIX_EPOCH + Duration::from_secs(unix as u64)
    } else {
        UNIX_EPOCH - Duration::from_secs(unix.unsigned_abs())
    }
}

pub fn now_unix() -> i64 {
    unix_of(SystemTime::now())
}

/// Human-readable size.
pub fn human_size(bytes: u64) -> String {
    const UNITS: [&str; 6] = ["bytes", "KB", "MB", "GB", "TB", "PB"];
    if bytes < 1024 {
        return if bytes == 1 { "1 byte".into() } else { format!("{bytes} bytes") };
    }
    let mut v = bytes as f64;
    let mut u = 0;
    while v >= 1024.0 && u < UNITS.len() - 1 {
        v /= 1024.0;
        u += 1;
    }
    if v >= 100.0 {
        format!("{v:.0} {}", UNITS[u])
    } else {
        format!("{v:.1} {}", UNITS[u])
    }
}

/// `1h 02m`, `3m 05s`, `12s`.
pub fn human_duration(secs: f64) -> String {
    if !secs.is_finite() || secs < 0.0 {
        return "—".into();
    }
    let s = secs.round() as u64;
    if s >= 3600 {
        format!("{}h {:02}m", s / 3600, s % 3600 / 60)
    } else if s >= 60 {
        format!("{}m {:02}s", s / 60, s % 60)
    } else {
        format!("{s}s")
    }
}

/// Parses a size such as `2g`, `4000m`, `700 MB`, `1.5GB`, `650000k` or a
/// plain number of bytes.
pub fn parse_size(text: &str) -> Option<u64> {
    let t = text.trim().to_ascii_lowercase().replace(' ', "");
    let t = t.trim_end_matches('b');
    let t = t.trim_end_matches('i');
    let (num, mult) = match t.chars().last()? {
        'k' => (&t[..t.len() - 1], 1024u64),
        'm' => (&t[..t.len() - 1], 1024 * 1024),
        'g' => (&t[..t.len() - 1], 1024 * 1024 * 1024),
        't' => (&t[..t.len() - 1], 1024u64.pow(4)),
        _ => (t, 1),
    };
    let v: f64 = num.parse().ok()?;
    if !v.is_finite() || v <= 0.0 {
        return None;
    }
    Some((v * mult as f64) as u64)
}

/// Reads a JSON settings file. A file that cannot be understood is kept
/// beside it as `<name>.damaged` (the next save would overwrite it).
pub fn load_json<T: serde::de::DeserializeOwned + Default>(path: &Path) -> T {
    let Ok(bytes) = std::fs::read(path) else {
        return T::default();
    };
    let text = String::from_utf8_lossy(&bytes);
    match serde_json::from_str(text.trim_start_matches('\u{feff}')) {
        Ok(v) => v,
        Err(_) => {
            let mut keep = path.as_os_str().to_os_string();
            keep.push(".damaged");
            let _ = std::fs::copy(path, PathBuf::from(keep));
            T::default()
        }
    }
}

/// The file name of a path as text.
pub fn file_name(path: &Path) -> String {
    path.file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| path.display().to_string())
}

/// `name.ext` -> `name (2).ext`, `name (3).ext`, ... until `exists` says no.
pub fn unique_path(path: &Path, exists: impl Fn(&Path) -> bool) -> PathBuf {
    if !exists(path) {
        return path.to_path_buf();
    }
    let parent = path.parent().map(Path::to_path_buf).unwrap_or_default();
    let name = file_name(path);
    let (stem, ext) = split_ext(&name);
    for n in 2..100_000 {
        let candidate = parent.join(format!("{stem} ({n}){ext}"));
        if !exists(&candidate) {
            return candidate;
        }
    }
    parent.join(format!("{stem} ({}){ext}", std::process::id()))
}

/// `report.final.txt` -> (`report.final`, `.txt`); `.gitignore` keeps its dot.
pub fn split_ext(name: &str) -> (&str, &str) {
    match name.rfind('.') {
        Some(i) if i > 0 && i < name.len() - 1 => (&name[..i], &name[i..]),
        _ => (name, ""),
    }
}

/// The folder for scratch files of tests and the self-test. Uses
/// `ARCHIVEFORGE_TEST_DIR` when set, otherwise `D:\forge-tmp` when drive D:
/// exists (the system drive of the development PC is nearly full), otherwise
/// the system temp folder. Every call gives a fresh, empty sub-folder.
pub fn scratch_dir(tag: &str) -> PathBuf {
    use std::sync::atomic::{AtomicU64, Ordering};
    static N: AtomicU64 = AtomicU64::new(0);
    let base = std::env::var_os("ARCHIVEFORGE_TEST_DIR")
        .map(PathBuf::from)
        .or_else(|| {
            let d = PathBuf::from("D:\\");
            d.exists().then(|| d.join("forge-tmp").join("archiveforge"))
        })
        .unwrap_or_else(|| std::env::temp_dir().join("archiveforge-tests"));
    let n = N.fetch_add(1, Ordering::Relaxed);
    let dir = base.join(format!("{tag}-{}-{n}-{}", std::process::id(), now_unix()));
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::create_dir_all(&dir);
    dir
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates_and_sizes() {
        assert_eq!(days_from_civil(2000, 1, 1), 10957);
        assert_eq!(date_text(1_700_000_000), "2023-11-14 22:13");
        let (d, t) = unix_to_dos(1_700_000_000);
        assert_eq!(dos_to_unix(d, t), Some(1_700_000_000));
        assert_eq!(human_size(10), "10 bytes");
        assert_eq!(human_size(2048), "2.0 KB");
        assert_eq!(parse_size("2g"), Some(2 * 1024 * 1024 * 1024));
        assert_eq!(parse_size("700 MB"), Some(700 * 1024 * 1024));
        assert_eq!(parse_size("4095m"), Some(4095 * 1024 * 1024));
        assert_eq!(parse_size("1234"), Some(1234));
        assert_eq!(parse_size("x"), None);
        assert_eq!(parse_size("-5"), None);
        assert_eq!(human_duration(75.0), "1m 15s");
        assert_eq!(filetime_to_unix(unix_to_filetime(1_700_000_000)), Some(1_700_000_000));
    }

    #[test]
    fn unique_names() {
        let taken = ["C:\\x\\a.txt", "C:\\x\\a (2).txt"];
        let got = unique_path(Path::new("C:\\x\\a.txt"), |p| {
            taken.iter().any(|t| Path::new(t) == p)
        });
        assert_eq!(got, PathBuf::from("C:\\x\\a (3).txt"));
        assert_eq!(split_ext(".gitignore"), (".gitignore", ""));
        assert_eq!(split_ext("a.tar.gz"), ("a.tar", ".gz"));
    }
}
