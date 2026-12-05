//! `--selftest`: creates, lists, tests and extracts small archives of every
//! writable format in a temporary folder, checks a password-protected zip
//! and 7z, the code-page detection, the safety checks and the password
//! store. Nothing outside that folder is touched; it is deleted at the end.

use crate::create::{self, CreateOptions};
use crate::extract::{self, ExtractOptions, FolderMode, NoPrompt};
use crate::formats::{self, OpenOptions};
use crate::model::{Control, Format};
use std::fs;
use std::path::Path;

fn round_trip(dir: &Path, src: &Path, format: Format, password: Option<&str>) -> Result<(), String> {
    // A single compressed file is named after what it holds.
    let stem = if format.single_stream() { "readme.txt" } else { "selftest" };
    let target = dir.join(format!("{stem}.{}", format.extension()));
    let opts = CreateOptions {
        format,
        password: password.map(String::from),
        ..Default::default()
    };
    let inputs = if format.single_stream() { vec![src.join("readme.txt")] } else { vec![src.to_path_buf()] };
    let (items, _) = create::plan(&inputs, &opts).map_err(|e| e.to_string())?;
    create::create(&target, &items, &opts, &Control::new()).map_err(|e| format!("create: {e}"))?;
    let mut r = formats::open(&target, &OpenOptions { password: password.map(String::from), codepage: None })
        .map_err(|e| format!("open: {e}"))?;
    if r.info().format != Some(format) {
        return Err(format!("detected as {:?}", r.info().format));
    }
    let t = extract::test(r.as_mut(), password.map(String::from), &NoPrompt, &Control::new()).map_err(|e| format!("test: {e}"))?;
    if !t.ok() {
        return Err(format!("test found problems: {:?}", t.failed));
    }
    let out = dir.join(format!("out-{}", format.extension()));
    let mut o = ExtractOptions::new(&out);
    o.folder = FolderMode::Never;
    o.password = password.map(String::from);
    o.keep_web_mark = false;
    let rep = extract::extract(r.as_mut(), &o, &NoPrompt, &Control::new()).map_err(|e| format!("extract: {e}"))?;
    if !rep.errors.is_empty() {
        return Err(format!("extract errors: {:?}", rep.errors));
    }
    let want = fs::read(src.join("readme.txt")).map_err(|e| e.to_string())?;
    let got_path = if format.single_stream() { out.join("readme.txt") } else { out.join("src").join("readme.txt") };
    let got = fs::read(&got_path).map_err(|e| format!("{}: {e}", got_path.display()))?;
    if got != want {
        return Err("the extracted file differs".into());
    }
    if !format.single_stream() && !out.join("src").join("کوردی").join("وێنە.txt").exists() {
        return Err("the Kurdish file name did not survive".into());
    }
    Ok(())
}

/// Runs every check, reporting each line through `log`. True when all pass.
pub fn run(mut log: impl FnMut(String)) -> bool {
    let dir = crate::sys::work_dir("selftest");
    let mut ok = true;
    let mut report = |name: &str, r: Result<(), String>, log: &mut dyn FnMut(String)| match r {
        Ok(()) => log(format!("PASS {name}")),
        Err(e) => {
            ok = false;
            log(format!("FAIL {name}: {e}"));
        }
    };
    let src = dir.join("src");
    let setup = (|| -> std::io::Result<()> {
        fs::create_dir_all(src.join("کوردی"))?;
        fs::write(src.join("readme.txt"), "ArchiveForge self-test.\n".repeat(200))?;
        fs::write(src.join("کوردی").join("وێنە.txt"), "سڵاو".repeat(100))?;
        Ok(())
    })();
    if let Err(e) = setup {
        log(format!("FAIL setup: {e}"));
        return false;
    }
    for f in Format::CREATE {
        report(&format!("{} create, test and extract", f.label()), round_trip(&dir, &src, f, None), &mut log);
    }
    report("zip with AES-256 password", round_trip(&dir, &src, Format::Zip, Some("pässwörd-وشە")).map(|_| ()), &mut log);
    let _ = fs::remove_dir_all(dir.join("out-zip"));
    report("7z with AES-256 and hidden names", round_trip(&dir, &src, Format::SevenZ, Some("pässwörd-وشە")), &mut log);

    report(
        "Legacy Arabic code page detected",
        (|| {
            let names = ["تقارير/التقرير.txt", "ملاحظات.txt"];
            let enc: Vec<Vec<u8>> = names.iter().filter_map(|n| crate::codepage::encode(n, 1256)).collect();
            match crate::codepage::detect(enc.iter().map(|v| v.as_slice())) {
                1256 => Ok(()),
                other => Err(format!("detected {other}")),
            }
        })(),
        &mut log,
    );
    report(
        "Unsafe paths are refused",
        (|| {
            for bad in ["../x", "/etc/x", "C:/x", "\\\\server\\x", "a/../../x"] {
                if crate::safety::check_path(bad).is_ok() {
                    return Err(format!("\"{bad}\" was allowed"));
                }
            }
            Ok(())
        })(),
        &mut log,
    );
    report(
        "Password store (Windows Data Protection)",
        (|| {
            let blob = crate::passwords::protect(b"test").ok_or("protect failed")?;
            match crate::passwords::unprotect(&blob) {
                Some(v) if v == b"test" => Ok(()),
                _ => Err("unprotect failed".to_string()),
            }
        })(),
        &mut log,
    );
    let _ = fs::remove_dir_all(&dir);
    ok
}
