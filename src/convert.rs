//! Converting an archive to another format (zip to 7z, rar to zip, ...):
//! unpack to a temporary folder, pack in the new format, clean up.

use crate::create::{self, CreateOptions, Created};
use crate::extract::{self, Collision, ExtractOptions, FolderMode, Prompt};
use crate::formats::{self, OpenOptions};
use crate::model::{ArcError, ArcResult, Control};
use std::fs;
use std::path::{Path, PathBuf};

/// The default name for a converted archive (next to the original).
pub fn target_for(src: &Path, opts: &CreateOptions) -> PathBuf {
    let stem = extract::archive_stem(src);
    let dir = src.parent().map(Path::to_path_buf).unwrap_or_default();
    let ext = if opts.sfx { "exe" } else { opts.format.extension() };
    crate::util::unique_path(&dir.join(format!("{stem}.{ext}")), |p| p.exists())
}

pub fn convert(
    src: &Path,
    target: &Path,
    opts: &CreateOptions,
    password: Option<String>,
    prompt: &dyn Prompt,
    ctl: &Control,
) -> ArcResult<Created> {
    let same = |a: &Path, b: &Path| match (fs::canonicalize(a), fs::canonicalize(b)) {
        (Ok(a), Ok(b)) => a == b,
        _ => a == b,
    };
    if same(src, target) {
        return Err(ArcError::Other("The converted archive needs a different name.".into()));
    }
    let mut reader = formats::open(src, &OpenOptions { password: password.clone(), codepage: None })?;
    let work = crate::sys::work_dir_for("convert", reader.info().total_size(), target);
    let result = (|| -> ArcResult<Created> {
        fs::create_dir_all(&work)?;
        let mut xo = ExtractOptions::new(&work);
        xo.folder = FolderMode::Never;
        xo.collision = Collision::Rename;
        xo.password = password.clone();
        xo.keep_web_mark = false;
        // Half the progress for unpacking, half for packing.
        let unpack = Control::new();
        let watch = ctl.clone();
        let u2 = unpack.clone();
        let done = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let d2 = done.clone();
        let total = reader.info().total_size().max(1);
        ctl.set_total(total * 2);
        let mirror = std::thread::spawn(move || {
            let mut last = 0;
            while !d2.load(std::sync::atomic::Ordering::Relaxed) {
                if watch.is_cancelled() {
                    u2.cancel();
                }
                u2.set_paused(watch.is_paused());
                let now = u2.done();
                watch.add_done(now.saturating_sub(last));
                last = now;
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
        });
        let rep = extract::extract(reader.as_mut(), &xo, prompt, &unpack);
        done.store(true, std::sync::atomic::Ordering::Relaxed);
        let _ = mirror.join();
        let rep = rep?;
        drop(reader);
        let mut children: Vec<PathBuf> = fs::read_dir(&work)?.flatten().map(|e| e.path()).collect();
        children.sort();
        let mut o = opts.clone();
        o.excludes.clear();
        let (items, left_out) = create::plan(&children, &o)?;
        if items.is_empty() {
            return Err(ArcError::Other("The archive is empty; nothing to convert.".into()));
        }
        let pack = Control::new();
        let mut made = {
            let watch = ctl.clone();
            let p2 = pack.clone();
            let done = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let d2 = done.clone();
            let base = ctl.done();
            let mirror = std::thread::spawn(move || {
                while !d2.load(std::sync::atomic::Ordering::Relaxed) {
                    if watch.is_cancelled() {
                        p2.cancel();
                    }
                    p2.set_paused(watch.is_paused());
                    let now = base + p2.done();
                    let cur = watch.done();
                    if now > cur {
                        watch.add_done(now - cur);
                    }
                    std::thread::sleep(std::time::Duration::from_millis(100));
                }
            });
            let r = create::create(target, &items, &o, &pack);
            done.store(true, std::sync::atomic::Ordering::Relaxed);
            let _ = mirror.join();
            r?
        };
        // Everything that did not make it into the new archive.
        made.skipped.extend(left_out);
        made.skipped.extend(rep.blocked.iter().map(|(p, why)| format!("{p}: {why}")));
        made.skipped.extend(rep.errors.iter().map(|(p, why)| format!("{p}: {why}")));
        made.skipped.extend(rep.links.iter().map(|p| format!("{p}: links are not carried over")));
        Ok(made)
    })();
    let _ = fs::remove_dir_all(&work);
    result
}
