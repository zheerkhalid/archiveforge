//! Changing an existing archive: adding (or replacing) items, and removing
//! items.
//!
//! Zip archives are rewritten by copying the untouched entries' compressed
//! bytes as they are (fast, and encrypted entries stay encrypted). Other
//! formats are unpacked to a temporary folder and packed again with the
//! same password. The original is only replaced once the new archive is
//! complete.

use crate::create::{self, CreateOptions, Created, Item};
use crate::extract::{self, Collision, ExtractOptions, FolderMode, Prompt};
use crate::formats::{self, OpenOptions};
use crate::model::{ArcError, ArcResult, Control, Format};
use std::fs;
use std::path::Path;

/// Whether ArchiveForge can change archives of this format.
pub fn can_update(format: Format) -> bool {
    matches!(format, Format::Zip | Format::SevenZ) || format.is_tar()
}

/// A stored path as the window lists it (without a leading slash).
fn shown(path: &str) -> &str {
    path.trim_start_matches('/')
}

fn nothing_to_remove() -> ArcError {
    ArcError::Other("The items to remove were not found in the archive; it was left unchanged.".into())
}

/// Replaces the archive, keeping its "downloaded from the internet" mark.
fn put_in_place(new: &Path, archive: &Path) -> ArcResult<()> {
    if let Some(mark) = extract::web_mark(archive) {
        extract::write_web_mark(new, &mark);
    }
    create::replace_file(new, archive).map_err(|e| {
        let _ = fs::remove_file(new);
        ArcError::from(e)
    })
}

fn same_name(a: &str, b: &str) -> bool {
    a.trim_end_matches('/').eq_ignore_ascii_case(b.trim_end_matches('/'))
}

fn under(name: &str, prefix: &str) -> bool {
    // Bytes: a text slice would panic in the middle of a non-Latin letter.
    let n = name.trim_end_matches('/').as_bytes();
    let p = prefix.trim_end_matches('/').as_bytes();
    n.eq_ignore_ascii_case(p) || (n.len() > p.len() && n[..p.len()].eq_ignore_ascii_case(p) && n[p.len()] == b'/')
}

/// Adds `items` to `archive` (items with the same name replace the old
/// ones) and removes entries under `remove`. `base` puts the new items in a
/// folder of the archive. `opts` gives the compression for new items; its
/// format is ignored (the archive keeps its own).
#[allow(clippy::too_many_arguments)]
pub fn rewrite(
    archive: &Path,
    items: &[Item],
    base: Option<&str>,
    remove: &[String],
    opts: &CreateOptions,
    password: Option<String>,
    prompt: &dyn Prompt,
    ctl: &Control,
) -> ArcResult<Created> {
    let d = formats::detect(archive)?;
    if !can_update(d.format) {
        return Err(ArcError::Unsupported(format!(
            "{} archives cannot be changed; extract and create a new archive instead.",
            d.format
        )));
    }
    if d.volumes.len() > 1 || d.offset > 0 {
        return Err(ArcError::Unsupported(
            "Split archives and self-extracting programs cannot be changed.".into(),
        ));
    }
    let items: Vec<Item> = items
        .iter()
        .map(|i| {
            let mut i = i.clone();
            if let Some(b) = base.filter(|b| !b.is_empty()) {
                i.name = format!("{}/{}", b.trim_end_matches('/'), i.name);
            }
            i
        })
        .collect();
    let mut opts = opts.clone();
    opts.format = d.format;
    opts.split = None;
    opts.sfx = false;
    if d.format == Format::Zip {
        // New items in an encrypted zip are encrypted too.
        if opts.password.is_none() && password.is_some() {
            let r = formats::open(archive, &OpenOptions::default())?;
            if r.info().any_encrypted() {
                opts.password = password;
            }
        }
        return rewrite_zip(archive, &items, remove, &opts, ctl);
    }

    // Unpack, change, pack again.
    let mut reader = formats::open(archive, &OpenOptions { password: password.clone(), codepage: opts.names_codepage })?;
    if !remove.is_empty() && !reader.info().entries.iter().any(|e| remove.iter().any(|r| under(shown(&e.path), r))) {
        return Err(nothing_to_remove());
    }
    let work = crate::sys::work_dir_for("update", reader.info().total_size(), archive);
    let result = (|| -> ArcResult<Created> {
        fs::create_dir_all(&work)?;
        let mut xo = ExtractOptions::new(&work);
        xo.folder = FolderMode::Never;
        xo.collision = Collision::Rename;
        xo.password = password.clone();
        xo.keep_web_mark = false;
        let keep: Vec<usize> = reader
            .info()
            .entries
            .iter()
            .filter(|e| !remove.iter().any(|r| under(shown(&e.path), r)))
            .filter(|e| !items.iter().any(|i| same_name(&i.name, &e.path)))
            .map(|e| e.id)
            .collect();
        // A name Windows cannot hold as it is ("a:b", "CON", "x.") would come
        // back under another name.
        let kept: std::collections::HashSet<usize> = keep.iter().copied().collect();
        if let Some(e) = reader.info().entries.iter().find(|e| {
            let stored: Vec<&str> = e.path.split('/').filter(|c| !c.is_empty() && *c != ".").collect();
            kept.contains(&e.id)
                && crate::safety::check_path(&e.path)
                    .map(|parts| parts != stored)
                    .unwrap_or(false)
        }) {
            return Err(ArcError::Unsupported(format!(
                "\"{}\" cannot be stored on Windows under its own name, so rewriting the archive would rename it; it was left unchanged. Extract it and create a new archive instead.",
                e.path
            )));
        }
        xo.only = Some(keep);
        let rep = extract::extract(reader.as_mut(), &xo, prompt, &Control::new())?;
        // Packing again would silently drop (or rename) whatever could not
        // be unpacked as it was: links, unsafe names, damaged items, names
        // that clash on Windows. Leave such an archive untouched.
        let lost: Vec<String> = rep
            .links
            .iter()
            .chain(rep.blocked.iter().map(|(p, _)| p))
            .chain(rep.errors.iter().map(|(p, _)| p))
            .cloned()
            .collect();
        if !lost.is_empty() || rep.renamed > 0 {
            let example = lost.first().cloned().unwrap_or_else(|| "two items whose names differ only in case".into());
            return Err(ArcError::Unsupported(format!(
                "This archive holds items that cannot be kept when it is rewritten (for example \"{example}\"); it was left unchanged. Extract it and create a new archive instead."
            )));
        }
        let used_password = rep.password.or(password.clone());
        // Everything now in `work`, by its archive name.
        let mut all = Vec::new();
        let mut children: Vec<_> = fs::read_dir(&work)?.flatten().map(|e| e.path()).collect();
        children.sort();
        let (mut existing, _) = create::plan(&children, &CreateOptions::default())?;
        all.append(&mut existing);
        all.extend(items.iter().cloned());
        all.sort_by(|a, b| a.name.cmp(&b.name));
        all.dedup_by(|a, b| same_name(&a.name, &b.name));
        let mut o = opts.clone();
        if o.password.is_none() {
            o.password = used_password;
        }
        let tmp = archive.with_extension("afnew");
        let made = create::create(&tmp, &all, &o, ctl);
        match made {
            Ok(made) => {
                put_in_place(&tmp, archive)?;
                Ok(made)
            }
            Err(e) => {
                let _ = fs::remove_file(&tmp);
                Err(e)
            }
        }
    })();
    let _ = fs::remove_dir_all(&work);
    result
}

fn rewrite_zip(archive: &Path, items: &[Item], remove: &[String], opts: &CreateOptions, ctl: &Control) -> ArcResult<Created> {
    let map = crate::formats::zipfmt::map_zip_err;
    let mut src = zip::ZipArchive::new(fs::File::open(archive)?).map_err(map)?;
    let names = formats::zipfmt::shown_names(archive, opts.names_codepage)?;
    let tmp = create::temp_name(archive);
    let mut removed = 0usize;
    let (items, mut skipped) = create::readable(items, ctl)?;
    let unreadable = skipped.len();
    let result = (|| -> ArcResult<()> {
        let out = std::io::BufWriter::new(fs::File::create(&tmp)?);
        let mut zw = zip::ZipWriter::new(out);
        zw.set_raw_comment(src.comment().into()).map_err(map)?;
        for i in 0..src.len() {
            ctl.check()?;
            let f = src.by_index_raw(i).map_err(map)?;
            let name = match names.get(f.name_raw()) {
                Some(n) => n.clone(),
                None => crate::model::normalize_path(&String::from_utf8_lossy(f.name_raw())),
            };
            if remove.iter().any(|r| under(shown(&name), r)) {
                removed += 1;
                continue;
            }
            if items.iter().any(|it| same_name(&it.name, &name)) {
                continue;
            }
            zw.raw_copy_file(f).map_err(map)?;
        }
        if !remove.is_empty() && removed == 0 {
            return Err(nothing_to_remove());
        }
        create::add_to_zip(&mut zw, &items, opts, ctl)?;
        let mut w = zw.finish().map_err(map)?;
        std::io::Write::flush(&mut w)?;
        Ok(())
    })();
    match result {
        Ok(()) => {
            drop(src);
            put_in_place(&tmp, archive)?;
            Ok(Created {
                files: vec![archive.to_path_buf()],
                items: items.len(),
                skipped: std::mem::take(&mut skipped),
                unreadable,
                ..Default::default()
            })
        }
        Err(e) => {
            let _ = fs::remove_file(&tmp);
            Err(e)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn name_matching() {
        assert!(same_name("Docs/A.txt", "docs/a.txt"));
        assert!(under("docs/a.txt", "docs"));
        assert!(under("docs", "docs/"));
        assert!(!under("docsx/a.txt", "docs"));
    }
}
