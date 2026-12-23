//! The archive browser: the archive shown as folders, search, details and
//! preview, opening a file with its program, dragging files out to
//! Explorer, and the extract / test / add / delete actions.

use super::app::{App, Msg};
use super::dialogs::ExtractDlg;
use super::theme::{pal, regular, semibold, Icon};
use super::widgets;
use crate::extract::{Collision, ExtractOptions, FolderMode, NoPrompt, Prompt};
use crate::formats::{self, OpenOptions};
use crate::jobs::JobKind;
use crate::model::{ArchiveInfo, Control, EntryKind};
use crate::util::{human_size, local_date_text};
use eframe::egui::{
    self, pos2, vec2, Align, Align2, CornerRadius, Frame, Key, Layout, Margin, Rect, RichText, Sense,
    Stroke, TextureHandle, Ui,
};
use std::cell::RefCell;
use std::collections::{BTreeSet, HashMap};
use std::path::PathBuf;
use std::sync::Arc;

const ROW_H: f32 = 30.0;
/// Larger selections are not dragged out (they would freeze the window
/// while being unpacked); Extract is offered instead.
const DRAG_LIMIT: u64 = 1024 * 1024 * 1024;

/// One row: a file, or a folder (stored in the archive or implied by paths).
#[derive(Clone, Debug)]
pub struct Node {
    pub path: String,
    pub name: String,
    pub dir: bool,
    pub entry: Option<usize>,
    pub size: u64,
    pub packed: u64,
    pub modified: Option<i64>,
    pub method: String,
    pub crc: Option<u32>,
    pub encrypted: bool,
    pub link: bool,
    /// Files inside (folders).
    pub files: usize,
}

#[derive(Clone)]
pub enum Preview {
    None,
    Loading(usize),
    Text(usize, String),
    Image(usize, Arc<egui::ColorImage>),
    Note(usize, String),
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum SortKey {
    Name,
    Size,
    Packed,
    Modified,
}

/// Folder, search text, order.
type RowKey = (String, String, SortKey, bool);

pub struct Browser {
    pub info: ArchiveInfo,
    pub password: Option<String>,
    /// The code page chosen for legacy names (`None`: the detected one).
    pub codepage: Option<u32>,
    /// The rows last computed, and for what.
    cache: RefCell<Option<(RowKey, Vec<usize>)>>,
    /// The folder shown, `/`-separated ("" is the top).
    pub cwd: String,
    pub nodes: Vec<Node>,
    by_path: HashMap<String, usize>,
    children: HashMap<String, Vec<usize>>,
    /// Selected rows (paths).
    pub selected: BTreeSet<String>,
    anchor: Option<String>,
    pub search: String,
    pub sort: SortKey,
    pub descending: bool,
    pub preview: Preview,
    texture: Option<(usize, TextureHandle)>,
    confirm_delete: bool,
    focus_search: bool,
}

fn parent_of(path: &str) -> &str {
    path.rfind('/').map(|i| &path[..i]).unwrap_or("")
}

impl Browser {
    pub fn new(info: ArchiveInfo, password: Option<String>) -> Browser {
        let mut nodes: Vec<Node> = Vec::new();
        let mut by_path: HashMap<String, usize> = HashMap::new();
        fn ensure_dir(path: &str, nodes: &mut Vec<Node>, by_path: &mut HashMap<String, usize>) -> usize {
            if let Some(i) = by_path.get(path) {
                return *i;
            }
            if !parent_of(path).is_empty() {
                ensure_dir(parent_of(path), nodes, by_path);
            }
            nodes.push(Node {
                path: path.to_string(),
                name: path.rsplit('/').next().unwrap_or(path).to_string(),
                dir: true,
                entry: None,
                size: 0,
                packed: 0,
                modified: None,
                method: String::new(),
                crc: None,
                encrypted: false,
                link: false,
                files: 0,
            });
            by_path.insert(path.to_string(), nodes.len() - 1);
            nodes.len() - 1
        }
        for e in &info.entries {
            // Shown as stored, minus leading slashes and drive letters (the
            // safety check still sees the original when extracting).
            let shown = e.path.trim_start_matches(['/', '\\']);
            let shown: String = shown.split('/').filter(|s| !s.is_empty()).collect::<Vec<_>>().join("/");
            if shown.is_empty() {
                continue;
            }
            if e.is_dir() {
                let i = ensure_dir(&shown, &mut nodes, &mut by_path);
                nodes[i].entry = Some(e.id);
                nodes[i].modified = e.modified;
                continue;
            }
            if !parent_of(&shown).is_empty() {
                ensure_dir(parent_of(&shown), &mut nodes, &mut by_path);
            }
            let node = Node {
                path: shown.clone(),
                name: shown.rsplit('/').next().unwrap_or(&shown).to_string(),
                dir: false,
                entry: Some(e.id),
                size: e.size.unwrap_or(0),
                packed: e.packed.unwrap_or(0),
                modified: e.modified,
                method: e.method.clone(),
                crc: e.crc,
                encrypted: e.encrypted,
                link: matches!(e.kind, EntryKind::Symlink | EntryKind::Hardlink),
                files: 0,
            };
            match by_path.get(&shown) {
                // A duplicate name: keep both rows.
                Some(_) => nodes.push(node),
                None => {
                    nodes.push(node);
                    by_path.insert(shown, nodes.len() - 1);
                }
            }
        }
        // Folder totals, deepest first.
        let mut order: Vec<usize> = (0..nodes.len()).collect();
        order.sort_by_key(|i| std::cmp::Reverse(nodes[*i].path.matches('/').count()));
        for i in order {
            let parent = parent_of(&nodes[i].path).to_string();
            if parent.is_empty() {
                continue;
            }
            if let Some(&pi) = by_path.get(&parent) {
                let (s, p, f) = (nodes[i].size, nodes[i].packed, if nodes[i].dir { nodes[i].files } else { 1 });
                let m = nodes[i].modified;
                let n = &mut nodes[pi];
                n.size += s;
                n.packed += p;
                n.files += f;
                if n.modified.is_none() || m > n.modified {
                    n.modified = n.modified.max(m);
                }
            }
        }
        let mut children: HashMap<String, Vec<usize>> = HashMap::new();
        for (i, n) in nodes.iter().enumerate() {
            children.entry(parent_of(&n.path).to_string()).or_default().push(i);
        }
        // Open straight into a single top folder.
        let mut cwd = String::new();
        if let Some(top) = children.get("") {
            if top.len() == 1 && nodes[top[0]].dir {
                cwd = nodes[top[0]].path.clone();
            }
        }
        Browser {
            info,
            password,
            codepage: None,
            cache: RefCell::new(None),
            cwd,
            nodes,
            by_path,
            children,
            selected: BTreeSet::new(),
            anchor: None,
            search: String::new(),
            sort: SortKey::Name,
            descending: false,
            preview: Preview::None,
            texture: None,
            confirm_delete: false,
            focus_search: false,
        }
    }

    pub fn preview_id(&self) -> Option<usize> {
        match &self.preview {
            Preview::None => None,
            Preview::Loading(i) | Preview::Text(i, _) | Preview::Image(i, _) | Preview::Note(i, _) => Some(*i),
        }
    }

    pub fn select_path(&mut self, path: &str) {
        self.selected.clear();
        self.selected.insert(path.to_string());
        self.anchor = Some(path.to_string());
    }

    /// Goes back to a folder after the archive was read again.
    pub fn show_folder(&mut self, path: &str) {
        if path.is_empty() || self.by_path.get(path).map(|i| self.nodes[*i].dir).unwrap_or(false) {
            self.cwd = path.to_string();
        }
    }

    /// The rows shown: the folder's children, or search hits anywhere.
    fn rows(&self) -> Vec<usize> {
        let key = (self.cwd.clone(), self.search.clone(), self.sort, self.descending);
        if let Some((k, v)) = &*self.cache.borrow() {
            if *k == key {
                return v.clone();
            }
        }
        let v = self.find_rows();
        *self.cache.borrow_mut() = Some((key, v.clone()));
        v
    }

    fn find_rows(&self) -> Vec<usize> {
        let mut v: Vec<usize> = if self.search.trim().is_empty() {
            self.children.get(&self.cwd).cloned().unwrap_or_default()
        } else {
            let q = self.search.trim().to_lowercase();
            (0..self.nodes.len()).filter(|i| self.nodes[*i].name.to_lowercase().contains(&q)).collect()
        };
        let n = &self.nodes;
        v.sort_by(|a, b| {
            let (x, y) = (&n[*a], &n[*b]);
            let by = match self.sort {
                SortKey::Name => x.name.to_lowercase().cmp(&y.name.to_lowercase()),
                SortKey::Size => x.size.cmp(&y.size),
                SortKey::Packed => x.packed.cmp(&y.packed),
                SortKey::Modified => x.modified.cmp(&y.modified),
            };
            y.dir.cmp(&x.dir).then(if self.descending { by.reverse() } else { by })
        });
        v
    }

    /// Entry ids under the selected rows (everything when nothing is selected).
    pub fn selected_ids(&self) -> Vec<usize> {
        if self.selected.is_empty() {
            return self.info.entries.iter().map(|e| e.id).collect();
        }
        let mut out = Vec::new();
        for n in &self.nodes {
            // The row itself or any folder above it.
            let mut at = n.path.as_str();
            let hit = loop {
                if self.selected.contains(at) {
                    break true;
                }
                at = parent_of(at);
                if at.is_empty() {
                    break false;
                }
            };
            if hit {
                if let Some(id) = n.entry {
                    out.push(id);
                }
            }
        }
        out
    }

    fn selection_size(&self) -> u64 {
        let ids: std::collections::HashSet<usize> = self.selected_ids().into_iter().collect();
        self.info.entries.iter().filter(|e| ids.contains(&e.id)).filter_map(|e| e.size).sum()
    }

    /// The single selected file, if exactly one file is selected.
    fn single_file(&self) -> Option<&Node> {
        if self.selected.len() != 1 {
            return None;
        }
        let path = self.selected.iter().next()?;
        let n = &self.nodes[*self.by_path.get(path)?];
        (!n.dir).then_some(n)
    }

    fn can_change(&self) -> bool {
        self.info.format.map(crate::update::can_update).unwrap_or(false)
            && self.info.volumes.len() <= 1
            && self.info.prefix_bytes == 0
    }

    fn go_up(&mut self) {
        if !self.search.is_empty() {
            self.search.clear();
            return;
        }
        if !self.cwd.is_empty() {
            let leaving = self.cwd.clone();
            self.cwd = parent_of(&self.cwd).to_string();
            self.select_path(&leaving);
        }
    }

    fn enter(&mut self, path: &str) {
        self.cwd = path.to_string();
        self.search.clear();
        self.selected.clear();
        self.anchor = None;
    }

    /// The base for extracting the selection (keeps paths relative to the
    /// folder shown).
    fn base(&self) -> Option<String> {
        (self.search.trim().is_empty() && !self.cwd.is_empty() && !self.selected.is_empty()).then(|| self.cwd.clone())
    }
}

fn is_image(name: &str) -> bool {
    let l = name.to_ascii_lowercase();
    [".png", ".jpg", ".jpeg", ".gif", ".bmp", ".webp", ".ico"].iter().any(|x| l.ends_with(x))
}

/// Decodes a preview for the bytes of a file.
fn make_preview(id: usize, name: &str, bytes: Vec<u8>, truncated: bool) -> Preview {
    if is_image(name) {
        return match image::load_from_memory(&bytes) {
            Ok(img) => {
                let small = img.thumbnail(900, 900).to_rgba8();
                let (w, h) = small.dimensions();
                Preview::Image(id, Arc::new(egui::ColorImage::from_rgba_unmultiplied([w as usize, h as usize], &small)))
            }
            Err(_) if truncated => Preview::Note(id, "The picture is too large to preview here.".into()),
            Err(_) => Preview::Note(id, "This picture could not be decoded.".into()),
        };
    }
    let sample = &bytes[..bytes.len().min(64 * 1024)];
    let text = match std::str::from_utf8(sample) {
        Ok(t) => Some(t.to_string()),
        // Cut in the middle of a character at the sample's end.
        Err(e) if e.valid_up_to() + 4 >= sample.len() => Some(String::from_utf8_lossy(&sample[..e.valid_up_to()]).into_owned()),
        Err(_) => {
            // UTF-16 text (Windows) starts with a byte order mark.
            if sample.len() >= 2 && sample[0] == 0xFF && sample[1] == 0xFE {
                let u: Vec<u16> = sample[2..].as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
                Some(String::from_utf16_lossy(&u))
            } else {
                None
            }
        }
    };
    match text {
        Some(t) if !t.chars().take(4096).any(|c| c == '\0') => {
            let mut t = t.replace("\r\n", "\n");
            if bytes.len() > sample.len() || truncated {
                t.push_str("\n…");
            }
            Preview::Text(id, t)
        }
        _ => Preview::Note(id, "No preview for this kind of file. Open it to view it with its program.".into()),
    }
}

impl App {
    fn browser_mut(&mut self) -> &mut Browser {
        self.browser.as_mut().expect("browser")
    }

    /// Starts loading the preview of the selected file.
    pub(super) fn request_preview(&mut self) {
        let Some(b) = &self.browser else { return };
        let Some(n) = b.single_file() else {
            self.browser_mut().preview = Preview::None;
            return;
        };
        let Some(id) = n.entry else { return };
        if b.preview_id() == Some(id) {
            return;
        }
        let name = n.name.clone();
        if self.demo {
            let text = crate::demo::preview(&n.path);
            self.browser_mut().preview = match text {
                Some(t) => Preview::Text(id, t),
                None => Preview::Note(id, "Demo: previews show for the text files.".into()),
            };
            return;
        }
        if n.encrypted && b.password.is_none() {
            self.browser_mut().preview = Preview::Note(id, "Encrypted. Extract or open it to enter the password.".into());
            return;
        }
        if n.size > 64 * 1024 * 1024 && !is_image(&name) {
            self.browser_mut().preview = Preview::Note(id, "Too large to preview. Open it to view it with its program.".into());
            return;
        }
        let path = b.info.path.clone();
        let pw = b.password.clone();
        let size = n.size;
        self.browser_mut().preview = Preview::Loading(id);
        self.spawn(move |send| {
            let scratch = crate::sys::work_dir("preview");
            let max = if is_image(&name) { 48 * 1024 * 1024 } else { 256 * 1024 };
            let r = formats::open(&path, &OpenOptions { password: pw.clone(), codepage: None })
                .and_then(|mut r| formats::read_entry(r.as_mut(), id, pw.as_deref(), &scratch, max));
            let _ = std::fs::remove_dir_all(&scratch);
            let p = match r {
                Ok(bytes) => make_preview(id, &name, bytes, size > max),
                Err(e) => Preview::Note(id, e.to_string()),
            };
            send(Msg::Preview(id, p));
        });
    }

    /// Opens the selected file with its program (from a temporary copy).
    fn open_selected_file(&mut self) {
        let Some(b) = &self.browser else { return };
        let Some(n) = b.single_file() else { return };
        if self.demo {
            self.demo_toast();
            return;
        }
        let Some(id) = n.entry else { return };
        let path = b.info.path.clone();
        let base = parent_of(&n.path).to_string();
        let pw = b.password.clone();
        let codepage = b.codepage;
        let archive = path.clone();
        let policy = self.queue.policy.lock().unwrap().clone();
        let tx = self.ask_tx.clone();
        let wake = self.wake();
        let saved = self.saved_passwords();
        self.spawn(move |send| {
            let dir = crate::shell::fresh_temp("open");
            let prompt = crate::jobs::AskPrompt::new(tx, wake, saved, Control::new());
            let r = (|| -> Result<(PathBuf, Option<String>), String> {
                let mut r = formats::open(&path, &OpenOptions { password: pw.clone(), codepage }).map_err(|e| e.to_string())?;
                let mut o = ExtractOptions::new(&dir);
                o.folder = FolderMode::Never;
                o.only = Some(vec![id]);
                o.base = (!base.is_empty()).then_some(base);
                o.password = pw;
                o.collision = Collision::Overwrite;
                let rep = crate::extract::extract(r.as_mut(), &o, &prompt, &Control::new()).map_err(|e| e.to_string())?;
                crate::jobs::remember(&policy, prompt.keep_password(), &rep.password, &path);
                if let Some((_, e)) = rep.errors.first() {
                    return Err(e.clone());
                }
                if let Some((p, why)) = rep.blocked.first() {
                    return Err(format!("{p}: {why}"));
                }
                std::fs::read_dir(&dir)
                    .ok()
                    .and_then(|mut rd| rd.find_map(|e| e.ok().map(|e| e.path())))
                    .map(|p| (p, rep.password.clone()))
                    .ok_or_else(|| "The file could not be taken out of the archive.".to_string())
            })();
            send(Msg::OpenTemp { archive, result: r });
        });
    }

    /// Drags the selection out to Explorer (unpacked to a temporary folder first).
    fn drag_selection(&mut self) {
        if self.demo {
            self.demo_toast();
            return;
        }
        let Some(b) = &self.browser else { return };
        if b.selected.is_empty() {
            return;
        }
        if b.selection_size() > DRAG_LIMIT {
            self.toast("That is a lot to drag; use Extract instead.", false);
            return;
        }
        if b.info.any_encrypted() && b.password.is_none() {
            self.toast("The archive is encrypted: use Extract (it asks for the password).", false);
            return;
        }
        let dir = crate::shell::fresh_temp("drag");
        let mut o = ExtractOptions::new(&dir);
        o.folder = FolderMode::Never;
        o.only = Some(b.selected_ids());
        o.base = b.base();
        o.password = b.password.clone();
        o.collision = Collision::Overwrite;
        let path = b.info.path.clone();
        let pw = b.password.clone();
        let result = formats::open(&path, &OpenOptions { password: pw, codepage: b.codepage })
            .and_then(|mut r| crate::extract::extract(r.as_mut(), &o, &NoPrompt, &Control::new()));
        match result {
            Ok(_) => {
                let items: Vec<PathBuf> = std::fs::read_dir(&dir)
                    .map(|rd| rd.flatten().map(|e| e.path()).filter(|p| !crate::util::file_name(p).starts_with(".archiveforge-")).collect())
                    .unwrap_or_default();
                if items.is_empty() {
                    return;
                }
                if let Err(e) = crate::shell::drag_out(self.hwnd, &items) {
                    self.toast(e, true);
                }
                self.release_pointer = true;
            }
            Err(e) => self.toast(e.to_string(), true),
        }
    }

    pub(super) fn extract_selection(&mut self, smart_here: bool) {
        let Some(b) = &self.browser else { return };
        let archive = b.info.path.clone();
        let ids = b.selected_ids();
        let all = b.selected.is_empty();
        let base = b.base();
        let password = b.password.clone();
        let codepage = b.codepage;
        if smart_here {
            let dest = archive.parent().map(|p| p.to_path_buf()).unwrap_or_default();
            let mut o = self.extract_options(&dest);
            o.only = (!all).then_some(ids);
            o.base = base;
            o.password = password;
            o.codepage = codepage;
            self.push_job(JobKind::Extract {
                archive,
                opts: o,
                delete_after: false,
                open_after: self.settings.open_folder_after,
            });
        } else {
            let mut d = ExtractDlg::new(vec![archive], &self.settings);
            d.only = (!all).then_some(ids);
            d.base = base;
            d.password = password;
            d.codepage = codepage;
            d.delete_after = false;
            self.extract_dlg = Some(d);
        }
    }

    fn delete_selection(&mut self) {
        let Some(b) = &self.browser else { return };
        let remove: Vec<String> = b.selected.iter().cloned().collect();
        let kind = JobKind::Change {
            archive: b.info.path.clone(),
            inputs: Vec::new(),
            base: None,
            remove,
            opts: crate::create::CreateOptions {
                names_codepage: b.codepage,
                ..self.settings.create.clone()
            },
            password: b.password.clone(),
        };
        self.browser_mut().selected.clear();
        self.push_job(kind);
    }

    fn add_files_dialog(&mut self) {
        if self.demo {
            self.demo_toast();
            return;
        }
        let Some(files) = rfd::FileDialog::new().set_title("Add files to the archive").pick_files() else {
            return;
        };
        let Some(b) = &self.browser else { return };
        self.add_dlg = Some(super::dialogs::AddDlg {
            archive: b.info.path.clone(),
            base: b.cwd.clone(),
            paths: files,
            password: b.password.clone(),
            codepage: b.codepage,
        });
    }

    pub(super) fn browse_keys(&mut self, ctx: &egui::Context) {
        if ctx.wants_keyboard_input() {
            if ctx.input(|i| i.key_pressed(Key::Enter)) {
                // Enter in the search box opens the first hit.
            }
            return;
        }
        let Some(b) = &self.browser else { return };
        let rows = b.rows();
        let (up, down, enter, back, all, del, find, ext) = ctx.input(|i| {
            (
                i.key_pressed(Key::ArrowUp),
                i.key_pressed(Key::ArrowDown),
                i.key_pressed(Key::Enter),
                i.key_pressed(Key::Backspace) || (i.modifiers.alt && i.key_pressed(Key::ArrowUp)),
                i.modifiers.command && i.key_pressed(Key::A),
                i.key_pressed(Key::Delete),
                i.modifiers.command && i.key_pressed(Key::F),
                i.modifiers.command && i.key_pressed(Key::E),
            )
        });
        let can_del = b.can_change() && !b.selected.is_empty();
        let cur = b.anchor.as_ref().and_then(|a| rows.iter().position(|i| b.nodes[*i].path == *a));
        let all_paths: Vec<String> = rows.iter().map(|i| b.nodes[*i].path.clone()).collect();
        if back {
            self.browser_mut().go_up();
            return;
        }
        if find {
            self.browser_mut().focus_search = true;
        }
        if ext {
            self.extract_selection(false);
            return;
        }
        if all {
            let bm = self.browser_mut();
            bm.selected = all_paths.into_iter().collect();
            return;
        }
        if del && can_del && !self.demo {
            self.browser_mut().confirm_delete = true;
            return;
        }
        if up || down {
            let next = match (cur, down) {
                (None, _) => 0,
                (Some(c), true) => (c + 1).min(rows.len().saturating_sub(1)),
                (Some(c), false) => c.saturating_sub(1),
            };
            if let Some(path) = all_paths.get(next).cloned() {
                self.browser_mut().select_path(&path);
                self.request_preview();
            }
        }
        if enter {
            let Some(b) = &self.browser else { return };
            if let Some(a) = b.anchor.clone() {
                if let Some(&i) = b.by_path.get(&a) {
                    if b.nodes[i].dir {
                        self.browser_mut().enter(&a);
                    } else {
                        self.open_selected_file();
                    }
                }
            }
        }
    }

    // ----------------------------------------------------------------------------------
    // The view
    // ----------------------------------------------------------------------------------

    pub(super) fn browse_view(&mut self, ctx: &egui::Context) {
        let p = super::theme::pal_ctx(ctx);
        // Details and preview on the right.
        egui::SidePanel::right("details")
            .exact_width(330.0)
            .resizable(false)
            .frame(Frame::new().fill(p.bg).inner_margin(Margin { left: 0, right: 20, top: 18, bottom: 18 }))
            .show(ctx, |ui| self.details_panel(ui));
        egui::CentralPanel::default()
            .frame(Frame::new().fill(p.bg).inner_margin(Margin { left: 24, right: 16, top: 18, bottom: 14 }))
            .show(ctx, |ui| self.list_panel(ui));
        self.delete_confirm(ctx);
    }

    fn summary_line(b: &Browser) -> String {
        let total = b.info.total_size();
        let packed = b.info.total_packed();
        let mut s = format!(
            "{} · {} file{} · {}",
            b.info.format.map(|f| f.label()).unwrap_or("Archive"),
            b.info.file_count(),
            if b.info.file_count() == 1 { "" } else { "s" },
            human_size(total)
        );
        if packed > 0 && total > 0 {
            s += &format!(" → {} ({:.0}%)", human_size(packed), packed as f64 * 100.0 / total as f64);
        } else if b.info.archive_size > 0 {
            s += &format!(" · archive {}", human_size(b.info.archive_size));
        }
        s
    }

    fn list_panel(&mut self, ui: &mut Ui) {
        let p = pal(ui);
        let Some(b) = &self.browser else { return };
        let title = crate::util::file_name(&b.info.path);
        let summary = Self::summary_line(b);
        let can_change = b.can_change() && !self.demo;
        let can_change_demo = b.can_change();
        let has_sel = !b.selected.is_empty();
        let mut action: Option<&str> = None;
        let mut names: Option<Option<u32>> = None;

        // Title and actions.
        ui.allocate_ui_with_layout(vec2(ui.available_width(), 52.0), Layout::left_to_right(Align::Center), |ui| {
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 2.0;
                let (r, _) = ui.allocate_exact_size(vec2(ui.available_width().min(520.0), 30.0), Sense::hover());
                widgets::text_in(ui, r, &title, semibold(22.0), p.text);
                ui.label(RichText::new(&summary).color(p.muted));
            });
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                let label = if has_sel { "Extract selected…" } else { "Extract…" };
                if widgets::primary_button(ui, &Icon::DOWNLOAD.with(label), true).clicked() {
                    action = Some("extract");
                }
                if widgets::ghost_button(ui, "Extract here").on_hover_text("Next to the archive, in a folder of its own when it holds several items").clicked() {
                    action = Some("here");
                }
                if widgets::icon_button(ui, Icon::CHECK, "Test the archive (checks every file)").clicked() {
                    action = Some("test");
                }
                if can_change_demo {
                    if widgets::icon_button(ui, Icon::ADD, "Add files to the archive").clicked() {
                        action = Some("add");
                    }
                    if has_sel && widgets::icon_button(ui, Icon::DELETE, "Remove the selected items from the archive").clicked() {
                        action = Some("delete");
                    }
                }
                if widgets::icon_button(ui, Icon::REFRESH, "Convert to another format").clicked() {
                    action = Some("convert");
                }
            });
        });

        // Badges: what kind of archive it is.
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing.x = 6.0;
            if b.info.any_encrypted() {
                widgets::badge(ui, &Icon::LOCK.with(if b.info.encrypted_names { "Encrypted, names hidden" } else { "Encrypted" }), p.warn);
            }
            if b.info.solid {
                widgets::badge(ui, "Solid", p.violet)
                    .on_hover_text("Files are compressed together: smaller, but taking out one file means reading the ones before it.");
            }
            if b.info.volumes.len() > 1 {
                widgets::badge(ui, &format!("{} parts", b.info.volumes.len()), p.info);
            }
            if b.info.prefix_bytes > 0 {
                widgets::badge(ui, "Self-extracting", p.info);
            }
            if let Some(cp) = b.info.codepage {
                let shown = |c: u32| if c == 65001 { "Unicode (UTF-8)".to_string() } else { crate::codepage::label(c) };
                egui::ComboBox::from_id_salt("names-codepage")
                    .selected_text(RichText::new(format!("Names: {}", shown(cp))).size(12.5))
                    .width(250.0)
                    .show_ui(ui, |ui| {
                        if ui.selectable_label(b.codepage.is_none(), "Detect").clicked() {
                            names = Some(None);
                        }
                        for c in crate::codepage::CANDIDATES.iter().map(|c| c.0).chain([65001]) {
                            if ui.selectable_label(b.codepage == Some(c), shown(c)).clicked() {
                                names = Some(Some(c));
                            }
                        }
                    })
                    .response
                    .on_hover_text("This archive does not say how its names were written. If they look wrong, choose another language here; extracting uses the names shown.");
            }
            if !b.info.comment.is_empty() {
                widgets::badge(ui, &Icon::COMMENT.with("Comment"), p.slate).on_hover_text(b.info.comment.clone());
            }
            if !can_change_demo {
                widgets::badge(ui, "Read-only format", p.slate)
                    .on_hover_text("Files can be extracted; to change it, convert it to zip or 7z.");
            }
        });
        ui.add_space(4.0);

        // Path and search.
        let mut go: Option<String> = None;
        let mut up = false;
        let at_top = b.cwd.is_empty() && b.search.is_empty();
        let mut crumbs = vec![(String::new(), crate::util::file_name(&b.info.path))];
        let mut acc = String::new();
        for part in b.cwd.split('/').filter(|s| !s.is_empty()) {
            if !acc.is_empty() {
                acc.push('/');
            }
            acc.push_str(part);
            crumbs.push((acc.clone(), part.to_string()));
        }
        widgets::row(ui, 36.0, |ui| {
            if ui.add_enabled(!at_top, egui::Button::new(RichText::new(Icon::UP.glyph()).size(14.0)).frame(false)).on_hover_text("Up one folder (Backspace)").clicked() {
                up = true;
            }
            let width = (ui.available_width() - 290.0).max(120.0);
            ui.allocate_ui_with_layout(vec2(width, 30.0), Layout::left_to_right(Align::Center), |ui| {
                ui.spacing_mut().item_spacing.x = 2.0;
                let n = crumbs.len();
                let start = n.saturating_sub(4);
                if start > 0 {
                    ui.label(RichText::new("…").color(p.faint));
                }
                for (i, (path, name)) in crumbs.into_iter().enumerate().skip(start) {
                    if i > start {
                        ui.label(RichText::new(Icon::CHEVRON_RIGHT.glyph()).size(10.0).color(p.faint));
                    }
                    let last = i == n - 1;
                    let short: String = if name.chars().count() > 28 { format!("{}…", name.chars().take(27).collect::<String>()) } else { name.clone() };
                    let font = if last { semibold(14.0) } else { regular(14.0) };
                    let galley_w = ui.fonts(|f| f.layout_no_wrap(short.clone(), font.clone(), p.text).size().x) + 16.0;
                    let (r, resp) = ui.allocate_exact_size(vec2(galley_w, 26.0), Sense::click());
                    if resp.hovered() && !last {
                        ui.painter().rect_filled(r, CornerRadius::same(6), p.hover);
                    }
                    widgets::text_in(ui, r.shrink2(vec2(6.0, 0.0)), &short, font, if last { p.text } else { p.muted });
                    if resp.clicked() && !last {
                        go = Some(path);
                    }
                }
            });
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                let focus = self.browser.as_ref().map(|b| b.focus_search).unwrap_or(false);
                let bm = self.browser.as_mut().unwrap();
                let r = widgets::text_field(ui, &mut bm.search, "Search in the archive (Ctrl+F)", 270.0);
                if focus {
                    r.request_focus();
                    bm.focus_search = false;
                }
            });
        });
        if up {
            self.browser_mut().go_up();
        }
        if let Some(g) = go {
            self.browser_mut().enter(&g);
        }
        ui.add_space(4.0);

        // The table.
        self.table(ui);

        if let Some(cp) = names {
            if self.demo {
                self.demo_toast();
            } else if let Some(b) = &self.browser {
                let (path, pw) = (b.info.path.clone(), b.password.clone());
                self.open_archive_as(path, pw, cp);
            }
        }
        match action {
            Some("extract") => self.extract_selection(false),
            Some("here") => {
                if self.demo {
                    self.demo_toast();
                } else {
                    self.extract_selection(true);
                }
            }
            Some("test") => {
                let b = self.browser.as_ref().unwrap();
                let k = JobKind::Test {
                    archive: b.info.path.clone(),
                    password: b.password.clone(),
                };
                self.push_job(k);
            }
            Some("add") => self.add_files_dialog(),
            Some("delete") => {
                if self.demo {
                    self.demo_toast();
                } else if can_change {
                    self.browser_mut().confirm_delete = true;
                }
            }
            Some("convert") => {
                let b = self.browser.as_ref().unwrap();
                self.convert_dlg = Some(super::dialogs::ConvertDlg::new(b.info.path.clone(), b.password.clone(), &self.settings));
            }
            _ => {}
        }
    }

    fn table(&mut self, ui: &mut Ui) {
        let p = pal(ui);
        let Some(b) = &self.browser else { return };
        let rows = b.rows();
        let searching = !b.search.trim().is_empty();
        let full = ui.available_rect_before_wrap();
        let w = full.width();
        // Column layout: name takes what is left.
        let cols = [("Size", 92.0), ("Packed", 92.0), ("Modified", 128.0), ("Method", 100.0), ("CRC", 82.0)];
        let fixed: f32 = cols.iter().map(|c| c.1).sum::<f32>() + 28.0;
        let name_w = (w - fixed).max(160.0);

        // Header.
        let (hrect, _) = ui.allocate_exact_size(vec2(w, 28.0), Sense::hover());
        ui.painter().hline(hrect.x_range(), hrect.bottom(), Stroke::new(1.0_f32, p.border));
        let mut x = hrect.left() + 8.0;
        let mut new_sort: Option<SortKey> = None;
        let header = |ui: &Ui, x: f32, width: f32, label: &str, key: Option<SortKey>, right: bool| -> bool {
            let r = Rect::from_min_size(pos2(x, hrect.top()), vec2(width - 8.0, hrect.height()));
            let resp = ui.interact(r, ui.id().with(("hdr", label)), if key.is_some() { Sense::click() } else { Sense::hover() });
            let mut text = label.to_string();
            if key == Some(b.sort) {
                text.push_str(if b.descending { " ↓" } else { " ↑" });
            }
            let color = if resp.hovered() && key.is_some() { p.text } else { p.muted };
            let (pos, align) = if right { (r.right_center(), Align2::RIGHT_CENTER) } else { (r.left_center(), Align2::LEFT_CENTER) };
            ui.painter().text(pos, align, text, semibold(12.5), color);
            resp.clicked()
        };
        if header(ui, x + 28.0, name_w - 28.0, "Name", Some(SortKey::Name), false) {
            new_sort = Some(SortKey::Name);
        }
        x += name_w;
        for (label, width) in cols {
            let key = match label {
                "Size" => Some(SortKey::Size),
                "Packed" => Some(SortKey::Packed),
                "Modified" => Some(SortKey::Modified),
                _ => None,
            };
            if header(ui, x, width, label, key, matches!(label, "Size" | "Packed")) {
                new_sort = key;
            }
            x += width;
        }
        if let Some(k) = new_sort {
            let bm = self.browser_mut();
            if bm.sort == k {
                bm.descending = !bm.descending;
            } else {
                bm.sort = k;
                bm.descending = matches!(k, SortKey::Size | SortKey::Packed | SortKey::Modified);
            }
        }

        let Some(b) = &self.browser else { return };
        if rows.is_empty() {
            ui.add_space(30.0);
            if searching {
                widgets::empty_state(ui, Icon::SEARCH, p.faint, "Nothing matches", "No name in the archive contains that text.");
            } else {
                widgets::empty_state(ui, Icon::FOLDER, p.faint, "This folder is empty", "");
            }
            return;
        }
        enum Ev {
            Click(usize, egui::Modifiers),
            Double(usize),
            Drag(usize),
            Menu(usize, &'static str),
        }
        let mut events: Vec<Ev> = Vec::new();
        let can_change = b.can_change();
        egui::ScrollArea::vertical().auto_shrink([false, false]).show_rows(ui, ROW_H, rows.len(), |ui, range| {
            for ri in range {
                let ni = rows[ri];
                let n = &b.nodes[ni];
                let (rect, resp) = ui.allocate_exact_size(vec2(w, ROW_H), Sense::click_and_drag());
                let sel = b.selected.contains(&n.path);
                if sel {
                    ui.painter().rect_filled(rect, CornerRadius::same(6), p.selected);
                } else if resp.hovered() {
                    ui.painter().rect_filled(rect, CornerRadius::same(6), p.hover);
                }
                let mut x = rect.left() + 8.0;
                let icon = if n.dir {
                    Icon::FOLDER
                } else if n.link {
                    Icon::LINK
                } else if is_image(&n.name) {
                    Icon::PICTURE
                } else {
                    Icon::PAGE
                };
                ui.painter().text(
                    pos2(x + 9.0, rect.center().y),
                    Align2::CENTER_CENTER,
                    icon.glyph(),
                    regular(15.0),
                    if n.dir { p.accent } else { p.muted },
                );
                let label = if searching { n.path.clone() } else { n.name.clone() };
                let mut name_rect = Rect::from_min_max(pos2(x + 28.0, rect.top()), pos2(x + name_w - 8.0, rect.bottom()));
                if n.encrypted {
                    ui.painter().text(
                        pos2(name_rect.right() - 6.0, rect.center().y),
                        Align2::RIGHT_CENTER,
                        Icon::LOCK.glyph(),
                        regular(12.0),
                        p.warn,
                    );
                    name_rect.max.x -= 20.0;
                }
                widgets::text_in(ui, name_rect, &label, regular(14.0), p.text);
                x += name_w;
                let cells: [(String, bool); 5] = [
                    (if n.dir { format!("{} item{}", n.files, if n.files == 1 { "" } else { "s" }) } else { human_size(n.size) }, true),
                    (if n.packed > 0 { human_size(n.packed) } else { String::new() }, true),
                    (n.modified.map(local_date_text).unwrap_or_default(), false),
                    (n.method.clone(), false),
                    (n.crc.filter(|c| *c != 0).map(|c| format!("{c:08X}")).unwrap_or_default(), false),
                ];
                for ((text, right), (_, width)) in cells.iter().zip(cols) {
                    let r = Rect::from_min_size(pos2(x, rect.top()), vec2(width - 10.0, rect.height()));
                    let g = widgets::elided(ui, text, regular(13.0), p.muted, r.width());
                    let gx = if *right { r.right() - g.size().x } else { r.left() };
                    ui.painter().galley(pos2(gx, rect.center().y - g.size().y / 2.0), g, p.muted);
                    x += width;
                }
                if resp.drag_started() {
                    events.push(Ev::Drag(ni));
                } else if resp.double_clicked() {
                    events.push(Ev::Double(ni));
                } else if resp.clicked() {
                    events.push(Ev::Click(ni, ui.input(|i| i.modifiers)));
                }
                resp.context_menu(|ui| {
                    if !n.dir && ui.button(Icon::OPEN.with("Open")).clicked() {
                        events.push(Ev::Menu(ni, "open"));
                        ui.close_menu();
                    }
                    if n.dir && ui.button(Icon::FOLDER_OPEN.with("Open folder")).clicked() {
                        events.push(Ev::Menu(ni, "enter"));
                        ui.close_menu();
                    }
                    if ui.button(Icon::DOWNLOAD.with("Extract to…")).clicked() {
                        events.push(Ev::Menu(ni, "extract"));
                        ui.close_menu();
                    }
                    if ui.button(Icon::COPY.with("Copy name")).clicked() {
                        events.push(Ev::Menu(ni, "copy"));
                        ui.close_menu();
                    }
                    if can_change && ui.button(Icon::DELETE.with("Remove from archive")).clicked() {
                        events.push(Ev::Menu(ni, "delete"));
                        ui.close_menu();
                    }
                });
            }
        });

        for ev in events {
            match ev {
                Ev::Click(ni, m) => {
                    let rows_now = rows.clone();
                    let bm = self.browser_mut();
                    let path = bm.nodes[ni].path.clone();
                    if m.command {
                        if !bm.selected.remove(&path) {
                            bm.selected.insert(path.clone());
                        }
                        bm.anchor = Some(path);
                    } else if m.shift {
                        let a = bm.anchor.as_ref().and_then(|a| rows_now.iter().position(|i| bm.nodes[*i].path == *a));
                        let c = rows_now.iter().position(|i| *i == ni);
                        if let (Some(a), Some(c)) = (a, c) {
                            let (lo, hi) = (a.min(c), a.max(c));
                            bm.selected = rows_now[lo..=hi].iter().map(|i| bm.nodes[*i].path.clone()).collect();
                        }
                    } else {
                        bm.select_path(&path);
                    }
                    self.request_preview();
                }
                Ev::Double(ni) => {
                    let n = self.browser.as_ref().unwrap().nodes[ni].clone();
                    if n.dir {
                        self.browser_mut().enter(&n.path);
                    } else {
                        self.browser_mut().select_path(&n.path);
                        self.open_selected_file();
                    }
                }
                Ev::Drag(ni) => {
                    let path = self.browser.as_ref().unwrap().nodes[ni].path.clone();
                    if !self.browser.as_ref().unwrap().selected.contains(&path) {
                        self.browser_mut().select_path(&path);
                    }
                    self.drag_selection();
                }
                Ev::Menu(ni, what) => {
                    let n = self.browser.as_ref().unwrap().nodes[ni].clone();
                    if !self.browser.as_ref().unwrap().selected.contains(&n.path) {
                        self.browser_mut().select_path(&n.path);
                    }
                    match what {
                        "open" => self.open_selected_file(),
                        "enter" => self.browser_mut().enter(&n.path),
                        "extract" => self.extract_selection(false),
                        "copy" => ui.ctx().copy_text(n.name.clone()),
                        "delete" => {
                            if self.demo {
                                self.demo_toast();
                            } else {
                                self.browser_mut().confirm_delete = true;
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
    }

    fn details_panel(&mut self, ui: &mut Ui) {
        let p = pal(ui);
        let Some(b) = &self.browser else { return };
        // Make the texture for an image preview.
        if let Preview::Image(id, img) = &b.preview {
            let need = b.texture.as_ref().map(|(t, _)| t != id).unwrap_or(true);
            if need {
                let tex = ui.ctx().load_texture("preview", (**img).clone(), egui::TextureOptions::LINEAR);
                let id = *id;
                self.browser_mut().texture = Some((id, tex));
            }
        }
        let Some(b) = &self.browser else { return };
        let mut open = false;
        let mut extract = false;
        widgets::card(ui, |ui| {
            ui.set_min_height(ui.available_height() - 34.0);
            let sel: Vec<&Node> = b.selected.iter().filter_map(|s| b.by_path.get(s)).map(|i| &b.nodes[*i]).collect();
            if sel.is_empty() {
                ui.label(RichText::new("Archive").font(semibold(16.0)));
                ui.add_space(6.0);
                let rows: Vec<(&str, String)> = vec![
                    ("Format", b.info.format.map(|f| f.label().to_string()).unwrap_or_default()),
                    ("Files", b.info.file_count().to_string()),
                    ("Unpacked", human_size(b.info.total_size())),
                    ("On disk", human_size(b.info.archive_size)),
                    ("Location", b.info.path.parent().map(|p| p.display().to_string()).unwrap_or_default()),
                ];
                for (k, v) in rows {
                    kv(ui, k, &v);
                }
                for w in &b.info.warnings {
                    ui.add_space(6.0);
                    widgets::note_card(ui, Icon::WARNING, p.warn, w);
                }
                ui.add_space(10.0);
                widgets::para(ui, "Select a file to see its details and a preview. Double-click opens it; drag files out to Explorer to copy them.");
                return;
            }
            if sel.len() > 1 {
                let total: u64 = sel.iter().map(|n| n.size).sum();
                ui.label(RichText::new(format!("{} items selected", sel.len())).font(semibold(16.0)));
                kv(ui, "Total size", &human_size(total));
                return;
            }
            let n = sel[0];
            let (r, _) = ui.allocate_exact_size(vec2(ui.available_width(), 24.0), Sense::hover());
            widgets::text_in(ui, r, &n.name, semibold(16.0), p.text);
            ui.add_space(4.0);
            if n.dir {
                kv(ui, "Contains", &format!("{} files", n.files));
                kv(ui, "Size", &human_size(n.size));
            } else {
                kv(ui, "Size", &format!("{} ({} bytes)", human_size(n.size), n.size));
                if n.packed > 0 {
                    let ratio = if n.size > 0 { format!(" · {:.0}%", n.packed as f64 * 100.0 / n.size as f64) } else { String::new() };
                    kv(ui, "Packed", &format!("{}{ratio}", human_size(n.packed)));
                }
                if !n.method.is_empty() {
                    kv(ui, "Method", &n.method);
                }
                if let Some(c) = n.crc.filter(|c| *c != 0) {
                    kv(ui, "CRC32", &format!("{c:08X}"));
                }
                kv(ui, "Encrypted", if n.encrypted { "Yes" } else { "No" });
            }
            if let Some(m) = n.modified {
                kv(ui, "Modified", &local_date_text(m));
            }
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                if !n.dir && widgets::ghost_button(ui, &Icon::OPEN.with("Open")).clicked() {
                    open = true;
                }
                if widgets::ghost_button(ui, &Icon::DOWNLOAD.with("Extract…")).clicked() {
                    extract = true;
                }
            });
            if n.dir {
                return;
            }
            ui.add_space(8.0);
            widgets::divider(ui);
            ui.add_space(8.0);
            match &b.preview {
                Preview::Loading(_) => {
                    ui.horizontal(|ui| {
                        ui.add(egui::Spinner::new().color(p.accent));
                        ui.label(RichText::new("Loading preview…").color(p.muted));
                    });
                }
                Preview::Text(_, t) => {
                    egui::ScrollArea::both().id_salt("preview-text").auto_shrink([false, false]).show(ui, |ui| {
                        if super::has_rtl(t) {
                            for line in t.lines().take(400) {
                                super::bidi::label(ui, if line.is_empty() { " " } else { line }, 13.0, false, p.text);
                            }
                        } else {
                            ui.add(egui::Label::new(RichText::new(t.as_str()).monospace().size(12.5).color(p.text)).extend());
                        }
                    });
                }
                Preview::Image(id, _) => {
                    if let Some((tid, tex)) = &b.texture {
                        if tid == id {
                            let avail = ui.available_size();
                            let size = tex.size_vec2();
                            let scale = (avail.x / size.x).min((avail.y - 10.0) / size.y).min(1.0);
                            ui.vertical_centered(|ui| {
                                ui.image((tex.id(), size * scale));
                            });
                        }
                    }
                }
                Preview::Note(_, t) => widgets::para(ui, t),
                Preview::None => {}
            }
        });
        if open {
            self.open_selected_file();
        }
        if extract {
            self.extract_selection(false);
        }
    }

    fn delete_confirm(&mut self, ctx: &egui::Context) {
        let Some(b) = &self.browser else { return };
        if !b.confirm_delete {
            return;
        }
        let p = super::theme::pal_ctx(ctx);
        let n = b.selected.len();
        let name = crate::util::file_name(&b.info.path);
        let mut choice = None;
        let m = egui::Modal::new(egui::Id::new("confirm-delete")).frame(widgets::modal_frame(&p)).show(ctx, |ui| {
            ui.set_width(440.0);
            widgets::dialog_title(ui, "Remove from the archive?", &name);
            ui.add_space(6.0);
            widgets::para(
                ui,
                &format!(
                    "{n} selected item{} will be removed from the archive. The archive is rewritten; the original is only replaced when that succeeds.",
                    if n == 1 { "" } else { "s" }
                ),
            );
            ui.add_space(12.0);
            widgets::button_row(ui, |ui| {
                if widgets::primary_button(ui, "Remove", true).clicked() {
                    choice = Some(true);
                }
                if widgets::ghost_button(ui, "Cancel").clicked() {
                    choice = Some(false);
                }
            });
        });
        if m.should_close() {
            choice = Some(false);
        }
        if let Some(c) = choice {
            self.browser_mut().confirm_delete = false;
            if c {
                self.delete_selection();
            }
        }
    }
}

/// A key: value line in the details card.
fn kv(ui: &mut Ui, key: &str, value: &str) {
    let p = pal(ui);
    ui.horizontal(|ui| {
        let (r, _) = ui.allocate_exact_size(vec2(88.0, 20.0), Sense::hover());
        ui.painter().text(r.left_center(), Align2::LEFT_CENTER, key, regular(13.0), p.muted);
        let (r, resp) = ui.allocate_exact_size(vec2(ui.available_width(), 20.0), Sense::hover());
        let cut = widgets::text_in(ui, r, value, regular(13.0), p.text);
        if cut {
            resp.on_hover_text(value);
        }
    });
}
