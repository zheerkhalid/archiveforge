//! Things done through the Windows shell: dragging files out to Explorer,
//! putting files on the clipboard, opening an archive's file with its
//! program (from a temporary copy) and handing an archive to the e-mail
//! program.
//!
//! Functions that run a drag must be called on the window's thread.

use crate::sys::wide;
use std::ffi::c_void;
use std::path::{Path, PathBuf};
use windows::core::{PCSTR, PCWSTR, PWSTR};
use windows::Win32::Foundation::HWND;
use windows::Win32::System::Com::{CoInitializeEx, IDataObject, COINIT_APARTMENTTHREADED};
use windows::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
use windows::Win32::System::Ole::{OleFlushClipboard, OleInitialize, OleSetClipboard, DROPEFFECT_COPY};
use windows::Win32::UI::Shell::Common::ITEMIDLIST;
use windows::Win32::UI::Shell::{
    BHID_DataObject, ILCreateFromPathW, ILFree, IShellItemArray, SHCreateShellItemArrayFromIDLists, SHDoDragDrop,
};

/// COM / OLE must be initialised on every thread that uses the shell.
fn ensure_com() {
    thread_local! {
        static DONE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    }
    DONE.with(|d| {
        if !d.get() {
            // SAFETY: initialising twice on a thread is allowed.
            unsafe {
                if OleInitialize(None).is_err() {
                    let _ = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
                }
            }
            d.set(true);
        }
    });
}

struct IdLists(Vec<*mut ITEMIDLIST>);

impl IdLists {
    fn new(paths: &[PathBuf]) -> IdLists {
        let mut v = Vec::new();
        for p in paths {
            let w = wide(&p.to_string_lossy());
            // SAFETY: valid string; freed in Drop.
            let pidl = unsafe { ILCreateFromPathW(PCWSTR(w.as_ptr())) };
            if !pidl.is_null() {
                v.push(pidl);
            }
        }
        IdLists(v)
    }
}

impl Drop for IdLists {
    fn drop(&mut self) {
        for p in &self.0 {
            // SAFETY: created by ILCreateFromPathW.
            unsafe { ILFree(Some(*p)) };
        }
    }
}

fn data_object(paths: &[PathBuf]) -> Result<IDataObject, String> {
    ensure_com();
    let lists = IdLists::new(paths);
    if lists.0.is_empty() {
        return Err("The files are no longer there.".into());
    }
    let refs: Vec<*const ITEMIDLIST> = lists.0.iter().map(|p| *p as *const ITEMIDLIST).collect();
    // SAFETY: the id lists outlive the calls; COM objects are reference counted.
    unsafe {
        let array: IShellItemArray = SHCreateShellItemArrayFromIDLists(&refs).map_err(|e| e.to_string())?;
        array
            .BindToHandler::<_, IDataObject>(None, &BHID_DataObject)
            .map_err(|e| e.to_string())
    }
}

/// Drags files out of the window (copy only). Returns when the user drops
/// them or gives up; `Ok(true)` when something took them. Call while the
/// mouse button is still down.
pub fn drag_out(window: isize, paths: &[PathBuf]) -> Result<bool, String> {
    let data = data_object(paths)?;
    // SAFETY: a modal drag loop on the window thread with a live data object.
    let effect = unsafe { SHDoDragDrop(HWND(window as *mut c_void), &data, None, DROPEFFECT_COPY) };
    match effect {
        Ok(e) => Ok(e.0 != 0),
        Err(e) => Err(format!("The drag could not start: {e}")),
    }
}

/// Puts files on the clipboard so they can be pasted in Explorer.
pub fn copy_files(paths: &[PathBuf]) -> Result<(), String> {
    let data = data_object(paths)?;
    // SAFETY: OLE is initialised on this thread by `data_object`.
    unsafe {
        OleSetClipboard(&data).map_err(|e| format!("The clipboard is busy: {e}"))?;
        let _ = OleFlushClipboard();
    }
    Ok(())
}

/// A folder for files taken out of an archive to be opened or dragged;
/// each gets its own so names never collide. Removed when the window
/// closes (and by `clean_stale_temp` after a crash).
pub fn fresh_temp(tag: &str) -> PathBuf {
    crate::sys::work_dir(tag)
}

/// Removes this run's temporary folders.
pub fn clean_own_temp() {
    let marker = format!("-{}-", std::process::id());
    if let Ok(rd) = std::fs::read_dir(crate::sys::temp_root()) {
        for e in rd.flatten() {
            if e.file_name().to_string_lossy().contains(&marker) {
                let _ = std::fs::remove_dir_all(e.path());
            }
        }
    }
}

// ---------------------------------------------------------------------------
// E-mail (Simple MAPI, loaded only when used)
// ---------------------------------------------------------------------------

#[repr(C)]
struct MapiFileDescW {
    reserved: u32,
    flags: u32,
    position: u32,
    path_name: PWSTR,
    file_name: PWSTR,
    file_type: *mut c_void,
}

#[repr(C)]
struct MapiMessageW {
    reserved: u32,
    subject: PWSTR,
    note_text: PWSTR,
    message_type: PWSTR,
    date_received: PWSTR,
    conversation_id: PWSTR,
    flags: u32,
    originator: *mut c_void,
    recip_count: u32,
    recips: *mut c_void,
    file_count: u32,
    files: *mut MapiFileDescW,
}

type SendMailW = unsafe extern "system" fn(usize, usize, *const MapiMessageW, u32, u32) -> u32;

/// Opens a new e-mail in the default mail program with the file attached.
pub fn email_file(path: &Path) -> Result<(), String> {
    const MAPI_LOGON_UI: u32 = 1;
    const MAPI_DIALOG: u32 = 8;
    let mut subject = wide(&crate::util::file_name(path));
    let mut full = wide(&path.to_string_lossy());
    let mut name = wide(&crate::util::file_name(path));
    let mut file = MapiFileDescW {
        reserved: 0,
        flags: 0,
        position: u32::MAX,
        path_name: PWSTR(full.as_mut_ptr()),
        file_name: PWSTR(name.as_mut_ptr()),
        file_type: std::ptr::null_mut(),
    };
    let msg = MapiMessageW {
        reserved: 0,
        subject: PWSTR(subject.as_mut_ptr()),
        note_text: PWSTR::null(),
        message_type: PWSTR::null(),
        date_received: PWSTR::null(),
        conversation_id: PWSTR::null(),
        flags: 0,
        originator: std::ptr::null_mut(),
        recip_count: 0,
        recips: std::ptr::null_mut(),
        file_count: 1,
        files: &mut file,
    };
    let lib = wide("mapi32.dll");
    // SAFETY: the library is the system's Simple MAPI stub; the message and
    // its strings live until the call returns.
    unsafe {
        let h = LoadLibraryW(PCWSTR(lib.as_ptr()))
            .map_err(|_| "No e-mail program is set up on this PC; the archive is shown in Explorer instead.".to_string())?;
        let Some(f) = GetProcAddress(h, PCSTR(c"MAPISendMailW".as_ptr().cast())) else {
            return Err("The e-mail program does not accept attachments this way; the archive is shown in Explorer instead.".into());
        };
        let send: SendMailW = std::mem::transmute(f);
        match send(0, 0, &msg, MAPI_LOGON_UI | MAPI_DIALOG, 0) {
            0 | 1 => Ok(()),
            code => Err(format!(
                "The e-mail program could not start a message (code {code}); the archive is shown in Explorer instead."
            )),
        }
    }
}
