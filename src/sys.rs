//! Small Windows helpers: the console for command-line use, opening things
//! with their default program, showing a file in Explorer, and the
//! single-instance guard.

use std::path::Path;
use windows::core::{w, PCWSTR};
use windows::Win32::Foundation::{
    CloseHandle, GetLastError, ERROR_ALREADY_EXISTS, GENERIC_READ, GENERIC_WRITE, HANDLE, HWND,
};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAGS_AND_ATTRIBUTES, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
};
use windows::Win32::System::Console::{
    AttachConsole, GetStdHandle, SetStdHandle, ATTACH_PARENT_PROCESS, STD_ERROR_HANDLE, STD_HANDLE,
    STD_OUTPUT_HANDLE,
};
use windows::Win32::System::Threading::CreateMutexW;
use windows::Win32::UI::Shell::ShellExecuteW;
use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

/// NUL-terminated UTF-16 copy of a string.
pub fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

unsafe fn std_handle_usable(which: STD_HANDLE) -> bool {
    match GetStdHandle(which) {
        Ok(h) => !h.0.is_null() && !h.is_invalid(),
        Err(_) => false,
    }
}

/// The release build is a windowed program without a console. When it is
/// started from a terminal for a command (`--show`, `--clean`, `--selftest`),
/// this connects its output to that terminal. Redirected output is left alone.
pub fn attach_parent_console() {
    // SAFETY: console API calls with constant arguments; a handle opened here
    // is handed over to the process's standard handle table.
    unsafe {
        if AttachConsole(ATTACH_PARENT_PROCESS).is_err() {
            return;
        }
        for which in [STD_OUTPUT_HANDLE, STD_ERROR_HANDLE] {
            if std_handle_usable(which) {
                continue;
            }
            if let Ok(console) = CreateFileW(
                w!("CONOUT$"),
                GENERIC_READ.0 | GENERIC_WRITE.0,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                None,
                OPEN_EXISTING,
                FILE_FLAGS_AND_ATTRIBUTES(0),
                HANDLE::default(),
            ) {
                let _ = SetStdHandle(which, console);
            }
        }
    }
}

fn shell_open(file: &str, params: &str) -> Result<(), String> {
    let f = wide(file);
    let p = wide(params);
    // SAFETY: NUL-terminated strings that outlive the call.
    let r = unsafe {
        ShellExecuteW(
            HWND::default(),
            w!("open"),
            PCWSTR(f.as_ptr()),
            if params.is_empty() {
                PCWSTR::null()
            } else {
                PCWSTR(p.as_ptr())
            },
            PCWSTR::null(),
            SW_SHOWNORMAL,
        )
    };
    if r.0 as usize > 32 {
        Ok(())
    } else {
        Err(format!("Windows could not open \"{file}\"."))
    }
}

/// Opens a file, folder or web address with its default program. Web
/// addresses are only ever opened when the user clicks something.
pub fn open(target: &str) -> Result<(), String> {
    shell_open(target, "")
}

/// Shows a file selected in an Explorer window.
pub fn show_in_explorer(path: &Path) -> Result<(), String> {
    shell_open("explorer.exe", &format!("/select,\"{}\"", path.display()))
}

/// Holds the named mutex that marks the running window.
pub struct InstanceGuard(HANDLE);

// SAFETY: a mutex handle may be closed from any thread.
unsafe impl Send for InstanceGuard {}

impl Drop for InstanceGuard {
    fn drop(&mut self) {
        // SAFETY: the handle was created by `single_instance` and is closed once.
        unsafe {
            let _ = CloseHandle(self.0);
        }
    }
}

/// Claims a named mutex. `None` means another ArchiveForge window holds it.
pub fn single_instance(name: &str) -> Option<InstanceGuard> {
    let name = wide(name);
    // SAFETY: creating a named mutex; the name outlives the call.
    unsafe {
        let handle = CreateMutexW(None, false, PCWSTR(name.as_ptr())).ok()?;
        if GetLastError() == ERROR_ALREADY_EXISTS {
            let _ = CloseHandle(handle);
            return None;
        }
        Some(InstanceGuard(handle))
    }
}


/// The folder for ArchiveForge's temporary files (`%TEMP%\ArchiveForge`).
pub fn temp_root() -> std::path::PathBuf {
    // Tests (and anyone who wants it elsewhere) can move it.
    let dir = match std::env::var_os("ARCHIVEFORGE_TEMP").filter(|d| !d.is_empty()) {
        Some(d) => std::path::PathBuf::from(d),
        None => std::env::temp_dir().join("ArchiveForge"),
    };
    let _ = std::fs::create_dir_all(&dir);
    dir
}

/// A new, empty working folder under [`temp_root`], unique even for jobs
/// that start in the same second.
pub fn work_dir(tag: &str) -> std::path::PathBuf {
    static N: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = temp_root().join(format!("{tag}-{}-{n}-{}", std::process::id(), crate::util::now_unix()));
    let _ = std::fs::create_dir_all(&dir);
    dir
}

/// A working folder for unpacking `need` bytes: under [`temp_root`] when
/// that drive has room, otherwise next to `near` (a small system drive must
/// not stop an archive on a big one from being converted).
pub fn work_dir_for(tag: &str, need: u64, near: &Path) -> std::path::PathBuf {
    let free = |p: &Path| crate::extract::free_space(p).unwrap_or(u64::MAX);
    let parent = std::path::absolute(near).ok().and_then(|p| p.parent().map(Path::to_path_buf));
    let need = need.saturating_add(need / 20).saturating_add(64 * 1024 * 1024);
    match parent {
        Some(dir) if free(&temp_root()) < need && free(&dir) >= need => {
            let work = dir.join(format!(".archiveforge-{tag}-{}-{}.tmp", std::process::id(), crate::util::now_unix()));
            match std::fs::create_dir(&work) {
                Ok(()) => work,
                Err(_) => work_dir(tag),
            }
        }
        _ => work_dir(tag),
    }
}

/// Removes temporary folders left by earlier runs that ended abruptly: those
/// of a copy of the program that is no longer running (they can hold
/// decrypted files that were opened from a protected archive), and anything
/// older than a day. Folders of another copy that is still running are left.
pub fn clean_stale_temp() {
    clean_stale_temp_in(&temp_root());
}

pub fn clean_stale_temp_in(root: &std::path::Path) {
    let Ok(rd) = std::fs::read_dir(root) else {
        return;
    };
    let me = std::process::id();
    for e in rd.flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        let owner = name.split('-').nth(1).and_then(|p| p.parse::<u32>().ok());
        let orphan = matches!(owner, Some(pid) if pid != me && !process_alive(pid));
        let old = e
            .metadata()
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| t.elapsed().ok())
            .map(|d| d.as_secs() > 86_400)
            .unwrap_or(false);
        if orphan || (old && owner != Some(me)) {
            let _ = std::fs::remove_dir_all(e.path());
        }
    }
}

/// Whether a process with this id is running.
pub fn process_alive(pid: u32) -> bool {
    use windows::Win32::Foundation::{CloseHandle, STILL_ACTIVE};
    use windows::Win32::System::Threading::{GetExitCodeProcess, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION};
    // SAFETY: the handle is closed before returning.
    unsafe {
        match OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) {
            Ok(h) => {
                let mut code = 0u32;
                let alive = GetExitCodeProcess(h, &mut code).is_err() || code == STILL_ACTIVE.0 as u32;
                let _ = CloseHandle(h);
                alive
            }
            // Access denied means it exists (another user's process).
            Err(e) => e.code() == windows::Win32::Foundation::E_ACCESSDENIED,
        }
    }
}

/// Moves files to the Recycle Bin (used for "delete the archive after
/// extracting"), so a mistake can be undone.
pub fn recycle(paths: &[std::path::PathBuf]) -> Result<(), String> {
    use windows::Win32::UI::Shell::{
        SHFileOperationW, FOF_ALLOWUNDO, FOF_NOCONFIRMATION, FOF_NOERRORUI, FOF_SILENT, FO_DELETE,
        SHFILEOPSTRUCTW,
    };
    if paths.is_empty() {
        return Ok(());
    }
    // A double-NUL-terminated list.
    let mut list: Vec<u16> = Vec::new();
    for p in paths {
        list.extend(p.as_os_str().to_string_lossy().encode_utf16());
        list.push(0);
    }
    list.push(0);
    let mut op = SHFILEOPSTRUCTW {
        wFunc: FO_DELETE,
        pFrom: PCWSTR(list.as_ptr()),
        fFlags: (FOF_ALLOWUNDO | FOF_NOCONFIRMATION | FOF_NOERRORUI | FOF_SILENT).0 as u16,
        ..Default::default()
    };
    // SAFETY: the list outlives the call.
    let r = unsafe { SHFileOperationW(&mut op) };
    if r == 0 && !op.fAnyOperationsAborted.as_bool() {
        Ok(())
    } else {
        Err("The archive could not be moved to the Recycle Bin.".into())
    }
}

/// Flashes the taskbar button until the window is brought to the front
/// (a finished job while the user is elsewhere).
pub fn flash_window(hwnd: isize) {
    use windows::Win32::UI::WindowsAndMessaging::{
        FlashWindowEx, FLASHWINFO, FLASHW_TIMERNOFG, FLASHW_TRAY,
    };
    if hwnd == 0 {
        return;
    }
    let info = FLASHWINFO {
        cbSize: std::mem::size_of::<FLASHWINFO>() as u32,
        hwnd: HWND(hwnd as *mut _),
        dwFlags: FLASHW_TRAY | FLASHW_TIMERNOFG,
        uCount: 3,
        dwTimeout: 0,
    };
    // SAFETY: a plain struct for a window handle owned by this process.
    unsafe {
        let _ = FlashWindowEx(&info);
    }
}

/// Shows a Windows notification (a balloon from a temporary notification
/// area icon, which Windows 10 and 11 show as a toast). Nothing is
/// registered with Windows.
pub fn notify(hwnd: isize, title: &str, text: &str) {
    use windows::Win32::UI::Shell::{
        Shell_NotifyIconW, NIF_ICON, NIF_INFO, NIF_TIP, NIIF_INFO, NIM_ADD, NIM_DELETE, NOTIFYICONDATAW,
    };
    use windows::Win32::UI::WindowsAndMessaging::{LoadIconW, IDI_APPLICATION};
    if hwnd == 0 {
        return;
    }
    let mut nid = NOTIFYICONDATAW {
        cbSize: std::mem::size_of::<NOTIFYICONDATAW>() as u32,
        hWnd: HWND(hwnd as *mut _),
        uID: 0xA4F0,
        uFlags: NIF_ICON | NIF_TIP | NIF_INFO,
        dwInfoFlags: NIIF_INFO,
        ..Default::default()
    };
    // SAFETY: loading the program's own icon (resource 1) or a stock icon.
    unsafe {
        let module = windows::Win32::System::LibraryLoader::GetModuleHandleW(None).unwrap_or_default();
        nid.hIcon = LoadIconW(module, PCWSTR(std::ptr::without_provenance::<u16>(1)) /* resource id 1 */)
            .or_else(|_| LoadIconW(None, IDI_APPLICATION))
            .unwrap_or_default();
    }
    let copy = |dst: &mut [u16], s: &str| {
        let w: Vec<u16> = s.encode_utf16().take(dst.len() - 1).collect();
        dst[..w.len()].copy_from_slice(&w);
        dst[w.len()] = 0;
    };
    copy(&mut nid.szTip, "ArchiveForge");
    copy(&mut nid.szInfoTitle, title);
    copy(&mut nid.szInfo, text);
    // SAFETY: the struct is fully initialised; the icon is removed again
    // after a while on another thread.
    unsafe {
        if Shell_NotifyIconW(NIM_ADD, &nid).as_bool() {
            let raw_hwnd = hwnd;
            std::thread::spawn(move || {
                std::thread::sleep(std::time::Duration::from_secs(8));
                let gone = NOTIFYICONDATAW {
                    cbSize: std::mem::size_of::<NOTIFYICONDATAW>() as u32,
                    hWnd: HWND(raw_hwnd as *mut _),
                    uID: 0xA4F0,
                    ..Default::default()
                };
                let _ = Shell_NotifyIconW(NIM_DELETE, &gone);
            });
        }
    }
}
