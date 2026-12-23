<div align="center">

<img src="docs/assets/archiveforge-icon.png" alt="ArchiveForge logo" width="128" height="128" />

# ArchiveForge

### Open, extract and create archives on Windows, safely and without fuss.

An archive manager for Windows, written in **Rust**.
Browse a zip, 7z, RAR, tar or ISO like a folder, preview files without unpacking, drag files out to Explorer, and extract with one click into a sensibly named folder. Create zip, 7z and tar archives with AES-256 passwords, split them into parts or make them self-extracting. Archives that try to write outside the destination folder or blow up into terabytes are stopped before they can do harm.

<p>
  <img alt="Platform" src="https://img.shields.io/badge/Windows-10%20%7C%2011-0078D6?style=for-the-badge&logo=windows11&logoColor=white" />
  <img alt="Rust" src="https://img.shields.io/badge/Rust-stable-B7410E?style=for-the-badge&logo=rust&logoColor=white" />
  <img alt="License" src="https://img.shields.io/badge/License-MIT-F5A623?style=for-the-badge" />
  <img alt="EXE size" src="https://img.shields.io/badge/EXE-11.7%20MB-B44512?style=for-the-badge" />
</p>

<p>
  <img alt="Formats" src="https://img.shields.io/badge/opens-zip%20%C2%B7%207z%20%C2%B7%20rar%20%C2%B7%20tar%20%C2%B7%20iso%20%C2%B7%20cab-F0A030?style=flat-square" />
  <img alt="Encryption" src="https://img.shields.io/badge/encryption-AES--256-0D8376?style=flat-square" />
  <img alt="Safe extraction" src="https://img.shields.io/badge/zip--slip%20%26%20zip%20bombs-blocked-0D8376?style=flat-square" />
  <img alt="Setup and portable" src="https://img.shields.io/badge/setup%20%2B%20portable-no%20runtimes-0D8376?style=flat-square" />
  <img alt="No telemetry" src="https://img.shields.io/badge/telemetry-none-0D8376?style=flat-square" />
  <img alt="Tests" src="https://img.shields.io/badge/tests-96%20passing-0D8376?style=flat-square" />
  <img alt="Made by Zheer Khalid" src="https://img.shields.io/badge/made%20by-Zheer%20Khalid-FF5A4E?style=flat-square" />
</p>

[**Features**](#-features) ·
[**Formats**](#-formats) ·
[**Screenshots**](#%EF%B8%8F-screenshots) ·
[**Download**](#-download) ·
[**Command line**](#%EF%B8%8F-command-line) ·
[**Developer**](#-developer)

<img src="docs/screenshots/preview.png" alt="ArchiveForge browsing a zip with a text preview" width="900" />

</div>

---

> [!NOTE]
> Every format was tested with archives that ArchiveForge's own tests build, including deliberately malicious ones (zip-slip paths, absolute paths, links that point outside, zip bombs, truncated and corrupted files, wrong passwords, Arabic and Kurdish names in UTF-8 and in the old Windows-1256 code page). Archives it creates were cross-checked with Windows' own `tar.exe`, and RAR reading was tested with the RAR 4 and RAR 5 samples that come with the UnRAR library. **Not yet tested:** very large archives (tens of GB), RAR archives from the newest WinRAR versions, real damaged downloads, and the installer itself.

## ✨ Features

<table>
<tr>
<td width="50%" valign="top">

### 📂 Browse without extracting
- An archive opens as a **folder view**: folders, sizes, packed sizes, dates, method, CRC and a 🔒 for encrypted files
- **Preview** text and pictures in the side panel
- **Search** inside the archive (Ctrl+F)
- **Drag files out** to Explorer, **drop files in** to add them (zip, 7z, tar)
- **Double-click** opens a file with its program; the temporary copy is deleted when ArchiveForge closes
- **Test** an archive: every file is read and its checksum checked
- Old archives with names in a legacy code page (DOS 437, Arabic 1256, Cyrillic, Greek, Japanese…) are **detected and shown correctly**, and you can pick another language if the guess is wrong; Kurdish and Arabic names are drawn joined and right to left

</td>
<td width="50%" valign="top">

### 📦 Smart extract
- **Extract here (smart)**: a new folder only when the archive holds several items at its top, so you never get a folder inside a folder, or files spilled over your Downloads
- When a file exists: **ask**, replace, replace older, keep both (`name (2).txt`) or skip
- Keeps file dates; optionally opens the folder and moves the archive to the Recycle Bin afterwards
- Keeps Windows' **"downloaded from the internet"** mark on files from a downloaded archive
- **Split archives**: open any part of `.001`, `.z01`, `.part1.rar` or `.7z.001` sets
- **Self-extracting** `.exe` archives made by ArchiveForge open like any other archive

</td>
</tr>
<tr>
<td valign="top">

### 🗜️ Create
- **zip**, **7z**, **tar** with gzip / bzip2 / xz / zstd / lz4, and single-file `.gz` `.xz` `.zst` …
- Compression levels 0-9, 7z **LZMA2 / LZMA / PPMd / BZip2 / Deflate**, zip **Deflate / Zstandard / BZip2 / XZ / Store**
- **Solid** 7z (off, 64 MB blocks or whole archive) and **multithreading**
- **AES-256** passwords; 7z can **hide the file names** too
- **Split** into parts: 4 GB for FAT32 USB sticks, 2 GB, CD and e-mail sizes or your own size
- **Self-extracting** `.exe` that runs on any Windows PC
- **Leave out** patterns (`*.tmp`, `node_modules/`, `.git/`) and hidden files
- **Add to or remove from** an existing zip, 7z or tar; when the archive already exists you choose: add, replace or keep both

</td>
<td valign="top">

### 🛡️ Safe by design
- Entries that try to leave the destination (`../`, `C:\`, `\\server\`, drive-relative paths) are **blocked**, and the report lists them
- Symbolic links and hard links inside archives are **never created**, so a link can't redirect later files outside the folder
- **Zip bomb checks** before anything is written: overlapping entries (refused), extreme expansion ratios, huge totals and millions of entries ask first; sizes the archive lies about are enforced while writing
- Corrupt, truncated and random data were thrown at every reader in a fuzz test: errors, never crashes or hangs
- Reserved Windows names (`CON`, `aux.txt`) and illegal characters are renamed safely

</td>
</tr>
<tr>
<td valign="top">

### 🧰 Tools
- **Queue** with progress, speed, time left, **pause** and **cancel**; a Windows notification when a job finishes in the background
- **Extract many** archives at once, each next to itself
- **Convert** between formats (RAR → zip, zip → 7z, tar.gz → 7z …)
- **Repair** a damaged or cut-off zip: rescues every readable file into a new zip, never touching the original
- **Checksums**: CRC32, SHA-256 and BLAKE3 of any files

</td>
<td valign="top">

### 🔑 Passwords and Explorer
- Optional **password store**, encrypted with Windows Data Protection for your account; optionally tried automatically on encrypted archives (both off by default)
- Optional Explorer right-click submenu: **Extract here**, **Extract to "Name\\"**, **Extract to…**, **Test**, **Add to .zip**, **Add to .7z**, **Compress and email**. Only for your account, switched on in Settings or the installer, removed on uninstall
- Optional "Open with" entry for archives; your default program is never changed
- **Command line**: `archiveforge x / a / t / l / c / hash / repair`
- Dark and light themes, no network requests, no telemetry

</td>
</tr>
</table>

## 📂 Formats

| Format | Open and extract | Create | Notes |
|---|---|---|---|
| **zip** (zipx, jar, docx…) | ✓ | ✓ | zip64, AES-128/192/256 and ZipCrypto, Deflate, Deflate64, BZip2, LZMA, XZ, Zstandard, Store; UTF-8 and legacy code-page names; split `.z01` and `.001` |
| **7z** | ✓ | ✓ | LZMA, LZMA2, PPMd, BZip2, Deflate, BCJ / BCJ2 and other filters, AES-256 (also hidden names), solid, `.7z.001` parts |
| **RAR 4 / RAR 5** | ✓ | ✗ | Extraction with the official UnRAR source; encrypted and multi-part (`.part1.rar`, `.r00`). Creating RAR is not allowed by its licence |
| **tar** | ✓ | ✓ | ustar, GNU and PAX long names; with `.gz` `.bz2` `.xz` `.zst` `.lz4` (`.tgz` `.tbz2` `.txz` `.tzst`) |
| **gz, bz2, xz, zst, lz4** | ✓ | ✓ | Single compressed files |
| **cab** | ✓ | | MSZIP, LZX and uncompressed (Quantum cabinets are listed but not extracted) |
| **ISO** | ✓ | | ISO 9660 with Joliet (long Unicode names) |
| **Self-extracting .exe** | ✓ | ✓ | Made by ArchiveForge (zip or 7z inside) |

Not supported: WIM (no maintained pure-Rust reader), VHD, DMG, ARJ, LZH and other rare formats; creating RAR (not allowed by the UnRAR licence); PKWARE's proprietary "strong encryption" for zip; creating ISO or cab.

## 🖼️ Screenshots

<table>
<tr>
<td width="50%" align="center"><b>Home</b><br><img src="docs/screenshots/home.png" alt="Home" /></td>
<td width="50%" align="center"><b>Browse an archive</b><br><img src="docs/screenshots/browse.png" alt="Browse" /></td>
</tr>
<tr>
<td width="50%" align="center"><b>Create an archive</b><br><img src="docs/screenshots/create.png" alt="Create" /></td>
<td width="50%" align="center"><b>Extract</b><br><img src="docs/screenshots/extract.png" alt="Extract dialog" /></td>
</tr>
<tr>
<td width="50%" align="center"><b>Queue with pause, cancel and time left</b><br><img src="docs/screenshots/queue.png" alt="Queue" /></td>
<td width="50%" align="center"><b>Tools</b><br><img src="docs/screenshots/tools.png" alt="Tools" /></td>
</tr>
<tr>
<td width="50%" align="center"><b>A file that already exists</b><br><img src="docs/screenshots/collision.png" alt="Collision" /></td>
<td width="50%" align="center"><b>A suspicious archive</b><br><img src="docs/screenshots/risk.png" alt="Zip bomb warning" /></td>
</tr>
<tr>
<td width="50%" align="center"><b>Password</b><br><img src="docs/screenshots/password.png" alt="Password" /></td>
<td width="50%" align="center"><b>Saved passwords</b><br><img src="docs/screenshots/passwords.png" alt="Passwords" /></td>
</tr>
<tr>
<td width="50%" align="center"><b>Settings</b><br><img src="docs/screenshots/settings.png" alt="Settings" /></td>
<td width="50%" align="center"><b>Light theme</b><br><img src="docs/screenshots/browse-light.png" alt="Light theme" /></td>
</tr>
<tr>
<td colspan="2" align="center"><b>Kurdish and Arabic file names, joined and in the right order</b><br><img src="docs/screenshots/kurdish.png" alt="Right-to-left names" width="640" /></td>
</tr>
</table>

<sub>Screenshots use the built-in demo mode (<code>ArchiveForge.exe --demo</code>), with invented archives and files.</sub>

## 📥 Download

Get it from the [**latest release**](https://github.com/zheerkhalid/archiveforge/releases/latest):

| File | What it is |
|---|---|
| `ArchiveForge-Setup.exe` | Installer with shortcuts, the optional Explorer menu and "Open with" entry, and an uninstaller |
| `ArchiveForge-x.y.z-portable-x64.zip` | Portable: unzip and run |
| `ArchiveForge.exe` | The bare 11.7 MB EXE |

ArchiveForge works without administrator rights. Settings and saved passwords are kept in `%LOCALAPPDATA%\ArchiveForge`; temporary copies (for opening a file or dragging it out) live in `%TEMP%\ArchiveForge` and are removed when the window closes.

Good to know:

- Nothing in Explorer changes unless you switch it on: the right-click menu and "Open with" are off by default, and ArchiveForge never makes itself the default program for archives.
- Symbolic links in archives are skipped and listed in the report, never created.
- Extraction is refused when entries share compressed data (the trick behind the worst zip bombs). Other bomb signs (expansion beyond 200×, more than 20 GB or 200,000 items) ask first; the limits are in Settings.
- In a solid 7z, taking out one file means decompressing the files stored before it.
- RAR archives can be opened, tested, extracted and converted, but not created or changed.
- Encrypted zip files keep their names visible (that is how zip works); use 7z with "Hide file names" when the names are private too.
- Self-extracting archives are unsigned programs, so Windows SmartScreen may warn about them on another PC.

## ⌨️ Command line

`ArchiveForge.exe` doubles as a command-line tool (the examples use the short name `archiveforge`):

| Command | What it does |
|---|---|
| `archiveforge x photos.zip -o D:\Photos` | Extract (smart folder; `--overwrite`, `--rename` or `--skip` for existing files; `--codepage 1256` for old names) |
| `archiveforge a backup.7z Documents -p secret --split 4g-fat32` | Create (or add to an existing zip, 7z or tar) |
| `archiveforge a site.tar.zst www --exclude node_modules/ -l 9` | Create a tar.zst, leaving folders out |
| `archiveforge t archive.rar` | Test every file |
| `archiveforge l archive.7z` | List the contents |
| `archiveforge c old.rar new.7z` | Convert |
| `archiveforge hash file.iso` | CRC32, SHA-256 and BLAKE3 |
| `archiveforge repair broken.zip` | Rescue what is readable into `broken (repaired).zip` |
| `ArchiveForge.exe --register-menu [--email] [--open-with]` / `--unregister-menu` | Add or remove the Explorer entries (add `--dry-run` to only print the registry changes) |
| `ArchiveForge.exe --demo` | Invented archives; nothing is read or changed |
| `ArchiveForge.exe --selftest` | Create, test and extract every format in a temporary folder |

Exit codes: `0` fine, `1` error, `2` problems found or some files failed. Run `ArchiveForge.exe --help` for every option.

## 🏗️ Build from source

Requires Rust (stable, MSVC toolchain) and the Visual Studio C++ build tools on Windows (the UnRAR and Zstandard libraries are C/C++).

```powershell
git clone https://github.com/zheerkhalid/archiveforge
cd archiveforge
cargo build --release
# -> target\release\ArchiveForge.exe
cargo test --release
```

The tests create all their archives in a temporary folder (`ARCHIVEFORGE_TEST_DIR` moves it) and never touch your files or the registry: the Explorer integration is tested against an in-memory registry. `scripts\package.ps1` builds the release EXE, the portable ZIP and the installer (with Inno Setup 6); it respects `CARGO_TARGET_DIR`.

The icon is drawn in code at build time. The C runtime is linked statically, so the EXE runs on a clean Windows install. Archive formats use [zip](https://crates.io/crates/zip), [sevenz-rust2](https://crates.io/crates/sevenz-rust2), [tar](https://crates.io/crates/tar), [flate2](https://crates.io/crates/flate2) with zlib-rs, [bzip2](https://crates.io/crates/bzip2), [lzma-rust2](https://crates.io/crates/lzma-rust2), [zstd](https://crates.io/crates/zstd), [lz4_flex](https://crates.io/crates/lz4_flex), [cab](https://crates.io/crates/cab) and [unrar](https://crates.io/crates/unrar); the ISO reader, zip repair, code-page detection, split-volume reader and safety checks are written for ArchiveForge. Licences are listed in [`NOTICE`](NOTICE).

## 👨‍💻 Developer

<table>
<tr>
<td align="center" width="140">
  <a href="https://zheer.dev">
    <img src="docs/assets/zheer-logo.png" alt="Zheer Khalid logo" width="110" />
  </a>
</td>
<td>

**Designed and developed by [Zheer Khalid](https://zheer.dev)**

🌐 Website: **[zheer.dev](https://zheer.dev)**  
🐙 GitHub: **[@zheerkhalid](https://github.com/zheerkhalid)**  
🧩 All the Forge apps in one place: **[ForgeDock](https://github.com/zheerkhalid/forgedock)**

If ArchiveForge is useful to you, a ⭐ on the repo is appreciated.

</td>
</tr>
</table>

## 📄 License

MIT © 2026 [Zheer Khalid](https://zheer.dev). See [`LICENSE`](LICENSE). Third-party licences, including the UnRAR licence, are in [`NOTICE`](NOTICE).

<div align="center">
<sub>Built with 🦀 Rust and ❤️ by <a href="https://zheer.dev">zheer.dev</a></sub>
</div>
