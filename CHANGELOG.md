# Changelog

What changed in each version of ArchiveForge, in plain words.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow [Semantic Versioning](https://semver.org/).

## [1.1.1] - 2026-12-23

### Fixed

- An archive holding an impossible date (from a damaged file or a broken program) stopped the whole extraction with an internal error. The file is now extracted, with the nearest date Windows can store.
- Starting a job in the first seconds after the PC was switched on could fail with an internal error.

## [1.1.0] - 2026-12-23

### Added

- **Choose the language of old file names.** When an archive does not say how its names were written, the browser shows "Names: …" as a list: pick another code page if the names look wrong, and extracting uses the names you see. On the command line: `--codepage 1256`.
- **"This archive already exists."** Creating an archive over an existing one now asks: add to it, replace it or keep both. Before, zip, 7z and tar were silently added to, and the other kinds silently replaced.
- **Closing the window while jobs run asks first**, then stops them properly. Before, they were cut off and left half-written files behind.

### Fixed: files that could be lost

- Creating split parts over an older set destroyed the old parts at once, even when the new archive then failed or was cancelled, and left the higher numbers of a longer old set lying there to be read as part of the new one. The new parts now replace the old set as a whole, and only when complete.
- Two items whose names are the same on Windows (`Read.txt` and `read.txt` from Linux) overwrote each other with "Replace", and the second was dropped with "Skip". Both are now kept.
- A log file growing while it was packed damaged everything after it in a tar.
- A damaged settings or password file was replaced by an empty one with the next change. It is now kept as `.damaged`.

### Fixed: security

- **Files added to an encrypted zip were stored without encryption.** They are now encrypted with the archive's password, which is asked for and checked first.
- The "downloaded from the internet" mark was missing on extracted read-only files, and was lost from an archive when something was added to it or removed.
- With "Offer to remember passwords" on, passwords that worked were saved even with the box unticked, and ticked ones even when wrong. Now: only when ticked, and only after it worked.

### Fixed: extracting

- `.gz` files made of several pieces (rotated logs, bgzip) or larger than 4 GB failed as "larger than the archive says".
- One item a zip or cab reader cannot handle stopped the whole extraction; a zip with two items of the same name skipped one without a word. Such items are now reported and the rest is extracted.
- One file open in another program stopped the whole extraction; it is now reported. A full disk stops at once instead of failing for every file.
- Hard links in a tar failed when only a sub-folder was extracted; names starting with `./` showed a folder called ".".
- A cancelled or wrong password left an empty folder behind.
- Self-extracting zips with more than 65,535 items did not open.

### Fixed: creating and changing

- One locked or unreadable file made the whole archive fail. It is left out and listed (exit code 2 on the command line).
- Two items with the same name from different folders failed or hid each other; the second is now called `name (2)`. Packing a whole drive gave unusable names.
- Removing an item from an archive with Kurdish, Arabic or other non-Latin names could crash the job.
- Removing items with old, non-Unicode names from a zip did nothing but said "updated". A zip's comment is kept when it is changed.
- Solid 7z blocks were 256 MB by default; they are now 64 MB, as documented.
- Converting and changing big archives failed when the system drive was nearly full; the target's drive is used then.
- Repair put the contents of zips inside the zip next to them as extra files.
- `archiveforge c` said nothing when items could not be converted; it now lists them and returns 2.

### Fixed: window

- "Add to .zip" on several files selected in Explorer could make two archives instead of one.
- After adding or removing items the browser stays in the folder you were in, and a password you typed is not asked for again.
- Selecting everything in an archive with many thousands of items froze the window.
- "Do the same for the other files" is no longer ticked beforehand.
- An internal error in one job no longer blocks the jobs behind it.

## [1.0.2] - 2026-12-19

### Security

- Updated dependencies: security fixes. serde_json 1.0.157 (RUSTSEC-2026-0649, RUSTSEC-2026-0650, RUSTSEC-2026-0659); yanked serde and owned_ttf_parser versions replaced.

### Changed

- The build no longer writes into the source folder: `docs/assets/archiveforge-icon.png` is only refreshed when `FORGE_WRITE_DOCS_ICON` is set, and the packaging script takes the installer icon from the build output.
- Code tidied for the current Rust linter (clippy); no change in behaviour.

## [1.0.1] - 2026-12-06

### Security

- **"Replace" no longer deletes your file before the new one is ready.** The existing file was removed first and the archived one written afterwards, so a damaged item, a wrong password or a cancel lost the file you had. The new file is now written in full, checked, and only then put in place of the old one (read-only files and links in the way are handled; a link is replaced, never followed).
- **7z memory is capped.** A few bytes of 7z header could ask for a 4 GB PPMd model or a header that expands to many gigabytes. Decoders and headers are now held to 1.6 GB (7-Zip's largest dictionary still opens).
- **The password check reads no more than the item's declared size**, so a lying header cannot fill memory while a password is tried.
- **Decrypted files opened from a protected archive are removed at the next start after a crash**, not only after a day (folders of a copy that is still running are left alone).

### Fixed

- "Move the archive to the Recycle Bin after a clean extraction" also threw the archive away when items were skipped because a file of that name was kept; it now keeps the archive unless every item was extracted.
- Converting with "move the original to the Recycle Bin" recycled the original even when some items were damaged and missing from the new archive; those are now reported and the original is kept.
- Adding to or removing from a 7z or tar archive silently dropped links, unsafe paths and damaged items, and renamed items whose names Windows cannot hold (`a:b.txt`, `CON`, names differing only in case). Such archives are now left unchanged with an explanation.
- A tar's `./` folder entry was reported as "blocked for safety".
- A file whose folder could not be created (a file of the same name in the way) stopped the whole extraction; it is now reported and the rest is extracted.
- Kurdish and Persian names in old Arabic Windows zips (letters such as گ چ پ ژ) were shown as Latin accents (CP437) instead of CP1256.
- `ArchiveForge a backup.tgz ...` (and `.tbz2`, `.txz`, `.tzst`) wrote a zip under that name; the short names now pick the right format.
- Extracting a selection from archives with hundreds of thousands of items no longer slows down quadratically.

## [1.0.0] - 2026-12-06

First release.

### Added

- **Open and browse** zip (zip64, AES, ZipCrypto), 7z (LZMA, LZMA2, PPMd, BCJ, AES-256, solid, hidden names), RAR 4 and RAR 5, tar with gzip / bzip2 / xz / zstd / lz4, single compressed files, cab and ISO (Joliet) as a folder view, with text and picture previews, search, drag out to Explorer and double-click to open.
- **Split archives**: `.001`, `.z01`, `.part1.rar` and `.7z.001` sets open from any part.
- **Legacy code pages**: names stored in DOS 437, Arabic 1256 and other old code pages are detected and shown correctly; Kurdish and Arabic names are drawn joined and right to left.
- **Smart extract**: a folder only when needed, ask / replace / replace older / keep both / skip for existing files, file dates kept, optional "open the folder" and "move the archive to the Recycle Bin", the "downloaded from the internet" mark carried over.
- **Safety**: paths that leave the destination are blocked, links are never created, zip bombs are detected before anything is written, and sizes are enforced while writing.
- **Create** zip, 7z, tar.* and single-file archives with levels, methods, solid blocks, threads, AES-256 (7z with hidden names), split parts, self-extracting `.exe` and leave-out patterns; add to or remove from existing zip, 7z and tar archives.
- **Queue** with progress, speed, time left, pause and cancel; Windows notifications for jobs that finish in the background.
- **Tools**: test, convert, repair a damaged zip, CRC32 / SHA-256 / BLAKE3 checksums, extract many archives at once.
- **Password store** encrypted with Windows Data Protection, off by default; saved passwords can be tried automatically (also off by default).
- **Explorer integration** (optional, per user): an ArchiveForge right-click submenu and an "Open with" entry, from Settings or the installer.
- **Command line**: `x`, `a`, `t`, `l`, `c`, `hash` and `repair`.
- `--demo` with invented archives, `--selftest`, dark and light themes.
