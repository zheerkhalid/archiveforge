# Changelog

What changed in each version of ArchiveForge, in plain words.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow [Semantic Versioning](https://semver.org/).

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
