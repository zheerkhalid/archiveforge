# Changelog

What changed in each version of ArchiveForge, in plain words.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow [Semantic Versioning](https://semver.org/).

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
