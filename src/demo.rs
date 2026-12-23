//! Invented archives and jobs for the demo (`--demo`) and screenshots.
//! Nothing here touches a real file.

use crate::create::Created;
use crate::extract::{Report, TestReport};
use crate::jobs::{JobKind, JobResult, JobState, JobView};
use crate::model::{ArchiveInfo, Entry, EntryKind, Format};
use std::path::PathBuf;

/// 2025-03-14 10:20 UTC plus some minutes.
fn when(minutes: i64) -> Option<i64> {
    Some(1_741_947_600 + minutes * 60)
}

fn file(id: usize, path: &str, size: u64, ratio: f64, method: &str, crc: u32, minutes: i64) -> Entry {
    let mut e = Entry::new(id, path, EntryKind::File);
    e.size = Some(size);
    e.packed = Some((size as f64 * ratio) as u64);
    e.method = method.into();
    e.crc = Some(crc);
    e.modified = when(minutes);
    e
}

fn dir(id: usize, path: &str, minutes: i64) -> Entry {
    let mut e = Entry::new(id, path, EntryKind::Dir);
    e.modified = when(minutes);
    e
}

/// The archive the demo opens.
pub fn archive() -> ArchiveInfo {
    let mut entries = vec![
        dir(0, "Project Atlas", 0),
        dir(1, "Project Atlas/docs", 2),
        file(2, "Project Atlas/docs/Design overview.pdf", 2_841_204, 0.91, "Deflate", 0x3A41_9C02, 5),
        file(3, "Project Atlas/docs/Meeting notes.md", 18_442, 0.31, "Deflate", 0x9B12_7740, 7),
        file(4, "Project Atlas/docs/ڕاپۆرتی ساڵانە.docx", 412_880, 0.78, "Deflate", 0x11C0_4E21, 9),
        file(5, "Project Atlas/docs/ملخص المشروع.txt", 6_120, 0.42, "Deflate", 0x7A0B_33D1, 11),
        dir(6, "Project Atlas/photos", 3),
        file(7, "Project Atlas/photos/site-visit-01.jpg", 4_218_337, 0.99, "Store", 0x5D2E_9910, 20),
        file(8, "Project Atlas/photos/site-visit-02.jpg", 3_977_104, 0.99, "Store", 0x0E6F_1A3B, 21),
        file(9, "Project Atlas/photos/وێنەی هەولێر.png", 1_204_550, 0.97, "Store", 0xC4A1_0B7E, 22),
        dir(10, "Project Atlas/src", 4),
        file(11, "Project Atlas/src/main.rs", 24_310, 0.27, "Deflate", 0x8811_02AF, 30),
        file(12, "Project Atlas/src/engine.rs", 61_877, 0.24, "Deflate", 0x2F3C_7716, 31),
        file(13, "Project Atlas/src/ui.rs", 48_215, 0.25, "Deflate", 0x6B40_9E01, 32),
        file(14, "Project Atlas/README.md", 7_340, 0.38, "Deflate", 0xA7F3_5C20, 35),
        file(15, "Project Atlas/budget-2025.xlsx", 96_412, 0.82, "Deflate", 0xD00D_F00D, 40),
        file(16, "Project Atlas/contracts.zip", 1_884_020, 1.0, "Store", 0x4411_2233, 41),
    ];
    let mut secret = file(17, "Project Atlas/keys/credentials.txt", 1_204, 0.86, "AES-256 Deflate", 0, 44);
    secret.encrypted = true;
    entries.insert(17, dir(18, "Project Atlas/keys", 43));
    entries.push(secret);
    for (i, e) in entries.iter_mut().enumerate() {
        e.id = i;
    }
    let packed: u64 = entries.iter().filter_map(|e| e.packed).sum();
    ArchiveInfo {
        path: PathBuf::from(r"C:\Users\Demo\Downloads\Project Atlas.zip"),
        format: Some(Format::Zip),
        entries,
        volumes: vec![PathBuf::from(r"C:\Users\Demo\Downloads\Project Atlas.zip")],
        solid: false,
        encrypted_names: false,
        comment: String::new(),
        codepage: None,
        warnings: Vec::new(),
        overlapping: false,
        archive_size: packed + 4_096,
        prefix_bytes: 0,
    }
}

/// Text shown for a previewed demo file.
pub fn preview(path: &str) -> Option<String> {
    if path.ends_with("README.md") {
        return Some(
            "# Project Atlas\n\nA field survey tool for mapping sites.\n\n## Layout\n\n- docs/    design notes and reports\n- photos/  site visit pictures\n- src/     the application\n\n## Building\n\n    cargo build --release\n"
                .into(),
        );
    }
    if path.ends_with("Meeting notes.md") {
        return Some("Meeting notes, 14 March\n\n1. Survey dates agreed for April.\n2. Photos from the Erbil visit are in photos/.\n3. Budget review next week.\n".into());
    }
    if path.ends_with(".txt") && path.contains("ملخص") {
        return Some("ملخص المشروع\n\nأداة لمسح المواقع الميدانية ورسم خرائطها.\n".into());
    }
    if path.ends_with(".rs") {
        return Some("fn main() {\n    let sites = atlas::load(\"sites.json\");\n    for site in &sites {\n        println!(\"{}: {} photos\", site.name, site.photos.len());\n    }\n}\n".into());
    }
    None
}

fn job(id: u64, kind: JobKind, state: JobState, fraction: f32, current: &str, result: Option<JobResult>) -> JobView {
    let total = 2_400_000_000;
    JobView {
        id,
        title: kind.title(),
        current: current.into(),
        paused: false,
        fraction,
        done: (total as f32 * fraction) as u64,
        total,
        files: (fraction * 1800.0) as u64,
        speed: if state == JobState::Running { 186_000_000.0 } else { 0.0 },
        eta: if state == JobState::Running { Some(7.4) } else { None },
        elapsed: 12.5,
        state,
        result,
        kind,
    }
}

/// The demo queue.
pub fn jobs() -> Vec<JobView> {
    let d = PathBuf::from(r"C:\Users\Demo\Downloads");
    let x = |name: &str| JobKind::Extract {
        archive: d.join(name),
        opts: crate::extract::ExtractOptions::new(&d),
        delete_after: false,
        open_after: false,
    };
    let rep = Report {
        dest: d.join("Holiday photos"),
        files: 412,
        dirs: 9,
        bytes: 3_218_400_112,
        ..Default::default()
    };
    let test = TestReport {
        files: 1_204,
        bytes: 812_330_118,
        ..Default::default()
    };
    let made = Created {
        files: vec![d.join("Backup 2025.7z")],
        items: 5_310,
        bytes_in: 9_120_330_000,
        bytes_out: 2_904_118_220,
        unreadable: 0,
        skipped: Vec::new(),
    };
    vec![
        job(
            1,
            JobKind::Create {
                target: d.join("Backup 2025.7z"),
                inputs: vec![d.join("Backup")],
                opts: crate::create::CreateOptions::default(),
                email: false,
            },
            JobState::Done,
            1.0,
            "",
            Some(JobResult::Created(made)),
        ),
        job(2, x("Holiday photos.zip"), JobState::Done, 1.0, "", Some(JobResult::Extracted(rep))),
        job(
            3,
            JobKind::Test {
                archive: d.join("Installer files.7z"),
                password: None,
            },
            JobState::Done,
            1.0,
            "",
            Some(JobResult::Tested(test)),
        ),
        job(4, x("Dataset 2024.tar.zst"), JobState::Running, 0.63, "dataset/2024/q3/readings-0917.csv", None),
        job(5, x("وێنەکانی هاوین.rar"), JobState::Queued, 0.0, "", None),
        job(6, x("Old project.zip.001"), JobState::Queued, 0.0, "", None),
    ]
}

/// Invented saved passwords (labels only).
pub fn password_labels() -> Vec<(String, i64, u32)> {
    vec![
        ("Project Atlas.zip".into(), 1_741_947_600, 4),
        ("Tax documents 2024.7z".into(), 1_736_000_000, 2),
        ("وێنەکانی هاوین.rar".into(), 1_730_000_000, 1),
    ]
}
