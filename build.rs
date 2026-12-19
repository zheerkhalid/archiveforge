//! Build script: renders the ArchiveForge icon (vector, via tiny-skia) into a
//! multi-size .ico and a PNG for the window, then embeds the icon, manifest
//! and version info.

#![allow(clippy::field_reassign_with_default)]

use std::{env, fs, path::PathBuf};
use tiny_skia::*;

fn rounded_rect(x0: f32, y0: f32, x1: f32, y1: f32, r: f32) -> Path {
    let mut pb = PathBuilder::new();
    pb.move_to(x0 + r, y0);
    pb.line_to(x1 - r, y0);
    pb.quad_to(x1, y0, x1, y0 + r);
    pb.line_to(x1, y1 - r);
    pb.quad_to(x1, y1, x1 - r, y1);
    pb.line_to(x0 + r, y1);
    pb.quad_to(x0, y1, x0, y1 - r);
    pb.line_to(x0, y0 + r);
    pb.quad_to(x0, y0, x0 + r, y0);
    pb.close();
    pb.finish().expect("rounded rect")
}

/// The gradient of the background: warm amber to deep copper.
fn gradient(s: f32) -> Shader<'static> {
    LinearGradient::new(
        Point::from_xy(8.0 * s, 8.0 * s),
        Point::from_xy(248.0 * s, 248.0 * s),
        vec![
            GradientStop::new(0.0, Color::from_rgba8(0xf7, 0xb7, 0x4a, 255)),
            GradientStop::new(1.0, Color::from_rgba8(0xb4, 0x45, 0x12, 255)),
        ],
        SpreadMode::Pad,
        Transform::identity(),
    )
    .expect("gradient")
}

/// A closed box (an archive) with a zipper down its front.
fn render_icon(size: u32) -> Vec<u8> {
    let mut pm = Pixmap::new(size, size).expect("pixmap");
    let s = size as f32 / 256.0;
    let id = Transform::identity();

    let bg = rounded_rect(8.0 * s, 8.0 * s, 248.0 * s, 248.0 * s, 56.0 * s);
    let mut paint = Paint::default();
    paint.anti_alias = true;
    paint.shader = gradient(s);
    pm.fill_path(&bg, &paint, FillRule::Winding, id, None);

    let mut white = Paint::default();
    white.anti_alias = true;
    white.set_color_rgba8(255, 255, 255, 255);
    let mut ink = Paint::default();
    ink.anti_alias = true;
    ink.set_color_rgba8(0x9a, 0x3b, 0x0e, 255);
    let mut shade = Paint::default();
    shade.anti_alias = true;
    shade.set_color_rgba8(0xff, 0xe8, 0xc4, 255);
    let small = size < 32;

    // The box body and its lid.
    let body = rounded_rect(52.0 * s, 92.0 * s, 204.0 * s, 210.0 * s, 16.0 * s);
    pm.fill_path(&body, &white, FillRule::Winding, id, None);
    let lid = rounded_rect(40.0 * s, 56.0 * s, 216.0 * s, 104.0 * s, 14.0 * s);
    pm.fill_path(&lid, &shade, FillRule::Winding, id, None);
    // The seam under the lid.
    let mut pb = PathBuilder::new();
    pb.move_to(52.0 * s, 104.0 * s);
    pb.line_to(204.0 * s, 104.0 * s);
    let seam = pb.finish().expect("seam");
    let line = |w: f32| Stroke {
        width: w * s,
        line_cap: LineCap::Butt,
        ..Stroke::default()
    };
    pm.stroke_path(&seam, &ink, &line(if small { 10.0 } else { 5.0 }), id, None);

    // The zipper: a tape with teeth from the lid down.
    let cx = 128.0;
    if small {
        let mut pb = PathBuilder::new();
        pb.move_to(cx * s, 60.0 * s);
        pb.line_to(cx * s, 196.0 * s);
        let tape = pb.finish().expect("tape");
        pm.stroke_path(&tape, &ink, &line(26.0), id, None);
    } else {
        let tape = rounded_rect((cx - 14.0) * s, 60.0 * s, (cx + 14.0) * s, 196.0 * s, 6.0 * s);
        pm.fill_path(&tape, &ink, FillRule::Winding, id, None);
        let mut y = 66.0;
        let mut left = true;
        while y < 150.0 {
            let (x0, x1) = if left { (cx - 12.0, cx + 2.0) } else { (cx - 2.0, cx + 12.0) };
            let tooth = rounded_rect(x0 * s, y * s, x1 * s, (y + 7.0) * s, 2.0 * s);
            pm.fill_path(&tooth, &shade, FillRule::Winding, id, None);
            y += 10.0;
            left = !left;
        }
        // The pull tab.
        let slider = rounded_rect((cx - 17.0) * s, 150.0 * s, (cx + 17.0) * s, 168.0 * s, 5.0 * s);
        pm.fill_path(&slider, &shade, FillRule::Winding, id, None);
        let pull = rounded_rect((cx - 9.0) * s, 164.0 * s, (cx + 9.0) * s, 200.0 * s, 9.0 * s);
        pm.fill_path(&pull, &shade, FillRule::Winding, id, None);
        let mut pb = PathBuilder::new();
        pb.push_circle(cx * s, 188.0 * s, 4.5 * s);
        let hole = pb.finish().expect("hole");
        pm.fill_path(&hole, &ink, FillRule::Winding, id, None);
    }
    pm.encode_png().expect("png")
}

fn write_ico(path: &PathBuf, sizes: &[u32]) {
    let pngs: Vec<Vec<u8>> = sizes.iter().map(|&s| render_icon(s)).collect();
    let mut out = Vec::new();
    out.extend_from_slice(&[0, 0, 1, 0]);
    out.extend_from_slice(&(sizes.len() as u16).to_le_bytes());
    let mut offset = 6 + 16 * sizes.len() as u32;
    for (i, &s) in sizes.iter().enumerate() {
        let b = if s >= 256 { 0 } else { s as u8 };
        out.extend_from_slice(&[b, b, 0, 0, 1, 0, 32, 0]);
        out.extend_from_slice(&(pngs[i].len() as u32).to_le_bytes());
        out.extend_from_slice(&offset.to_le_bytes());
        offset += pngs[i].len() as u32;
    }
    for p in &pngs {
        out.extend_from_slice(p);
    }
    fs::write(path, out).expect("write ico");
}

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    let out = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let ico = out.join("archiveforge.ico");
    write_ico(&ico, &[16, 20, 24, 32, 40, 48, 64, 256]);
    let png = render_icon(256);
    fs::write(out.join("icon-256.png"), &png).expect("write png");
    // The build writes only under OUT_DIR. The PNG in docs/assets is
    // committed; after changing the icon, refresh it with
    // `FORGE_WRITE_DOCS_ICON=1 cargo build` and commit it.
    // (scripts/package.ps1 copies the .ico from OUT_DIR for the installer.)
    println!("cargo:rerun-if-env-changed=FORGE_WRITE_DOCS_ICON");
    if env::var_os("FORGE_WRITE_DOCS_ICON").is_some() {
        let docs_png = PathBuf::from("docs/assets/archiveforge-icon.png");
        if fs::read(&docs_png).ok().as_deref() != Some(&png[..]) {
            let _ = fs::create_dir_all("docs/assets");
            let _ = fs::write(&docs_png, &png);
        }
    }

    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    let ver = env::var("CARGO_PKG_VERSION").expect("version");
    let parts: Vec<u16> = ver
        .split(['.', '-'])
        .take(3)
        .map(|p| p.parse().unwrap_or(0))
        .collect();
    let (ma, mi, pa) = (
        parts[0],
        parts.get(1).copied().unwrap_or(0),
        parts.get(2).copied().unwrap_or(0),
    );
    let ver4 = format!("{ma}.{mi}.{pa}.0");
    println!("cargo:rerun-if-changed=res/archiveforge.manifest.in");
    let manifest = fs::read_to_string("res/archiveforge.manifest.in")
        .expect("manifest")
        .replace("@VERSION4@", &ver4);
    let manifest_path = out.join("archiveforge.manifest");
    fs::write(&manifest_path, manifest).expect("write manifest");
    let esc = |p: &PathBuf| p.display().to_string().replace('\\', "\\\\");
    let rc = format!(
        r#"#pragma code_page(65001)
1 ICON "{ico}"
1 24 "{manifest}"
1 VERSIONINFO
FILEVERSION {ma},{mi},{pa},0
PRODUCTVERSION {ma},{mi},{pa},0
FILEOS 0x40004
FILETYPE 0x1
BEGIN
  BLOCK "StringFileInfo"
  BEGIN
    BLOCK "040904b0"
    BEGIN
      VALUE "CompanyName", "Zheer Khalid (zheer.dev)"
      VALUE "FileDescription", "ArchiveForge archive manager"
      VALUE "FileVersion", "{ver}"
      VALUE "InternalName", "ArchiveForge"
      VALUE "LegalCopyright", "Copyright (c) 2026 Zheer Khalid. MIT License."
      VALUE "OriginalFilename", "ArchiveForge.exe"
      VALUE "ProductName", "ArchiveForge"
      VALUE "ProductVersion", "{ver}"
    END
  END
  BLOCK "VarFileInfo"
  BEGIN
    VALUE "Translation", 0x409, 1200
  END
END
"#,
        ico = esc(&ico),
        manifest = esc(&manifest_path),
    );
    let rc_path = out.join("archiveforge.rc");
    fs::write(&rc_path, rc).expect("write rc");
    embed_resource::compile(&rc_path, embed_resource::NONE);
    println!("cargo:rustc-link-arg-bins=/MANIFEST:NO");
}
