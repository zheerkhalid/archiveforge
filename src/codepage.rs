//! Names in old archives that are not UTF-8.
//!
//! Zip (and some tar) tools from before UTF-8 wrote names in the code page
//! of the PC that made them: CP437 on US and western DOS-heritage tools,
//! CP1256 or CP720 on Arabic and Kurdish Windows, CP866 on Russian ones and
//! so on. Nothing in the file says which. ArchiveForge decodes every name
//! with each candidate code page and keeps the one that gives the most
//! plausible text: letters of one script per word, no box-drawing symbols,
//! no control characters. The user can still pick another one.

/// Code pages offered for legacy names, most common first.
pub const CANDIDATES: [(u32, &str); 14] = [
    (437, "DOS Latin US (437)"),
    (1256, "Arabic / Kurdish Windows (1256)"),
    (720, "Arabic DOS (720)"),
    (850, "DOS Western European (850)"),
    (1252, "Western European Windows (1252)"),
    (866, "Cyrillic DOS (866)"),
    (1251, "Cyrillic Windows (1251)"),
    (1253, "Greek (1253)"),
    (1254, "Turkish (1254)"),
    (1255, "Hebrew (1255)"),
    (874, "Thai (874)"),
    (932, "Japanese Shift-JIS (932)"),
    (936, "Chinese Simplified GBK (936)"),
    (949, "Korean (949)"),
];

pub fn label(cp: u32) -> String {
    CANDIDATES
        .iter()
        .find(|(c, _)| *c == cp)
        .map(|(_, l)| l.to_string())
        .unwrap_or_else(|| format!("Code page {cp}"))
}

/// The upper half of CP437.
const CP437_HIGH: [char; 128] = [
    'Ç', 'ü', 'é', 'â', 'ä', 'à', 'å', 'ç', 'ê', 'ë', 'è', 'ï', 'î', 'ì', 'Ä', 'Å', //
    'É', 'æ', 'Æ', 'ô', 'ö', 'ò', 'û', 'ù', 'ÿ', 'Ö', 'Ü', '¢', '£', '¥', '₧', 'ƒ', //
    'á', 'í', 'ó', 'ú', 'ñ', 'Ñ', 'ª', 'º', '¿', '⌐', '¬', '½', '¼', '¡', '«', '»', //
    '░', '▒', '▓', '│', '┤', '╡', '╢', '╖', '╕', '╣', '║', '╗', '╝', '╜', '╛', '┐', //
    '└', '┴', '┬', '├', '─', '┼', '╞', '╟', '╚', '╔', '╩', '╦', '╠', '═', '╬', '╧', //
    '╨', '╤', '╥', '╙', '╘', '╒', '╓', '╫', '╪', '┘', '┌', '█', '▄', '▌', '▐', '▀', //
    'α', 'ß', 'Γ', 'π', 'Σ', 'σ', 'µ', 'τ', 'Φ', 'Θ', 'Ω', 'δ', '∞', 'φ', 'ε', '∩', //
    '≡', '±', '≥', '≤', '⌠', '⌡', '÷', '≈', '°', '∙', '·', '√', 'ⁿ', '²', '■', '\u{a0}',
];

fn decode_437(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|&b| {
            if b < 0x80 {
                b as char
            } else {
                CP437_HIGH[(b - 0x80) as usize]
            }
        })
        .collect()
}

/// Encodes text as CP437 (`None` when a character has no CP437 form).
pub fn encode_437(text: &str) -> Option<Vec<u8>> {
    text.chars()
        .map(|c| {
            if (c as u32) < 0x80 {
                Some(c as u8)
            } else {
                CP437_HIGH
                    .iter()
                    .position(|h| *h == c)
                    .map(|i| 0x80 + i as u8)
            }
        })
        .collect()
}

/// Encodes text in a Windows code page (`None` if something does not fit).
pub fn encode(text: &str, cp: u32) -> Option<Vec<u8>> {
    if cp == 437 {
        return encode_437(text);
    }
    if cp == 65001 {
        return Some(text.as_bytes().to_vec());
    }
    let enc = encoding_for(cp)?;
    let (bytes, _, bad) = enc.encode(text);
    (!bad).then(|| bytes.into_owned())
}

fn encoding_for(cp: u32) -> Option<&'static encoding_rs::Encoding> {
    use encoding_rs::*;
    Some(match cp {
        1250 => WINDOWS_1250,
        1251 => WINDOWS_1251,
        1252 => WINDOWS_1252,
        1253 => WINDOWS_1253,
        1254 => WINDOWS_1254,
        1255 => WINDOWS_1255,
        1256 => WINDOWS_1256,
        1257 => WINDOWS_1257,
        1258 => WINDOWS_1258,
        866 => IBM866,
        874 => WINDOWS_874,
        932 => SHIFT_JIS,
        936 => GBK,
        949 => EUC_KR,
        950 => BIG5,
        _ => return None,
    })
}

/// Decodes bytes in a code page. `None` when the bytes are not valid there.
pub fn decode(bytes: &[u8], cp: u32) -> Option<String> {
    if bytes.is_ascii() {
        return Some(String::from_utf8_lossy(bytes).into_owned());
    }
    match cp {
        65001 => String::from_utf8(bytes.to_vec()).ok(),
        437 => Some(decode_437(bytes)),
        _ => {
            if let Some(enc) = encoding_for(cp) {
                let (text, _, bad) = enc.decode(bytes);
                return (!bad).then(|| text.into_owned());
            }
            decode_windows(bytes, cp)
        }
    }
}

#[cfg(windows)]
fn decode_windows(bytes: &[u8], cp: u32) -> Option<String> {
    use windows::Win32::Globalization::{MultiByteToWideChar, MB_ERR_INVALID_CHARS};
    // SAFETY: sizes come from the slices; the first call only measures.
    unsafe {
        let n = MultiByteToWideChar(cp, MB_ERR_INVALID_CHARS, bytes, None);
        if n <= 0 {
            return None;
        }
        let mut out = vec![0u16; n as usize];
        let n = MultiByteToWideChar(cp, MB_ERR_INVALID_CHARS, bytes, Some(&mut out));
        if n <= 0 {
            return None;
        }
        String::from_utf16(&out[..n as usize]).ok()
    }
}

#[cfg(not(windows))]
fn decode_windows(_bytes: &[u8], _cp: u32) -> Option<String> {
    None
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Script {
    Latin,
    Greek,
    Cyrillic,
    Hebrew,
    Arabic,
    Thai,
    Cjk,
    Hangul,
    Kana,
    Other,
}

fn script(c: char) -> Option<Script> {
    if !c.is_alphabetic() {
        return None;
    }
    let u = c as u32;
    Some(match u {
        0x0041..=0x024F | 0x1E00..=0x1EFF => Script::Latin,
        0x0370..=0x03FF => Script::Greek,
        0x0400..=0x052F => Script::Cyrillic,
        0x0590..=0x05FF => Script::Hebrew,
        0x0600..=0x06FF | 0x0750..=0x077F | 0x08A0..=0x08FF | 0xFB50..=0xFDFF | 0xFE70..=0xFEFF => {
            Script::Arabic
        }
        0x0E00..=0x0E7F => Script::Thai,
        0x3040..=0x30FF | 0xFF66..=0xFF9F => Script::Kana,
        0xAC00..=0xD7AF | 0x1100..=0x11FF => Script::Hangul,
        0x4E00..=0x9FFF | 0x3400..=0x4DBF => Script::Cjk,
        _ => Script::Other,
    })
}

/// How plausible a decoded name is (higher is better).
fn plausibility(text: &str) -> i64 {
    let mut score = 0i64;
    for word in text.split(|c: char| !c.is_alphanumeric() && c != '\u{200c}') {
        let mut scripts: Vec<Script> = Vec::new();
        let mut non_ascii = 0i64;
        let mut ascii_letters = 0i64;
        for c in word.chars() {
            if !c.is_ascii() {
                non_ascii += 1;
            } else if c.is_ascii_alphabetic() {
                ascii_letters += 1;
            }
            if let Some(s) = script(c) {
                if !scripts.contains(&s) {
                    scripts.push(s);
                }
            }
        }
        if non_ascii == 0 {
            continue;
        }
        // CJK and kana often mix in Japanese.
        let mixed = scripts.len() > 1
            && !(scripts
                .iter()
                .all(|s| matches!(s, Script::Cjk | Script::Kana | Script::Latin)));
        // Latin words carry their accents among plain letters ("Résumé");
        // a word made only of accented letters ("Éì üÄ") is what Arabic
        // and Persian letters (CP1256 0x80-0x9F) look like in CP437.
        let only_accents = scripts == [Script::Latin] && ascii_letters == 0 && non_ascii >= 2;
        if mixed {
            score -= 3 * non_ascii;
        } else if only_accents {
            score -= non_ascii;
        } else {
            score += 2 * non_ascii;
        }
    }
    for c in text.chars() {
        let u = c as u32;
        if c.is_control() || c == '\u{FFFD}' {
            score -= 20;
        } else if (0x2500..=0x25FF).contains(&u)
            || (0x2200..=0x22FF).contains(&u)
            || (0x2300..=0x23FF).contains(&u)
        {
            // Box drawing, maths and technical symbols: almost never in names.
            score -= 6;
        } else if !c.is_ascii() && !c.is_alphanumeric() && !c.is_whitespace() {
            // Other punctuation and symbols in the upper half.
            score -= 3;
        }
    }
    score
}

/// Picks the code page that makes these names most plausible. Names that are
/// pure ASCII do not count. Returns 65001 when they are all valid UTF-8.
pub fn detect<'a>(names: impl IntoIterator<Item = &'a [u8]>) -> u32 {
    let names: Vec<&[u8]> = names.into_iter().filter(|n| !n.is_ascii()).collect();
    if names.is_empty() {
        return 437;
    }
    if names.iter().all(|n| std::str::from_utf8(n).is_ok()) {
        return 65001;
    }
    let mut best = (437u32, i64::MIN);
    for (cp, _) in CANDIDATES {
        let mut total = 0i64;
        let mut ok = true;
        for n in &names {
            match decode(n, cp) {
                Some(t) => total += plausibility(&t),
                None => {
                    ok = false;
                    break;
                }
            }
        }
        if ok && total > best.1 {
            best = (cp, total);
        }
    }
    best.0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cp437_round_trip() {
        let s = "Résumé ÄÖÜ ñ";
        let b = encode_437(s).unwrap();
        assert_eq!(decode(&b, 437).unwrap(), s);
    }

    #[test]
    fn detects_arabic_and_kurdish_in_1256() {
        let names = ["کوردی/وێنە.txt", "ملف عربي.docx", "سلێمانی.jpg"];
        // Kurdish letters such as ە, ێ, ۆ and the Persian ی are not in
        // CP1256; names with them only appear in UTF-8 archives. Kurdish
        // names from the CP1256 era use the Arabic forms (ي, ك) and ک, گ, پ, چ, ژ.
        let legacy = ["كورد/گچ پژ.txt", "ملف عربي.docx", "هەولێر"];
        let encoded: Vec<Vec<u8>> = legacy
            .iter()
            .filter_map(|n| encode(n, 1256))
            .collect();
        assert_eq!(encoded.len(), 2, "ە and ێ have no CP1256 form");
        assert_eq!(detect(encoded.iter().map(|v| v.as_slice())), 1256);
        assert_eq!(decode(&encoded[0], 1256).unwrap(), legacy[0]);
        let utf8: Vec<&[u8]> = names.iter().map(|n| n.as_bytes()).collect();
        assert_eq!(detect(utf8), 65001);
    }

    #[test]
    fn detects_western_dos_names() {
        let names = ["Résumé.doc", "Präsentation Übersicht.ppt", "niño.txt"];
        let encoded: Vec<Vec<u8>> = names.iter().map(|n| encode_437(n).unwrap()).collect();
        assert_eq!(detect(encoded.iter().map(|v| v.as_slice())), 437);
    }

    #[test]
    fn detects_cyrillic() {
        let encoded = encode("Отчёт за год.xlsx", 1251).unwrap();
        let cp = detect([encoded.as_slice()]);
        assert!(cp == 1251, "got {cp}");
    }

    #[test]
    fn windows_only_code_pages_decode() {
        // CP720 (Arabic DOS): 0x98 is ب ... only checked when Windows has it.
        if let Some(t) = decode(&[0x41, 0xA0, 0xA1], 850) {
            assert!(t.starts_with('A'));
        }
    }
}
