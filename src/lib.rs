//! Schrödinger "Redact" plugin: paste a clip with its personal identifiers
//! and secrets hidden.
//!
//!   Everything     e-mail addresses, phone numbers, card numbers, SSNs,
//!                  IBANs, IP and MAC addresses, plus every secret
//!   Secrets only   API keys, tokens, passwords, private keys and the
//!                  credentials inside URLs
//!
//! The formats are offered only when there is something to redact. How well
//! the detection works is measured, not assumed: see eval/ and the README.

use schrodinger_plugin_sdk::prelude::*;
use schrodinger_plugin_sdk::schrodinger_plugin;

pub mod detect;
pub mod names;
pub mod picture;
pub mod replace;

use detect::{Kind, Level, Span};

#[derive(Default)]
pub struct RedactPlugin;

const TEXT_FORMATS: &[&str] = &["public.utf8-plain-text", "NSStringPboardType", "text/plain;charset=utf-8", "text/plain", "UTF8_STRING", "CF_UNICODETEXT"];
/// Copied files carry their names as text; that is not the clip's content.
const FILE_FORMATS: &[&str] = &["public.file-url", "NSFilenamesPboardType", "text/uri-list", "CF_HDROP"];
const PICTURE_FORMATS: &[&str] = &["public.png", "public.jpeg", "public.tiff", "public.heic"];
const PICTURE_EXTENSIONS: &[&str] = &["png", "jpg", "jpeg", "tif", "tiff", "heic", "heif", "gif", "bmp", "webp"];
/// Beyond this a clip is a data dump, and scanning it would stall the picker.
const MAX_TEXT_BYTES: usize = 2 * 1024 * 1024;

fn has_any(formats: &[String], names: &[&str]) -> bool {
    formats.iter().any(|f| names.iter().any(|n| f.eq_ignore_ascii_case(n)))
}

fn copied_text(entry: &ClipEntry) -> Option<String> {
    if has_any(&entry.meta.formats, FILE_FORMATS) {
        return None;
    }
    let name = TEXT_FORMATS.iter().find(|n| has_any(&entry.meta.formats, &[n]))?;
    let bytes = entry.read_format(name).ok()?;
    if bytes.len() > MAX_TEXT_BYTES {
        return None;
    }
    // Windows hands text over as UTF-16.
    if name.eq_ignore_ascii_case("CF_UNICODETEXT") {
        let units: Vec<u16> = bytes.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
        return Some(String::from_utf16_lossy(&units).trim_end_matches('\0').to_string());
    }
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

/// A picture on the clipboard, or the one image file that was copied.
/// The path is set for a copied file.
fn copied_picture(entry: &ClipEntry) -> Option<(Vec<u8>, Option<std::path::PathBuf>)> {
    if !cfg!(target_os = "macos") {
        return None;
    }
    if has_any(&entry.meta.formats, &["public.file-url"]) {
        let url = String::from_utf8_lossy(&entry.read_format("public.file-url").ok()?).into_owned();
        let path = file_path(&url)?;
        let ext = path.extension()?.to_str()?.to_ascii_lowercase();
        let meta = std::fs::metadata(&path).ok()?;
        if !PICTURE_EXTENSIONS.contains(&ext.as_str()) || !meta.is_file() || meta.len() > 60 * 1024 * 1024 {
            return None;
        }
        // More than one file copied: not handled.
        if has_any(&entry.meta.formats, &["NSFilenamesPboardType"]) {
            let list = entry.read_format("NSFilenamesPboardType").ok()?;
            if String::from_utf8_lossy(&list).matches("<string>").count() > 1 {
                return None;
            }
        }
        return Some((std::fs::read(&path).ok()?, Some(path)));
    }
    let name = PICTURE_FORMATS.iter().find(|n| has_any(&entry.meta.formats, &[n]))?;
    let bytes = entry.read_format(name).ok()?;
    (!bytes.is_empty()).then_some((bytes, None))
}

fn file_path(url: &str) -> Option<std::path::PathBuf> {
    let rest = url.trim().trim_end_matches('\0').strip_prefix("file://")?;
    let rest = rest.strip_prefix("localhost").unwrap_or(rest);
    let bytes = rest.as_bytes();
    let hex = |b: u8| (b as char).to_digit(16).map(|d| d as u8);
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex(bytes[i + 1]), hex(bytes[i + 2])) {
                out.push(hi * 16 + lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).ok().filter(|p| p.starts_with('/')).map(std::path::PathBuf::from)
}

#[cfg(target_os = "macos")]
fn words_in(path: &std::path::Path) -> Result<Vec<picture::Word>, PluginError> {
    // Characters exactly as read: "correcting" a key or a number toward
    // dictionary words is the last thing wanted here.
    let words = loupe_rs::recognize_words(path, loupe_rs::OcrOptions { language_correction: false }).map_err(PluginError)?;
    Ok(words.into_iter().map(|w| picture::Word { text: w.text, x: w.x, y: w.y, width: w.width, height: w.height, line: w.line }).collect())
}

/// Read the words in a picture (macOS). Returns one or two readings.
///
/// The reader does badly with light text on a dark panel inside a light
/// page (a terminal in a screenshot of a document): it returns nonsense
/// for those lines, and whatever was in them would go unredacted. Read
/// again with the colors inverted, the same panel comes out right. So a
/// picture with a dark area in it is read both ways, and both readings are
/// searched.
#[cfg(target_os = "macos")]
fn read_words(bytes: &[u8]) -> Result<Vec<Vec<picture::Word>>, PluginError> {
    use std::io::Write;
    let temp = |bytes: &[u8]| -> Result<tempfile::NamedTempFile, PluginError> {
        let mut file = tempfile::NamedTempFile::new().map_err(|e| PluginError(format!("could not create a temporary file: {e}")))?;
        file.write_all(bytes).and_then(|_| file.flush()).map_err(|e| PluginError(format!("could not write a temporary file: {e}")))?;
        Ok(file)
    };
    let original = temp(bytes)?;
    let mut readings = vec![words_in(original.path())?];

    if let Ok(px) = loupe_rs::load_pixels(original.path()) {
        let mut rgba = px.rgba;
        if picture::dark_share(&rgba) >= 0.02 {
            for p in rgba.chunks_exact_mut(4) {
                p[0] = 255 - p[0];
                p[1] = 255 - p[1];
                p[2] = 255 - p[2];
            }
            let inverted = temp(&encode_png(px.width, px.height, &rgba)?)?;
            if let Ok(words) = words_in(inverted.path()) {
                readings.push(words);
            }
        }
    }
    Ok(readings)
}

#[cfg(not(target_os = "macos"))]
fn read_words(_bytes: &[u8]) -> Result<Vec<Vec<picture::Word>>, PluginError> {
    Err(PluginError::from("Pictures can only be redacted on macOS"))
}

/// The picture as upright RGBA pixels (macOS).
#[cfg(target_os = "macos")]
fn read_pixels(bytes: &[u8]) -> Result<(u32, u32, Vec<u8>), PluginError> {
    use std::io::Write;
    let mut file = tempfile::NamedTempFile::new().map_err(|e| PluginError(format!("could not create a temporary file: {e}")))?;
    file.write_all(bytes).and_then(|_| file.flush()).map_err(|e| PluginError(format!("could not write a temporary file: {e}")))?;
    let px = loupe_rs::load_pixels(file.path()).map_err(PluginError)?;
    Ok((px.width, px.height, px.rgba))
}

#[cfg(not(target_os = "macos"))]
fn read_pixels(_bytes: &[u8]) -> Result<(u32, u32, Vec<u8>), PluginError> {
    Err(PluginError::from("Pictures can only be redacted on macOS"))
}

fn encode_png(width: u32, height: u32, rgba: &[u8]) -> Result<Vec<u8>, PluginError> {
    let mut out = Vec::new();
    let mut encoder = png::Encoder::new(&mut out, width, height);
    encoder.set_color(png::ColorType::Rgba);
    encoder.set_depth(png::BitDepth::Eight);
    encoder.set_compression(png::Compression::Fast);
    let mut writer = encoder.write_header().map_err(|e| PluginError(format!("could not write PNG: {e}")))?;
    writer.write_image_data(rgba).map_err(|e| PluginError(format!("could not write PNG: {e}")))?;
    drop(writer);
    Ok(out)
}

pub struct Settings {
    pub level: Level,
    pub network: bool,
    pub names: bool,
    pub places: bool,
    pub style: replace::Style,
}

impl Settings {
    pub fn from(config: &serde_json::Value) -> Self {
        let text = |key: &str, default: &'static str| config.get(key).and_then(|v| v.as_str()).unwrap_or(default).to_string();
        Settings {
            level: if text("level", "Standard").starts_with("Cautious") { Level::Cautious } else { Level::Standard },
            network: config.get("network").and_then(|v| v.as_bool()).unwrap_or(true),
            names: config.get("names").and_then(|v| v.as_bool()).unwrap_or(true),
            places: config.get("places").and_then(|v| v.as_bool()).unwrap_or(false),
            style: replace::Style::from_settings(&text("style", "Label"), &text("bar", "█")),
        }
    }
}

/// What a mode redacts, under the current settings. `tagged` is what the
/// names helper found (nothing, where there is no helper).
pub fn findings(text: &str, mode: &str, settings: &Settings, tagged: Vec<Span>) -> Vec<Span> {
    detect::merge(detect::detect_at(text, settings.level), tagged)
        .into_iter()
        .filter(|s| settings.network || !s.kind.is_network())
        .filter(|s| mode != "secrets" || s.kind.is_secret())
        .collect()
}

/// Names and places: those the text points at (every system), plus what the
/// language tagger finds (macOS).
fn tagged(text: &str, settings: &Settings) -> Vec<Span> {
    if !settings.names && !settings.places {
        return Vec::new();
    }
    let mut found = if settings.names { detect::pointed_out_names(text) } else { Vec::new() };
    if let Some(helper) = names::helper() {
        let from_tagger = names::find(&helper, text, settings.places).into_iter().filter(|s| settings.names || s.kind != Kind::Name);
        // Where both found something, keep the tagger's (it joins full names).
        found = detect::merge(from_tagger.collect(), found);
    }
    found
}

fn platform_text_format() -> &'static str {
    if cfg!(target_os = "macos") {
        "public.utf8-plain-text"
    } else if cfg!(target_os = "windows") {
        "CF_UNICODETEXT"
    } else {
        "text/plain;charset=utf-8"
    }
}

fn text_output(text: &str) -> Output {
    if cfg!(target_os = "windows") {
        let mut bytes: Vec<u8> = text.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
        bytes.extend_from_slice(&[0, 0]);
        return Output::new(platform_text_format()).data(bytes);
    }
    Output::new(platform_text_format()).data(text.as_bytes().to_vec())
}

impl NativePlugin for RedactPlugin {
    fn analyze(&self, entry: &ClipEntry) -> Result<AnalysisData, PluginError> {
        let settings = Settings::from(&entry.config());
        let mut data = AnalysisData::new();
        let texts: Vec<String> = match copied_picture(entry) {
            // A picture: read its words once here, and keep them for apply.
            Some((bytes, _)) => {
                let Ok(readings) = read_words(&bytes) else {
                    return Ok(AnalysisData::empty());
                };
                let texts = readings.iter().map(|words| picture::layout(words).text).collect();
                data = data.set("readings", readings);
                texts
            }
            None => match copied_text(entry) {
                Some(text) => vec![text],
                None => return Ok(AnalysisData::empty()),
            },
        };
        // Finding names means launching the system's tagger, which costs
        // more than everything else here put together, and this runs for
        // every clip that is copied. So for text, whether to offer Redact is
        // decided from the patterns alone (which include names the text
        // points out, as in "Name: Jane Whitfield"); the tagger runs when
        // the format is previewed or used. A picture has already paid for
        // reading its words, so it is checked in full.
        let is_picture = data.has("readings");
        let all: Vec<Span> = texts
            .iter()
            .flat_map(|text| {
                let names = if is_picture {
                    tagged(text, &settings)
                } else if settings.names {
                    detect::pointed_out_names(text)
                } else {
                    Vec::new()
                };
                findings(text, "all", &settings, names)
            })
            .collect();
        if !all.is_empty() {
            data = data.set("any", true);
        }
        if all.iter().any(|s| s.kind.is_secret()) {
            data = data.set("secrets", true);
        }
        // "Secrets only" is worth a row of its own only when it would differ.
        if all.iter().any(|s| !s.kind.is_secret() && s.kind != Kind::Number) {
            data = data.set("personal", true);
        }
        Ok(data)
    }

    fn applies_to(&self, entry: &ClipEntry) -> bool {
        entry.analysis().has("any")
    }

    fn applies_to_mode(&self, entry: &ClipEntry, mode: &str) -> bool {
        match mode {
            "secrets" => entry.analysis().has("secrets") && entry.analysis().has("personal"),
            _ => entry.analysis().has("any"),
        }
    }

    fn apply(&self, entry: &ClipEntry, mode: Option<&str>) -> Result<Vec<Output>, PluginError> {
        let settings = Settings::from(&entry.config());
        let mode = mode.unwrap_or("all");
        if let Some((bytes, file)) = copied_picture(entry) {
            let readings = match entry.analysis().get_cloned::<Vec<Vec<picture::Word>>>("readings") {
                Some(readings) => readings,
                None => read_words(&bytes)?,
            };
            let (width, height, mut rgba) = read_pixels(&bytes)?;
            for words in &readings {
                let layout = picture::layout(words);
                let extra = if mode == "secrets" { Vec::new() } else { tagged(&layout.text, &settings) };
                let spans = findings(&layout.text, mode, &settings, extra);
                picture::paint(&mut rgba, width, height, &picture::bars(words, &layout, &spans, width, height));
            }
            let png = encode_png(width, height, &rgba)?;
            // A copied file comes back as a file beside nothing: a new one,
            // named after the original, in a temporary folder.
            if let Some(original) = file {
                let stem = original.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_else(|| "picture".into());
                let dir = std::env::temp_dir().join("schrodinger-redact").join(entry.meta.change_count.to_string());
                std::fs::create_dir_all(&dir).map_err(|e| PluginError(format!("could not create {}: {e}", dir.display())))?;
                let path = dir.join(format!("{stem}-redacted.png"));
                std::fs::write(&path, &png).map_err(|e| PluginError(format!("could not write {}: {e}", path.display())))?;
                let url: String = std::iter::once("file://".to_string())
                    .chain(path.to_string_lossy().bytes().map(|b| match b {
                        b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' | b'/' => (b as char).to_string(),
                        _ => format!("%{b:02X}"),
                    }))
                    .collect();
                return Ok(vec![Output::new("public.file-url").data(url.into_bytes())]);
            }
            return Ok(vec![Output::new("public.png").data(png)]);
        }
        let text = copied_text(entry).ok_or_else(|| PluginError::from("This clip has no text to redact"))?;
        // "Secrets only" has no use for the names helper.
        let extra = if mode == "secrets" { Vec::new() } else { tagged(&text, &settings) };
        let spans = findings(&text, mode, &settings, extra);
        Ok(vec![text_output(&replace::redact(&text, &spans, &settings.style))])
    }
}

schrodinger_plugin!(RedactPlugin);

#[cfg(test)]
mod tests {
    use super::*;

    const ENV: &str = concat!("SUPPORT_EMAIL=help@example.com\nSTRIPE_SECRET_KEY=sk_", "live_4eC39HqLyjWDarjtT1zdp7dc\nHOST=203.0.113.9\n");

    fn settings(json: serde_json::Value) -> Settings {
        Settings::from(&json)
    }

    fn redacted(mode: &str, s: &Settings) -> String {
        replace::redact(ENV, &findings(ENV, mode, s, Vec::new()), &s.style)
    }

    #[test]
    fn everything_and_secrets_only() {
        let s = settings(serde_json::json!({}));
        assert_eq!(redacted("all", &s), "SUPPORT_EMAIL=[EMAIL]\nSTRIPE_SECRET_KEY=[SECRET]\nHOST=[IP]\n");
        assert_eq!(redacted("secrets", &s), "SUPPORT_EMAIL=help@example.com\nSTRIPE_SECRET_KEY=[SECRET]\nHOST=203.0.113.9\n");
    }

    #[test]
    fn network_addresses_can_be_left_alone() {
        let s = settings(serde_json::json!({ "network": false }));
        assert_eq!(redacted("all", &s), "SUPPORT_EMAIL=[EMAIL]\nSTRIPE_SECRET_KEY=[SECRET]\nHOST=203.0.113.9\n");
    }

    #[test]
    fn reads_settings() {
        let s = settings(serde_json::json!({ "level": "Cautious: also long numbers and generated-looking codes", "style": "Bar: ████", "bar": "•" }));
        assert_eq!(s.level, Level::Cautious);
        assert_eq!(s.style, replace::Style::Bar('•'));
        let d = settings(serde_json::json!({}));
        assert!(d.level == Level::Standard && d.network && d.style == replace::Style::Label);
        assert!(d.names && !d.places);
    }

    #[test]
    fn names_are_merged_in_and_left_out_of_secrets_only() {
        let text = concat!("Jane Doe <jane.doe@example.com> token gh", "p_16C7e42F292c6912E7710c838347Ae178B4a");
        let s = settings(serde_json::json!({}));
        let name = || vec![Span::tagged(0, 8, Kind::Name)];
        assert_eq!(replace::redact(text, &findings(text, "all", &s, name()), &s.style), "[NAME] <[EMAIL]> token [SECRET]");
        assert_eq!(replace::redact(text, &findings(text, "secrets", &s, name()), &s.style), "Jane Doe <jane.doe@example.com> token [SECRET]");
    }
}
