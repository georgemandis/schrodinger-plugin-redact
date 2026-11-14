//! Names of people and places, from the language tagger that ships with
//! macOS, by way of the bundled `schrodinger-names` helper.
//!
//! This is a different kind of detection from detect.rs. A card number can
//! be checked; a name can only be guessed at from how the sentence reads.
//! The tagger misses names (a first name alone, a name in lowercase, a name
//! it has never seen) and sometimes takes other capitalized words for one.
//! It is measured separately for that reason; see the README.

use crate::detect::{Kind, Span};
use serde::Deserialize;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

#[derive(Deserialize)]
struct Tagged {
    start: usize,
    end: usize,
    kind: String,
}

/// Turn one line of the helper's output into spans over `text`.
pub fn parse(json: &[u8], text: &str, places: bool) -> Vec<Span> {
    let tagged: Vec<Tagged> = serde_json::from_slice(json).unwrap_or_default();
    tagged
        .into_iter()
        .filter(|t| t.start < t.end && t.end <= text.len() && text.is_char_boundary(t.start) && text.is_char_boundary(t.end))
        .filter_map(|t| match t.kind.as_str() {
            // The tagger takes acronyms and some plural nouns at the start
            // of a sentence for people ("IBAN", "Tokens").
            "PERSON" if not_a_name(&text[t.start..t.end]) => None,
            "PERSON" => Some(Span::tagged(t.start, t.end, Kind::Name)),
            "PLACE" if places => Some(Span::tagged(t.start, t.end, Kind::Place)),
            // Organizations are left alone: the tagger calls too many
            // ordinary capitalized phrases one.
            _ => None,
        })
        .collect()
}

fn not_a_name(word: &str) -> bool {
    const WORDS: &[&str] = &["tokens", "token", "password", "passwords", "bearer", "secret", "secrets", "visa", "mastercard", "amex", "wifi", "admin", "login"];
    let single = !word.contains(' ');
    let acronym = word.chars().count() >= 2 && word.chars().all(|c| c.is_uppercase() || c.is_ascii_digit());
    single && (acronym || WORDS.contains(&word.to_lowercase().as_str()))
}

/// The helper sits beside the plugin's library.
pub fn helper() -> Option<PathBuf> {
    if !cfg!(target_os = "macos") {
        return None;
    }
    let mut info: libc::Dl_info = unsafe { std::mem::zeroed() };
    let here = helper as *const libc::c_void;
    if unsafe { libc::dladdr(here, &mut info) } == 0 || info.dli_fname.is_null() {
        return None;
    }
    let path = unsafe { std::ffi::CStr::from_ptr(info.dli_fname) }.to_str().ok()?;
    let helper = Path::new(path).parent()?.join("schrodinger-names");
    helper.is_file().then_some(helper)
}

/// Names in `text`. Empty when the helper is missing (other systems), slow
/// or broken: names are an extra, and their absence must not stop the rest.
pub fn find(helper: &Path, text: &str, places: bool) -> Vec<Span> {
    let Ok(mut child) = Command::new(helper).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn() else {
        return Vec::new();
    };
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(text.as_bytes());
    }
    let mut stdout = child.stdout.take();
    let reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(o) = stdout.as_mut() {
            let _ = std::io::Read::read_to_end(o, &mut buf);
        }
        buf
    });
    let started = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) if started.elapsed() > Duration::from_secs(4) => {
                let _ = child.kill();
                let _ = child.wait();
                return Vec::new();
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(10)),
            Err(_) => return Vec::new(),
        }
    }
    parse(&reader.join().unwrap_or_default(), text, places)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_the_helper_reply_and_drops_what_does_not_fit() {
        let text = "Zoë Müller lives in Köln.";
        let end = "Zoë Müller".len();
        let köln = text.find("Köln").unwrap();
        let reply = format!(
            r#"[{{"start":0,"end":{end},"kind":"PERSON"}},{{"start":{köln},"end":{},"kind":"PLACE"}},{{"start":0,"end":3,"kind":"PERSON"}},{{"start":5,"end":999,"kind":"PERSON"}},{{"start":0,"end":4,"kind":"ORG"}}]"#,
            köln + "Köln".len()
        );
        let with_places: Vec<_> = parse(reply.as_bytes(), text, true).iter().map(|s| (s.kind, s.text(text).to_string())).collect();
        // "end":3 splits the ë; 999 is past the end; ORG is ignored.
        assert_eq!(with_places, vec![(Kind::Name, "Zoë Müller".to_string()), (Kind::Place, "Köln".to_string())]);
        assert_eq!(parse(reply.as_bytes(), text, false).len(), 1);
        assert!(parse(b"not json", text, true).is_empty());
        let text = "IBAN and Tokens and Sam";
        let reply = br#"[{"start":0,"end":4,"kind":"PERSON"},{"start":9,"end":15,"kind":"PERSON"},{"start":20,"end":23,"kind":"PERSON"}]"#;
        assert_eq!(parse(reply, text, false).iter().map(|s| s.text(text)).collect::<Vec<_>>(), vec!["Sam"]);
    }
}
