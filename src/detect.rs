//! Finding things to redact.
//!
//! Every detector is a pattern plus a check that the match is really the
//! thing: a checksum where the format has one (cards, IBANs), structural
//! rules where it doesn't (SSNs, IP octets), and the characters around the
//! match (a "phone number" in the middle of a longer number is not one).
//! The checks are what keep order numbers, versions, hashes and dates from
//! being blacked out.

use regex::Regex;
use std::sync::OnceLock;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Kind {
    Email,
    Phone,
    Card,
    Ssn,
    Iban,
    Ip,
    Mac,
    /// An API key, token, password or private key.
    Secret,
    /// The `user:password` part of a URL.
    Credentials,
    /// A long number of no recognized kind. Only found at the cautious level.
    Number,
    /// A person's name. Found by the operating system's language tagger
    /// (see names.rs), not by the patterns in this file.
    Name,
    /// A city, region, country or street, from the same tagger.
    Place,
}

impl Kind {
    pub fn label(self) -> &'static str {
        match self {
            Kind::Email => "EMAIL",
            Kind::Phone => "PHONE",
            Kind::Card => "CARD",
            Kind::Ssn => "SSN",
            Kind::Iban => "IBAN",
            Kind::Ip => "IP",
            Kind::Mac => "MAC",
            Kind::Secret => "SECRET",
            Kind::Credentials => "CREDENTIALS",
            Kind::Number => "NUMBER",
            Kind::Name => "NAME",
            Kind::Place => "PLACE",
        }
    }

    pub fn from_label(label: &str) -> Option<Kind> {
        [Kind::Email, Kind::Phone, Kind::Card, Kind::Ssn, Kind::Iban, Kind::Ip, Kind::Mac, Kind::Secret, Kind::Credentials, Kind::Number, Kind::Name, Kind::Place]
            .into_iter()
            .find(|k| k.label() == label)
    }

    pub fn is_secret(self) -> bool {
        matches!(self, Kind::Secret | Kind::Credentials)
    }

    pub fn is_network(self) -> bool {
        matches!(self, Kind::Ip | Kind::Mac)
    }
}

/// A stretch of the text to redact, as byte offsets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Span {
    pub start: usize,
    pub end: usize,
    pub kind: Kind,
    /// Higher wins when two findings overlap.
    rank: u8,
}

impl Span {
    /// A finding from outside this file. It gives way to anything the
    /// patterns found in the same place.
    pub fn tagged(start: usize, end: usize, kind: Kind) -> Span {
        Span { start, end, kind, rank: 20 }
    }

    pub fn text<'a>(&self, source: &'a str) -> &'a str {
        &source[self.start..self.end]
    }
}

macro_rules! re {
    ($pattern:expr) => {{
        static RE: OnceLock<Regex> = OnceLock::new();
        RE.get_or_init(|| Regex::new($pattern).expect("valid pattern"))
    }};
}

// --- surroundings -------------------------------------------------------------

fn char_before(text: &str, at: usize) -> Option<char> {
    text[..at].chars().next_back()
}

fn char_after(text: &str, at: usize) -> Option<char> {
    text[at..].chars().next()
}

fn word_char(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

/// Not glued to a word or number on either side.
fn stands_alone(text: &str, start: usize, end: usize) -> bool {
    !char_before(text, start).is_some_and(word_char) && !char_after(text, end).is_some_and(word_char)
}

/// The lowercased text shortly before `at`, for "is this labeled as a phone
/// number" checks.
fn lead_in(text: &str, at: usize, chars: usize) -> String {
    let mut start = at;
    for (i, (idx, _)) in text[..at].char_indices().rev().enumerate() {
        start = idx;
        if i + 1 >= chars {
            break;
        }
    }
    text[start..at].to_lowercase()
}

fn digits_of(s: &str) -> Vec<u8> {
    s.bytes().filter(u8::is_ascii_digit).map(|b| b - b'0').collect()
}

// --- validators ---------------------------------------------------------------

pub fn luhn(digits: &[u8]) -> bool {
    let mut sum = 0u32;
    for (i, d) in digits.iter().rev().enumerate() {
        let mut d = *d as u32;
        if i % 2 == 1 {
            d *= 2;
            if d > 9 {
                d -= 9;
            }
        }
        sum += d;
    }
    !digits.is_empty() && sum % 10 == 0
}

/// Does the number start the way a card from a real network does?
fn card_prefix(d: &[u8]) -> bool {
    let n = |len: usize| d.iter().take(len).fold(0u32, |a, x| a * 10 + *x as u32);
    let len = d.len();
    match d[0] {
        4 => matches!(len, 13 | 16 | 19),
        5 => (51..=55).contains(&n(2)) && len == 16,
        2 => (2221..=2720).contains(&n(4)) && len == 16,
        3 => match n(2) {
            34 | 37 => len == 15,
            35 => (16..=19).contains(&len),
            30 | 36 | 38 | 39 => (14..=19).contains(&len),
            _ => false,
        },
        6 => (n(4) == 6011 || n(2) == 65 || (644..=649).contains(&n(3)) || n(2) == 62) && (16..=19).contains(&len),
        _ => false,
    }
}

pub fn iban_valid(compact: &str) -> bool {
    if compact.len() < 15 || compact.len() > 34 || !compact.is_ascii() {
        return false;
    }
    let rearranged = compact[4..].bytes().chain(compact[..4].bytes());
    let mut rem = 0u32;
    for b in rearranged {
        let v = match b {
            b'0'..=b'9' => (b - b'0') as u32,
            b'A'..=b'Z' => (b - b'A') as u32 + 10,
            _ => return false,
        };
        rem = if v >= 10 { (rem * 100 + v) % 97 } else { (rem * 10 + v) % 97 };
    }
    rem == 1
}

fn ssn_valid(area: u32, group: u32, serial: u32) -> bool {
    area != 0 && area != 666 && area < 900 && group != 0 && serial != 0
}

// --- detectors ----------------------------------------------------------------

fn push(out: &mut Vec<Span>, start: usize, end: usize, kind: Kind, rank: u8) {
    if start < end {
        out.push(Span { start, end, kind, rank });
    }
}

/// Things that end in a dot-and-letters the way a domain does, but are files.
const FILE_ENDINGS: &[&str] = &[
    "png", "jpg", "jpeg", "gif", "svg", "webp", "ico", "bmp", "tiff", "pdf", "js", "ts", "jsx", "tsx", "css", "scss", "json", "md", "html", "htm", "xml",
    "yml", "yaml", "toml", "py", "rb", "go", "rs", "txt", "csv", "log", "zip", "gz", "tar", "mp3", "mp4", "mov", "wav",
];

fn emails(text: &str, out: &mut Vec<Span>) {
    let re = re!(r"[\p{L}\p{N}][\p{L}\p{N}._%+\-]*@[\p{L}\p{N}](?:[\p{L}\p{N}\-]*[\p{L}\p{N}])?(?:\.[\p{L}\p{N}](?:[\p{L}\p{N}\-]*[\p{L}\p{N}])?)*\.\p{L}{2,24}");
    for m in re.find_iter(text) {
        let s = m.as_str();
        let tld = s.rsplit('.').next().unwrap_or("").to_ascii_lowercase();
        // "icon@2x.png" is a file name.
        if FILE_ENDINGS.contains(&tld.as_str()) {
            continue;
        }
        // "git@github.com:org/repo.git" is an address of a repository, not of a person.
        if s.starts_with("git@") && char_after(text, m.end()) == Some(':') {
            continue;
        }
        if char_before(text, m.start()).is_some_and(|c| c.is_alphanumeric()) {
            continue;
        }
        push(out, m.start(), m.end(), Kind::Email, 60);
    }
}

fn url_credentials(text: &str, out: &mut Vec<Span>) {
    let re = re!(r"[A-Za-z][A-Za-z0-9+.\-]*://([^\s/:@]+:[^\s/@]+)@");
    for c in re.captures_iter(text) {
        let m = c.get(1).unwrap();
        push(out, m.start(), m.end(), Kind::Credentials, 90);
    }
}

fn cards(text: &str, out: &mut Vec<Span>) {
    let re = re!(r"\d(?:[ \-]?\d){12,18}");
    for m in re.find_iter(text) {
        if !stands_alone(text, m.start(), m.end()) {
            continue;
        }
        // Part of a longer run of digit groups ("...-1234-5678-..."): not a card.
        if matches!(char_before(text, m.start()), Some('-' | '.')) || matches!(char_after(text, m.end()), Some('-')) {
            continue;
        }
        let d = digits_of(m.as_str());
        if !(13..=19).contains(&d.len()) {
            continue;
        }
        // A number that checks out is a card wherever it appears. One that
        // doesn't (a typo, a made-up example) is still treated as a card
        // when the text says it is one.
        // (in the same sentence: "ends in 1234. Reference 4000…" is not that)
        let before = lead_in(text, m.start(), 48);
        let before = before.rsplit(['.', '\n', ';']).next().unwrap_or("");
        let called_a_card = ["card", "visa", "mastercard", "amex", "american express", "discover", "maestro", "debit", "credit"].iter().any(|w| before.contains(w));
        if (card_prefix(&d) && luhn(&d)) || called_a_card {
            push(out, m.start(), m.end(), Kind::Card, 70);
        }
    }
}

fn ibans(text: &str, out: &mut Vec<Span>) {
    let re = re!(r"[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,3})?");
    for m in re.find_iter(text) {
        if !stands_alone(text, m.start(), m.end()) {
            continue;
        }
        // The pattern is greedy and may swallow a following word; try the
        // full match first, then shorter ones, ending on a group boundary.
        let s = m.as_str();
        let mut end = s.len();
        loop {
            let candidate = &s[..end];
            let compact: String = candidate.chars().filter(|c| *c != ' ').collect();
            if iban_valid(&compact) {
                push(out, m.start(), m.start() + end, Kind::Iban, 70);
                break;
            }
            match candidate.rfind(' ') {
                Some(space) => end = space,
                None => break,
            }
        }
    }
}

fn ssns(text: &str, out: &mut Vec<Span>) {
    let dashed = re!(r"(\d{3})-(\d{2})-(\d{4})");
    for c in dashed.captures_iter(text) {
        let m = c.get(0).unwrap();
        // "SSN536-90-4399" (label run into the number) still counts.
        let glued_to_number = char_before(text, m.start()).is_some_and(|c| c.is_ascii_digit() || c == '-') || char_after(text, m.end()).is_some_and(|c| c.is_ascii_digit() || c == '-' || c.is_alphabetic());
        if glued_to_number {
            continue;
        }
        let n = |i: usize| c[i].parse::<u32>().unwrap_or(0);
        if ssn_valid(n(1), n(2), n(3)) {
            push(out, m.start(), m.end(), Kind::Ssn, 65);
        }
    }
    // Other countries' numbers, or any formatting, when labeled as one:
    // "SSN: 756.1234.5678.97", "social security no. 12 345 678 901".
    let labeled = re!(r"(?i)\b(?:ssn|social security(?: (?:number|no\.?|#))?|national insurance(?: (?:number|no\.?))?|tax(?:payer)? id(?:entification)?(?: (?:number|no\.?))?)\s*(?:is|:|#|=)?\s*(\d[\d .\-]{6,18}\d)");
    for c in labeled.captures_iter(text) {
        let m = c.get(1).unwrap();
        if (8..=13).contains(&digits_of(m.as_str()).len()) && !char_after(text, m.end()).is_some_and(word_char) {
            push(out, m.start(), m.end(), Kind::Ssn, 64);
        }
    }
    // Written with spaces or run together, only when the text says what it is.
    let loose = re!(r"(\d{3}) ?(\d{2}) ?(\d{4})");
    for c in loose.captures_iter(text) {
        let m = c.get(0).unwrap();
        if !stands_alone(text, m.start(), m.end()) {
            continue;
        }
        let before = lead_in(text, m.start(), 40);
        let labeled = before.contains("ssn") || before.contains("social security") || before.contains("social sec");
        let n = |i: usize| c[i].parse::<u32>().unwrap_or(0);
        if labeled && ssn_valid(n(1), n(2), n(3)) {
            push(out, m.start(), m.end(), Kind::Ssn, 65);
        }
    }
}

const PHONE_WORDS: &[&str] = &["phone", "tel", "mobile", "cell", "call", "fax", "whatsapp", "text me", "sms", "reach", "dial", "ring", "hotline", "helpline", "contact", "number", "tél", "telefon", "móvil", "handy"];

fn phones(text: &str, out: &mut Vec<Span>) {
    // International: a plus sign, a country code, then groups.
    let intl = re!(r"\+\d{1,3}(?:[ .\-]?\(?\d{1,5}\)?){1,6}");
    for m in intl.find_iter(text) {
        let s = m.as_str().trim_end_matches(['(', ' ', '.', '-']);
        let end = m.start() + s.len();
        let count = digits_of(s).len();
        if (8..=15).contains(&count) && !char_before(text, m.start()).is_some_and(word_char) && !char_after(text, end).is_some_and(word_char) {
            push(out, m.start(), end, Kind::Phone, 50);
        }
    }
    // North American: 555-123-4567, (555) 123-4567, 555.123.4567, 1-555-123-4567.
    let nanp = re!(r"(?:1[ .\-])?(?:\(\d{3}\) ?|\d{3}[ .\-])\d{3}[ .\-]\d{4}");
    for m in nanp.find_iter(text) {
        if !stands_alone(text, m.start(), m.end()) {
            continue;
        }
        // "2024.555.123.4567" and "1.555.123.4567.2" are something else.
        if matches!(char_before(text, m.start()), Some('.' | '-' | '/' | ':')) || (matches!(char_after(text, m.end()), Some('.' | '-' | '/')) && text[m.end()..].chars().nth(1).is_some_and(|c| c.is_ascii_digit())) {
            continue;
        }
        let d = digits_of(m.as_str());
        let area = &d[d.len() - 10..];
        // Area codes and exchanges never start with 0 or 1.
        if area[0] >= 2 && area[3] >= 2 {
            push(out, m.start(), m.end(), Kind::Phone, 50);
        }
    }
    // National formats without a plus ("020 7946 0958", "06 12 34 56 78",
    // "5551234567") are too close to other numbers to take on shape alone.
    let national = re!(r"\(?\d{2,5}\)?(?:[ .\-/]?\d{2,8}){1,5}");
    for m in national.find_iter(text) {
        if !stands_alone(text, m.start(), m.end()) {
            continue;
        }
        let count = digits_of(m.as_str()).len();
        if !(9..=12).contains(&count) {
            continue;
        }
        let before = lead_in(text, m.start(), 28);
        if PHONE_WORDS.iter().any(|w| before.contains(w)) {
            push(out, m.start(), m.end(), Kind::Phone, 45);
        }
    }
}

fn ips(text: &str, out: &mut Vec<Span>) {
    let v4 = re!(r"(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})");
    for c in v4.captures_iter(text) {
        let m = c.get(0).unwrap();
        if !stands_alone(text, m.start(), m.end()) {
            continue;
        }
        // Longer dotted runs are versions or OIDs.
        if matches!(char_before(text, m.start()), Some('.')) || (char_after(text, m.end()) == Some('.') && text[m.end()..].chars().nth(1).is_some_and(|c| c.is_ascii_digit())) {
            continue;
        }
        let octets: Vec<u32> = (1..=4).map(|i| c[i].parse().unwrap_or(999)).collect();
        if octets.iter().any(|o| *o > 255) || (1..=4).any(|i| c[i].len() > 1 && c[i].starts_with('0')) {
            continue;
        }
        // Addresses that identify nothing.
        if matches!(octets[0], 0 | 127 | 255) {
            continue;
        }
        let before = lead_in(text, m.start(), 12);
        let before = before.trim_end();
        // "version 10.0.19041.1", "section 3.1.8.3": numbering, not addresses.
        const NUMBERING: &[&str] = &["version", "ver", "ver.", "v", "v.", "build", "release", "section", "sec.", "§", "chapter", "clause", "figure", "fig.", "table", "rule", "step", "item", "paragraph"];
        // The whole word before it, so that "over 10.1.2.3" is not "ver".
        let word = before.rsplit(|c: char| c.is_whitespace() || c == '(').next().unwrap_or("");
        if NUMBERING.contains(&word) {
            continue;
        }
        push(out, m.start(), m.end(), Kind::Ip, 48);
    }
    let v6 = re!(r"(?:[0-9A-Fa-f]{1,4}:){7}[0-9A-Fa-f]{1,4}|(?:[0-9A-Fa-f]{1,4}:){1,7}:(?:[0-9A-Fa-f]{1,4}(?::[0-9A-Fa-f]{1,4}){0,6})?");
    for m in v6.find_iter(text) {
        let s = m.as_str();
        if !stands_alone(text, m.start(), m.end()) || matches!(char_before(text, m.start()), Some(':')) || matches!(char_after(text, m.end()), Some(':')) {
            continue;
        }
        let groups = s.split(':').filter(|g| !g.is_empty()).count();
        // "std::fmt" and "ab::cd" are code. An address has digits and some length.
        let has_digit = s.bytes().any(|b| b.is_ascii_digit());
        if has_digit && groups >= 2 && (groups >= 3 || s.len() >= 7) {
            push(out, m.start(), m.end(), Kind::Ip, 48);
        }
    }
}

fn macs(text: &str, out: &mut Vec<Span>) {
    // Cisco writes them as three dotted groups: 0011.2233.4455.
    let dotted = re!(r"[0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4}");
    for m in dotted.find_iter(text) {
        let s = m.as_str();
        let mixed = s.bytes().any(|b| b.is_ascii_digit()) && s.bytes().any(|b| b.is_ascii_alphabetic());
        if mixed && stands_alone(text, m.start(), m.end()) && !matches!(char_before(text, m.start()), Some('.')) && !matches!(char_after(text, m.end()), Some('.')) {
            push(out, m.start(), m.end(), Kind::Mac, 42);
        }
    }
    let re = re!(r"[0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5}|[0-9A-Fa-f]{2}(?:-[0-9A-Fa-f]{2}){5}");
    for m in re.find_iter(text) {
        if stands_alone(text, m.start(), m.end()) && !matches!(char_before(text, m.start()), Some(':' | '-')) && !matches!(char_after(text, m.end()), Some(':' | '-')) {
            push(out, m.start(), m.end(), Kind::Mac, 42);
        }
    }
}

/// Tokens whose shape alone says what they are.
fn known_tokens(text: &str, out: &mut Vec<Span>) {
    let block = re!(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----");
    for m in block.find_iter(text) {
        let end_marker = re!(r"-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----");
        let end = end_marker.find(&text[m.end()..]).map(|e| m.end() + e.end()).unwrap_or(text.len());
        push(out, m.start(), end, Kind::Secret, 100);
    }
    let tokens = re!(concat!(
        r"(?:AKIA|ASIA)[0-9A-Z]{16}",
        r"|gh[pousr]_[A-Za-z0-9]{36,255}",
        r"|github_pat_[A-Za-z0-9_]{22,255}",
        r"|glpat-[A-Za-z0-9_\-]{20,}",
        r"|xox[baprs]-[A-Za-z0-9\-]{10,}",
        r"|https://hooks\.slack\.com/services/[A-Za-z0-9/]{20,}",
        r"|(?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{16,}",
        r"|whsec_[A-Za-z0-9]{16,}",
        r"|sk-ant-[A-Za-z0-9_\-]{20,}",
        r"|sk-(?:proj-)?[A-Za-z0-9_\-]{20,}",
        r"|AIza[0-9A-Za-z_\-]{35}",
        r"|npm_[A-Za-z0-9]{36}",
        r"|pypi-[A-Za-z0-9_\-]{32,}",
        r"|hf_[A-Za-z0-9]{30,}",
        r"|dop_v1_[a-f0-9]{64}",
        r"|SG\.[A-Za-z0-9_\-]{16,}\.[A-Za-z0-9_\-]{16,}",
        r"|eyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}",
    ));
    for m in tokens.find_iter(text) {
        if !char_before(text, m.start()).is_some_and(word_char) {
            push(out, m.start(), m.end(), Kind::Secret, 95);
        }
    }
    let bearer = re!(r"(?i)\b(?:bearer|basic)\s+([A-Za-z0-9._~+/\-]{16,}=*)");
    for c in bearer.captures_iter(text) {
        let m = c.get(1).unwrap();
        push(out, m.start(), m.end(), Kind::Secret, 80);
    }
}

/// Values that are stand-ins or references, not secrets.
fn placeholder(value: &str) -> bool {
    let lower = value.to_ascii_lowercase();
    const WORDS: &[&str] = &[
        "null", "none", "nil", "true", "false", "undefined", "string", "str", "boolean", "bool", "number", "int", "required", "optional", "redacted",
        "password", "secret", "token", "changeme", "example", "your_api_key", "your-api-key", "placeholder", "todo",
    ];
    WORDS.contains(&lower.as_str())
        || value.starts_with(['$', '<', '{', '[', '%', '*', '#', '@'])
        || value.contains('(')
        || value.chars().all(|c| matches!(c, 'x' | 'X' | '*' | '.' | '-' | '•'))
        || lower.starts_with("process.env")
        || lower.starts_with("os.environ")
        || lower.starts_with("env.")
        || lower.starts_with("your")
}

/// A dotted or plain identifier: `response.data.token`, `apiKey`.
fn identifier_path(value: &str) -> bool {
    !value.is_empty()
        && value.split('.').all(|part| {
            let mut chars = part.chars();
            chars.next().is_some_and(|c| c.is_alphabetic() || c == '_') && chars.all(|c| c.is_alphanumeric() || c == '_')
        })
}

/// `password = "hunter2"`, `API_KEY=abc123`, `"client_secret": "..."`.
fn assigned_secrets(text: &str, out: &mut Vec<Span>) {
    let re = re!(concat!(
        r#"(?i)([A-Za-z0-9_.\-]*(?:passwords?|passwd|pwd|passphrase|secret|token|api[_\-]?key|apikey|access[_\-]?key|private[_\-]?key|auth[_\-]?key|credentials?)[A-Za-z0-9_\-]*)"#,
        r#"["']?[ \t]*(?:=>|:=|[:=])[ \t]*(?:("[^"\n]{4,}"|'[^'\n]{4,}')|([^\s"',;)}\]]{6,}))"#,
    ));
    for c in re.captures_iter(text) {
        let key = c.get(1).unwrap();
        if char_before(text, key.start()).is_some_and(|ch| ch.is_alphanumeric()) {
            continue;
        }
        // "token_type", "password_file", "secret_name": about a secret, not one.
        const ABOUT: &[&str] = &["type", "name", "id", "url", "uri", "file", "path", "dir", "expiry", "expires", "expiration", "ttl", "length", "count", "endpoint", "header", "field", "format", "hint", "policy", "prefix", "version", "enabled", "required"];
        let key_lower = key.as_str().to_ascii_lowercase();
        if ABOUT.iter().any(|w| key_lower.ends_with(&format!("_{w}")) || key_lower.ends_with(&format!("-{w}"))) {
            continue;
        }
        if let Some(q) = c.get(2) {
            // Inside the quotes.
            let (start, end) = (q.start() + 1, q.end() - 1);
            let value = &text[start..end];
            if !placeholder(value) && !value.contains(' ') || (value.contains(' ') && value.len() >= 12 && !placeholder(value)) {
                push(out, start, end, Kind::Secret, 30);
            }
        } else if let Some(v) = c.get(3) {
            // In a URL query, the value ends at the next parameter.
            let in_query = matches!(char_before(text, key.start()), Some('?' | '&'));
            let value = if in_query { v.as_str().split('&').next().unwrap_or("") } else { v.as_str() };
            if value.len() < 6 {
                continue;
            }
            if placeholder(value) {
                continue;
            }
            let env_style = key.as_str().chars().all(|ch| ch.is_ascii_uppercase() || ch.is_ascii_digit() || ch == '_');
            let has_digit = value.bytes().any(|b| b.is_ascii_digit());
            // Unquoted, it could be code: `token = response.token`. Take it
            // when it sits in an ENV_STYLE assignment or doesn't read as an
            // identifier.
            let plain_word = identifier_path(value);
            // "Summer3395" and "fb7f387c…" read as identifiers but carry
            // digits no variable name would; "ZhzIeQFvQkThRGbqjQ" has the
            // capitals of something generated, not of camelCase.
            let capitals = value.chars().skip(1).filter(|ch| ch.is_uppercase()).count();
            let single = !value.contains('.') && !value.contains('_');
            let generated = single && (has_digit || (value.len() >= 12 && capitals >= 4 && value.chars().any(|ch| ch.is_lowercase())));
            if env_style || !plain_word && (has_digit || value.len() >= 10) || plain_word && generated {
                push(out, v.start(), v.start() + value.len(), Kind::Secret, 30);
            }
        }
    }
}

/// Secrets given on a command line or stated in a sentence.
fn spoken_and_flagged_secrets(text: &str, out: &mut Vec<Span>) {
    // --password hunter2, --token=abc, --api-key abc
    let flag = re!(r"(?i)--(?:password|passwd|pass|token|secret|api[_\-]?key|access[_\-]?key|auth[_\-]?token)[= ]([^\s\-][^\s]{3,})");
    // curl -u user:pass, sshpass -p pass
    let short = re!(r"(?:\bcurl\b[^\n|;]*?\s(?:-u|--user)\s+|\bsshpass\s+-p\s*|\bmysql(?:dump|admin)?\b[^\n|;]*?\s-p)([^\s]{4,})");
    // "the password is hunter2", "passcode: 4471 9902"
    // In a sentence there is no syntax to lean on, so the value itself has to
    // look like a password: a digit or symbol in it, or scattered capitals.
    let said = re!(r"(?i)\b(?:password|passcode|passphrase|pass|pwd|pin)(?:\s+(?:is|was|will be)\s*:?|\s*[:=])\s+([^\s]{4,})");
    for (i, re) in [flag, short, said].into_iter().enumerate() {
        for c in re.captures_iter(text) {
            let m = c.get(1).unwrap();
            if i == 2 {
                let v = m.as_str().trim_end_matches(['.', ',', ';', ')']);
                let capitals = v.chars().skip(1).filter(|ch| ch.is_uppercase()).count();
                if !v.chars().any(|ch| ch.is_ascii_digit() || "!@#$%^&*+=?~".contains(ch)) && capitals < 2 {
                    continue;
                }
            }
            let value = m.as_str().trim_end_matches(['.', ',', ';', ')', '"', '\'']);
            let value = value.trim_start_matches(['"', '\'']);
            let start = m.start() + (m.as_str().len() - m.as_str().trim_start_matches(['"', '\'']).len());
            if value.len() >= 4 && !placeholder(value) {
                push(out, start, start + value.len(), Kind::Secret, 30);
            }
        }
    }
}

/// A password mentioned in a sentence, some words after the word itself:
/// "log in with the password h4yW2I4iydWh", "your passcode for the portal:
/// yZqd7gHy". With no syntax to go on, the token has to look generated:
/// at least three of lowercase, uppercase, digits and symbols.
fn passwords_in_passing(text: &str, out: &mut Vec<Span>) {
    let cue = re!(r"(?i)\b(?:passwords?|passcodes?|passphrases?|pwd|credentials|log ?in)\b");
    let token = re!(r"[A-Za-z0-9!@#$%^&*_+=?~\-]{8,40}");
    for c in cue.find_iter(text) {
        // To the end of the sentence or line, within reach of the cue.
        let rest = &text[c.end()..];
        let reach = rest.char_indices().find(|(i, ch)| *ch == '\n' || *i >= 90).map(|(i, _)| i).unwrap_or(rest.len());
        let window = &rest[..reach];
        for t in token.find_iter(window) {
            let (start, end) = (c.end() + t.start(), c.end() + t.end());
            if !stands_alone(text, start, end) {
                continue;
            }
            let v = t.as_str();
            let classes = [v.chars().any(|ch| ch.is_ascii_lowercase()), v.chars().any(|ch| ch.is_ascii_uppercase()), v.chars().any(|ch| ch.is_ascii_digit()), v.chars().any(|ch| !ch.is_ascii_alphanumeric())];
            let inner_capitals = v.chars().skip(1).filter(|ch| ch.is_ascii_uppercase()).count();
            // "Password123" style is one capital up front; generated ones scatter them.
            let generated = classes.iter().filter(|x| **x).count() >= 3 && (inner_capitals >= 1 || classes[3]);
            if generated && !placeholder(v) {
                push(out, start, end, Kind::Secret, 25);
                break;
            }
        }
    }
}

/// How readily to redact.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Level {
    /// What can be recognized for what it is.
    Standard,
    /// Also anything that merely looks sensitive: every long number, and
    /// every token that looks generated. Hides more, including order
    /// numbers, hashes and IDs that were harmless.
    Cautious,
}

/// Long numbers and generated-looking tokens, whatever they are.
fn anything_suspicious(text: &str, out: &mut Vec<Span>) {
    let number = re!(r"\d(?:[ .\-]?\d){8,22}");
    for m in number.find_iter(text) {
        if stands_alone(text, m.start(), m.end()) && (9..=19).contains(&digits_of(m.as_str()).len()) {
            push(out, m.start(), m.end(), Kind::Number, 10);
        }
    }
    let token = re!(r"[A-Za-z0-9_\-]{10,64}");
    for m in token.find_iter(text) {
        if !stands_alone(text, m.start(), m.end()) {
            continue;
        }
        let v = m.as_str();
        let (lower, upper, digit) = (v.chars().any(|c| c.is_ascii_lowercase()), v.chars().any(|c| c.is_ascii_uppercase()), v.chars().any(|c| c.is_ascii_digit()));
        let inner_capitals = v.chars().skip(1).filter(|c| c.is_ascii_uppercase()).count();
        let hexish = v.len() >= 24 && digit && v.chars().all(|c| c.is_ascii_hexdigit());
        if (lower && upper && digit && inner_capitals >= 2) || hexish {
            push(out, m.start(), m.end(), Kind::Secret, 10);
        }
    }
}

/// Words that follow "Dear" or "Customer:" without being anyone's name.
const NOT_NAMES: &[&str] = &[
    "customer", "customers", "sir", "madam", "team", "all", "everyone", "support", "admin", "administrator", "user", "users", "valued", "colleague", "colleagues",
    "friend", "friends", "member", "members", "client", "student", "students", "parent", "parents", "staff", "none", "unknown", "anonymous", "n/a", "tbd", "hiring",
    "the", "you", "there", "folks", "guys", "world", "service", "services", "sales", "billing", "engineering", "marketing", "operations",
];

/// Names that the text itself points at: after a greeting ("Dear Omer,"),
/// a title ("Mrs. Franey"), a field label ("Customer: Jane Doe") or a
/// sign-off ("Thanks,\nJane Doe"). Needs no language model, so it works on
/// every system; it only knows these few situations.
pub fn pointed_out_names(text: &str) -> Vec<Span> {
    // One to three capitalized words.
    const NAME: &str = r"(\p{Lu}[\p{L}'’\-]+(?:[ \t]\p{Lu}[\p{L}'’\-]+){0,2})";
    const TITLE: &str = r"(?:(?:Mr|Mrs|Ms|Miss|Mx|Dr|Prof)\.?[ \t]+)";
    static PATTERNS: OnceLock<Vec<Regex>> = OnceLock::new();
    let patterns = PATTERNS.get_or_init(|| {
        [
            format!(r"\b(?:Dear|Hi|Hello|Hey|Hola|Bonjour|Hallo)[, \t]+{TITLE}?{NAME}"),
            format!(r"\b{TITLE}{NAME}"),
            format!(r"(?m)\b(?:[Nn]ame|[Ff]ull [Nn]ame|[Cc]ustomer|[Pp]atient|[Ee]mployee|[Cc]ontact|[Dd]efendant|[Pp]laintiff|[Aa]uthor|[Aa]pplicant|[Cc]ardholder|[Aa]ccount [Hh]older|[Aa]ttn|[Ss]igned|[Rr]ecipient|[Ss]ender)[ \t]*[:=][ \t]*{TITLE}?{NAME}"),
            format!(r"(?m)^(?:Thanks|Thank you|Regards|Best|Best regards|Kind regards|Warm regards|Cheers|Sincerely|Yours|Yours sincerely)[,!]?[ \t]*\r?\n{NAME}[ \t]*$"),
        ]
        .iter()
        .map(|p| Regex::new(p).expect("valid pattern"))
        .collect()
    });
    let mut out = Vec::new();
    for re in patterns {
        for c in re.captures_iter(text) {
            let m = c.get(1).unwrap();
            let first = m.as_str().split([' ', '\t']).next().unwrap_or("").to_lowercase();
            if NOT_NAMES.contains(&first.as_str()) || char_after(text, m.end()).is_some_and(word_char) {
                continue;
            }
            out.push(Span::tagged(m.start(), m.end(), Kind::Name));
        }
    }
    // "Hi, Mrs. Franey" satisfies two of the patterns; keep one finding.
    merge(Vec::new(), out)
}

/// Add findings from another source to those of `detect`. Where the two
/// overlap, what the patterns found stays ("jane.doe@example.com" is an
/// e-mail address, not a name with something after it).
pub fn merge(mut found: Vec<Span>, extra: Vec<Span>) -> Vec<Span> {
    for span in extra {
        if span.start < span.end && found.iter().all(|k| span.end <= k.start || span.start >= k.end) {
            found.push(span);
        }
    }
    found.sort_by_key(|s| s.start);
    found
}

/// Everything found in `text` at the standard level.
pub fn detect(text: &str) -> Vec<Span> {
    detect_at(text, Level::Standard)
}

/// Everything found in `text`, without overlaps, in order.
pub fn detect_at(text: &str, level: Level) -> Vec<Span> {
    let mut found = Vec::new();
    if level == Level::Cautious {
        anything_suspicious(text, &mut found);
    }
    known_tokens(text, &mut found);
    url_credentials(text, &mut found);
    assigned_secrets(text, &mut found);
    spoken_and_flagged_secrets(text, &mut found);
    passwords_in_passing(text, &mut found);
    emails(text, &mut found);
    cards(text, &mut found);
    ibans(text, &mut found);
    ssns(text, &mut found);
    phones(text, &mut found);
    ips(text, &mut found);
    macs(text, &mut found);

    // Where findings overlap, keep the surer one; between equals, the longer.
    found.sort_by(|a, b| b.rank.cmp(&a.rank).then((b.end - b.start).cmp(&(a.end - a.start))).then(a.start.cmp(&b.start)));
    let mut kept: Vec<Span> = Vec::new();
    for span in found {
        if kept.iter().all(|k| span.end <= k.start || span.start >= k.end) {
            kept.push(span);
        }
    }
    kept.sort_by_key(|s| s.start);
    kept
}

#[cfg(test)]
mod tests {
    use super::*;

    fn found(text: &str) -> Vec<(Kind, &str)> {
        detect(text).iter().map(|s| (s.kind, s.text(text))).collect::<Vec<_>>()
    }

    fn nothing(text: &str) {
        assert!(found(text).is_empty(), "{text:?} -> {:?}", found(text));
    }

    #[test]
    fn checksums() {
        assert!(luhn(&digits_of("4242 4242 4242 4242")));
        assert!(!luhn(&digits_of("4242 4242 4242 4241")));
        assert!(iban_valid("GB82WEST12345698765432"));
        assert!(iban_valid("DE89370400440532013000"));
        assert!(!iban_valid("GB82WEST12345698765433"));
    }

    #[test]
    fn emails_and_their_lookalikes() {
        assert_eq!(found("Write to jane.doe+work@example.co.uk."), vec![(Kind::Email, "jane.doe+work@example.co.uk")]);
        assert_eq!(found("écris à zoë.müller@exämple.de !"), vec![(Kind::Email, "zoë.müller@exämple.de")]);
        nothing("background: url(icon@2x.png)");
        nothing("git clone git@github.com:acme/widgets.git");
        nothing("npm install @scope/package and @Override");
    }

    #[test]
    fn cards_need_a_valid_checksum_and_prefix() {
        assert_eq!(found("Card: 4242 4242 4242 4242 exp 04/27"), vec![(Kind::Card, "4242 4242 4242 4242")]);
        assert_eq!(found("amex 378282246310005"), vec![(Kind::Card, "378282246310005")]);
        nothing("Tracking 1234 5678 9012 3456");
        assert_eq!(found("the credit card number 6381973478101820 was used"), vec![(Kind::Card, "6381973478101820")]);
        nothing("Order 4242424242424241 shipped");
    }

    #[test]
    fn ssns() {
        assert_eq!(found("SSN 536-90-4399"), vec![(Kind::Ssn, "536-90-4399")]);
        assert_eq!(found("social security number: 536 90 4399"), vec![(Kind::Ssn, "536 90 4399")]);
        nothing("part no. 000-12-3456 and 666-12-3456 and 900-12-3456");
        nothing("ISBN 978-0-306-40615-7");
        assert_eq!(found("provide your SSN132-65-3444 for identification"), vec![(Kind::Ssn, "132-65-3444")]);
        assert_eq!(found("patient with SSN 756.2808.9893 on file"), vec![(Kind::Ssn, "756.2808.9893")]);
    }

    #[test]
    fn phones() {
        assert_eq!(found("Call (415) 555-2671 today"), vec![(Kind::Phone, "(415) 555-2671")]);
        assert_eq!(found("+44 20 7946 0958"), vec![(Kind::Phone, "+44 20 7946 0958")]);
        assert_eq!(found("cell: 415.555.2671"), vec![(Kind::Phone, "415.555.2671")]);
        assert_eq!(found("Tel 020 7946 0958"), vec![(Kind::Phone, "020 7946 0958")]);
        nothing("Released 2024-01-15 at 10:30:00, build 1.2.3");
        nothing("Order #1234567890 total 123.45");
        nothing("id 20240115-103000-4567");
    }

    #[test]
    fn ips_and_versions() {
        assert_eq!(found("from 203.0.113.42 port 22"), vec![(Kind::Ip, "203.0.113.42")]);
        assert_eq!(found("addr fe80::1ff:fe23:4567:890a"), vec![(Kind::Ip, "fe80::1ff:fe23:4567:890a")]);
        nothing("listening on 127.0.0.1 and 0.0.0.0, mask 255.255.255.0");
        nothing("Chrome version 120.0.6099.129 and v10.0.19041.1");
        nothing("use std::fmt::Display; ab::cd");
        nothing("at 12:30:45");
        nothing("see Section 3.1.8.3 of the spec");
        assert_eq!(found("call the facilitator over 152.58.179.27 now"), vec![(Kind::Ip, "152.58.179.27")]);
        assert_eq!(found("Gi1/0/4 0011.2a33.44ff DYNAMIC"), vec![(Kind::Mac, "0011.2a33.44ff")]);
    }

    #[test]
    fn secrets_by_shape() {
        let cases = [
            concat!("AK", "IAIOSFODNN7EXAMPLE"),
            concat!("gh", "p_16C7e42F292c6912E7710c838347Ae178B4a"),
            concat!("xox", "b-123456789012-1234567890123-AbCdEfGhIjKlMnOpQrStUvWx"),
            concat!("sk_", "live_4eC39HqLyjWDarjtT1zdp7dc"),
            concat!("ey", "JhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"),
        ];
        for secret in cases {
            let text = format!("key {secret} ok");
            assert_eq!(found(&text), vec![(Kind::Secret, secret)], "{secret}");
        }
        let key = "-----BEGIN RSA PRIVATE KEY-----\nMIIEow\nabc\n-----END RSA PRIVATE KEY-----";
        let text = format!("here:\n{key}\nbye");
        assert_eq!(found(&text), vec![(Kind::Secret, key)]);
        assert_eq!(found("Authorization: Bearer abcdef0123456789abcdef"), vec![(Kind::Secret, "abcdef0123456789abcdef")]);
    }

    #[test]
    fn assigned_secrets_but_not_code() {
        assert_eq!(found("DB_PASSWORD=hunter2hunter"), vec![(Kind::Secret, "hunter2hunter")]);
        assert_eq!(found(r#""client_secret": "s3cr3t-Value_99""#), vec![(Kind::Secret, "s3cr3t-Value_99")]);
        assert_eq!(found("password: Tr0ub4dor&3"), vec![(Kind::Secret, "Tr0ub4dor&3")]);
        nothing("const token = response.data.token;");
        nothing("password: string;");
        nothing("api_key = os.environ['API_KEY']");
        nothing("API_KEY=${API_KEY}");
        nothing("token = getToken()");
        nothing("PASSWORD=<your password here>");
        nothing("https://example.com/auth?token_type=bearer&page=13");
        nothing("const apiToken = someFunctionName;");
        nothing("api_key = settings.API_KEY");
        assert_eq!(found("https://example.com/cb?token=abc123def456&page=2"), vec![(Kind::Secret, "abc123def456")]);
        assert_eq!(found("admin_token: Summer3395"), vec![(Kind::Secret, "Summer3395")]);
        assert_eq!(found("Password: ZhzIeQFvQkThRGbqjQ"), vec![(Kind::Secret, "ZhzIeQFvQkThRGbqjQ")]);
    }

    #[test]
    fn secrets_on_command_lines_and_in_sentences() {
        assert_eq!(found("./deploy --password hunter2! --env prod"), vec![(Kind::Secret, "hunter2!")]);
        assert_eq!(found("curl -u admin:s3cretPw https://api.example.com"), vec![(Kind::Secret, "admin:s3cretPw")]);
        assert_eq!(found("the wifi password is BlueHeron42."), vec![(Kind::Secret, "BlueHeron42")]);
        nothing("the password is required");
        nothing("the pin is stuck and the pass was Closed");
        assert_eq!(found("access them using the password h4yW2I4iydWh and send them over"), vec![(Kind::Secret, "h4yW2I4iydWh")]);
        assert_eq!(found("Your password for the portal: yZqd7gHyZq91"), vec![(Kind::Secret, "yZqd7gHyZq91")]);
        nothing("Forgot your password? Reset it from Settings using iPhone or MacBook.");
        nothing("Password requirements: at least 8 characters, e.g. see getElementById docs");
        assert_eq!(found("temp pass: Tr0ub4dor09! — change it"), vec![(Kind::Secret, "Tr0ub4dor09!")]);
        assert_eq!(found("mysql -u root -pUxPDd6kFXQoMU app"), vec![(Kind::Secret, "UxPDd6kFXQoMU")]);
        nothing("run with --password-file /etc/pw");
    }

    #[test]
    fn url_credentials() {
        assert_eq!(found("postgres://admin:p4ssw0rd@db.internal:5432/app"), vec![(Kind::Credentials, "admin:p4ssw0rd")]);
        nothing("https://example.com/path?a=b");
    }

    #[test]
    fn overlapping_findings_keep_the_surer_one() {
        // The JWT wins over "token=" taking the same value.
        let jwt = concat!("ey", "JhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c");
        let text = format!("token={jwt}");
        assert_eq!(found(&text), vec![(Kind::Secret, jwt)]);
        // A card number is not also a phone number.
        assert_eq!(found("call about 4242-4242-4242-4242").len(), 1);
    }

    #[test]
    fn the_cautious_level_takes_what_merely_looks_sensitive() {
        let text = "never share your 2113610009277549 or E5xN8G2xWM6D online; build a1b2c3 is fine";
        assert!(found(text).is_empty());
        let cautious: Vec<_> = detect_at(text, Level::Cautious).iter().map(|s| (s.kind, s.text(text))).collect();
        assert_eq!(cautious, vec![(Kind::Number, "2113610009277549"), (Kind::Secret, "E5xN8G2xWM6D")]);
        // What is recognized keeps its own label.
        let text = "card 4242 4242 4242 4242";
        assert_eq!(detect_at(text, Level::Cautious)[0].kind, Kind::Card);
    }

    #[test]
    fn names_the_text_points_at() {
        let names = |text: &str| pointed_out_names(text).iter().map(|s| s.text(text).to_string()).collect::<Vec<_>>();
        assert_eq!(names("Dear Omer, as per our records"), vec!["Omer"]);
        assert_eq!(names("Hi, Mrs. Franey. We would appreciate"), vec!["Franey"]);
        assert_eq!(names("Your surgeon will be Mr. Ellis Thompson."), vec!["Ellis Thompson"]);
        assert_eq!(names("Ticket #4411\nCustomer: Jane Doe\nEmail: x"), vec!["Jane Doe"]);
        assert_eq!(names("see you then.\n\nThanks,\nZoë Müller\nHead of Ops"), vec!["Zoë Müller"]);
        assert!(names("Dear Customer, your order shipped. Hello World! Dear all,").is_empty());
        assert!(names("name: string; customer: null; Thanks,\nthe team").is_empty());
    }

    #[test]
    fn tagged_findings_give_way_to_patterns() {
        let text = "Jane Doe <jane.doe@example.com>";
        let email = text.find("jane.doe@").unwrap();
        let merged = merge(detect(text), vec![Span::tagged(0, 8, Kind::Name), Span::tagged(email, email + 4, Kind::Name)]);
        let got: Vec<_> = merged.iter().map(|s| (s.kind, s.text(text))).collect();
        assert_eq!(got, vec![(Kind::Name, "Jane Doe"), (Kind::Email, "jane.doe@example.com")]);
    }

    #[test]
    fn offsets_survive_non_ascii_text() {
        let text = "Zoë — écris à zoe@exemple.fr, tél. +33 6 12 34 56 78 ✓";
        assert_eq!(found(text), vec![(Kind::Email, "zoe@exemple.fr"), (Kind::Phone, "+33 6 12 34 56 78")]);
    }
}
