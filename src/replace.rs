//! Writing the redacted text.

use crate::detect::Span;
use std::collections::HashMap;

#[derive(Debug, Clone, PartialEq)]
pub enum Style {
    /// `[EMAIL]`
    Label,
    /// `[EMAIL_1]`, `[EMAIL_2]`: the same value always gets the same
    /// number, so the text still says who is who.
    Numbered,
    /// `████████`, one mark per character.
    Bar(char),
}

impl Style {
    pub fn from_settings(style: &str, bar: &str) -> Style {
        if style.starts_with("Numbered") {
            Style::Numbered
        } else if style.starts_with("Bar") {
            Style::Bar(bar.chars().next().unwrap_or('█'))
        } else {
            Style::Label
        }
    }
}

/// `spans` must be in order and not overlap, as `detect` returns them.
pub fn redact(text: &str, spans: &[Span], style: &Style) -> String {
    let mut out = String::with_capacity(text.len());
    let mut numbers: HashMap<(crate::detect::Kind, &str), usize> = HashMap::new();
    let mut counts: HashMap<crate::detect::Kind, usize> = HashMap::new();
    let mut at = 0;
    for span in spans {
        out.push_str(&text[at..span.start]);
        let value = span.text(text);
        match style {
            Style::Label => {
                out.push('[');
                out.push_str(span.kind.label());
                out.push(']');
            }
            Style::Numbered => {
                let n = *numbers.entry((span.kind, value)).or_insert_with(|| {
                    let c = counts.entry(span.kind).or_insert(0);
                    *c += 1;
                    *c
                });
                out.push_str(&format!("[{}_{}]", span.kind.label(), n));
            }
            Style::Bar(mark) => {
                // Line breaks stay, so a redacted key block keeps its shape.
                out.extend(value.chars().map(|c| if c == '\n' || c == '\r' { c } else { *mark }));
            }
        }
        at = span.end;
    }
    out.push_str(&text[at..]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detect::detect;

    const TEXT: &str = "From zoë@example.com to bob@example.com, cc zoë@example.com. Call +44 20 7946 0958.";

    fn run(style: Style) -> String {
        redact(TEXT, &detect(TEXT), &style)
    }

    #[test]
    fn labels() {
        assert_eq!(run(Style::Label), "From [EMAIL] to [EMAIL], cc [EMAIL]. Call [PHONE].");
    }

    #[test]
    fn numbered_labels_are_consistent_per_value() {
        assert_eq!(run(Style::Numbered), "From [EMAIL_1] to [EMAIL_2], cc [EMAIL_1]. Call [PHONE_1].");
    }

    #[test]
    fn bars_cover_each_character() {
        assert_eq!(run(Style::Bar('█')), "From ███████████████ to ███████████████, cc ███████████████. Call ████████████████.");
        let key = "-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----";
        let barred = redact(key, &detect(key), &Style::Bar('x'));
        assert_eq!(barred.lines().count(), 3);
        assert!(barred.chars().all(|c| c == 'x' || c == '\n'));
    }

    #[test]
    fn nothing_found_leaves_the_text_alone() {
        let text = "Nothing to see in version 1.2.3.";
        assert_eq!(redact(text, &detect(text), &Style::Label), text);
    }

    #[test]
    fn reads_the_style_settings() {
        assert_eq!(Style::from_settings("Label: [EMAIL]", "█"), Style::Label);
        assert_eq!(Style::from_settings("Numbered label: [EMAIL_1]", "█"), Style::Numbered);
        assert_eq!(Style::from_settings("Bar: ████", "•"), Style::Bar('•'));
    }
}
