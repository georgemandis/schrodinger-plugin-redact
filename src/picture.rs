//! Redacting a picture of text: a screenshot, a photo of a letter.
//!
//! The text is read word by word (each word comes with a box), detection
//! runs on the text as usual, and every word a finding touches is covered
//! with a black bar. Reading the text is the operating system's work, by
//! way of loupe, so this is macOS only.
//!
//! Two things make it less sure than redacting text. The reading can be
//! wrong (an "l" for a "1" breaks a card number's checksum), and it can
//! split one thing into two words. Bars are therefore drawn generously:
//! whole words, never parts of them.

use crate::detect::Span;

#[derive(Debug, Clone, PartialEq)]
pub struct Word {
    pub text: String,
    /// Box as fractions of the picture's width and height, from the top left.
    pub x: f64,
    pub y: f64,
    pub width: f64,
    pub height: f64,
    pub line: u32,
}

/// The words laid out as text, remembering where each one landed.
pub struct Layout {
    pub text: String,
    /// Byte range of each word in `text`, in the order of the words.
    pub ranges: Vec<(usize, usize)>,
}

/// Join words with spaces and lines with line breaks. A space the reader
/// put next to an "@" is taken out again: it reads "jane.doe@ example.com"
/// often enough to matter, and nothing else is written that way.
pub fn layout(words: &[Word]) -> Layout {
    let mut text = String::new();
    let mut ranges = Vec::with_capacity(words.len());
    for (i, word) in words.iter().enumerate() {
        if i > 0 {
            let previous = &words[i - 1];
            if previous.line != word.line {
                text.push('\n');
            } else if !(previous.text.ends_with('@') || word.text.starts_with('@')) {
                text.push(' ');
            }
        }
        let start = text.len();
        text.push_str(&word.text);
        ranges.push((start, text.len()));
    }
    Layout { text, ranges }
}

/// A rectangle to black out, in pixels.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Bar {
    pub x: u32,
    pub y: u32,
    pub width: u32,
    pub height: u32,
}

/// The bars that cover `spans`: every word a span touches, with words that
/// sit side by side on a line joined into one bar.
pub fn bars(words: &[Word], layout: &Layout, spans: &[Span], width: u32, height: u32) -> Vec<Bar> {
    let (w, h) = (width as f64, height as f64);
    let mut out: Vec<(u32, f64, f64, f64, f64)> = Vec::new(); // line, x0, y0, x1, y1 in pixels
    for span in spans {
        let mut current: Option<(u32, f64, f64, f64, f64)> = None;
        for (word, (start, end)) in words.iter().zip(&layout.ranges) {
            if *start >= span.end || *end <= span.start {
                continue;
            }
            // A little larger than the word: the reader's boxes hug the
            // letters, and the tail of a "y" should not stick out.
            let pad_x = word.height * h * 0.18;
            let pad_y = word.height * h * 0.06;
            let (x0, y0, x1, y1) = (word.x * w - pad_x, word.y * h - pad_y, (word.x + word.width) * w + pad_x, (word.y + word.height) * h + pad_y);
            current = match current {
                Some((line, cx0, cy0, cx1, cy1)) if line == word.line => Some((line, cx0.min(x0), cy0.min(y0), cx1.max(x1), cy1.max(y1))),
                Some(done) => {
                    out.push(done);
                    Some((word.line, x0, y0, x1, y1))
                }
                None => Some((word.line, x0, y0, x1, y1)),
            };
        }
        out.extend(current);
    }
    out.into_iter()
        .filter_map(|(_, x0, y0, x1, y1)| {
            let (x0, y0) = (x0.max(0.0).floor(), y0.max(0.0).floor());
            let (x1, y1) = (x1.min(w).ceil(), y1.min(h).ceil());
            (x1 > x0 && y1 > y0).then(|| Bar { x: x0 as u32, y: y0 as u32, width: (x1 - x0) as u32, height: (y1 - y0) as u32 })
        })
        .collect()
}

/// How much of the picture is dark, from 0 to 1 (sampled, for speed).
pub fn dark_share(rgba: &[u8]) -> f64 {
    let pixels = rgba.len() / 4;
    if pixels == 0 {
        return 0.0;
    }
    let step = (pixels / 200_000).max(1);
    let (mut dark, mut seen) = (0usize, 0usize);
    for p in rgba.chunks_exact(4).step_by(step) {
        let luma = (p[0] as u32 * 299 + p[1] as u32 * 587 + p[2] as u32 * 114) / 1000;
        dark += (luma < 70) as usize;
        seen += 1;
    }
    dark as f64 / seen as f64
}

/// Paint the bars onto RGBA pixels (`width * height * 4` bytes), opaque black.
pub fn paint(rgba: &mut [u8], width: u32, height: u32, bars: &[Bar]) {
    for bar in bars {
        for y in bar.y..(bar.y + bar.height).min(height) {
            let row = (y as usize) * (width as usize) * 4;
            for x in bar.x..(bar.x + bar.width).min(width) {
                let i = row + (x as usize) * 4;
                rgba[i..i + 4].copy_from_slice(&[0, 0, 0, 255]);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detect::{detect, Kind};

    fn word(text: &str, line: u32, x: f64) -> Word {
        Word { text: text.to_string(), x, y: 0.1 + line as f64 * 0.2, width: 0.1, height: 0.1, line }
    }

    #[test]
    fn lays_words_out_as_lines_and_mends_split_addresses() {
        let words = vec![word("Mail", 0, 0.0), word("jane.doe@", 0, 0.2), word("example.com", 0, 0.4), word("now", 0, 0.6), word("Thanks", 1, 0.0)];
        let l = layout(&words);
        assert_eq!(l.text, "Mail jane.doe@example.com now\nThanks");
        assert_eq!(&l.text[l.ranges[2].0..l.ranges[2].1], "example.com");
        let found = detect(&l.text);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].kind, Kind::Email);
    }

    #[test]
    fn one_bar_per_run_of_words_on_a_line() {
        // A card number read as four words, and an address split in two.
        let words = vec![
            word("card", 0, 0.0),
            word("4242", 0, 0.15),
            word("4242", 0, 0.30),
            word("4242", 0, 0.45),
            word("4242", 0, 0.60),
            word("ok", 0, 0.80),
            word("jane.doe@", 1, 0.0),
            word("example.com", 1, 0.15),
        ];
        let l = layout(&words);
        let found = detect(&l.text);
        assert_eq!(found.iter().map(|s| s.kind).collect::<Vec<_>>(), vec![Kind::Card, Kind::Email]);
        let b = bars(&words, &l, &found, 1000, 500);
        assert_eq!(b.len(), 2, "{b:?}");
        // The card bar spans the four number words and leaves "card" and "ok" alone.
        assert!(b[0].x > 100 && b[0].x < 150, "{:?}", b[0]);
        assert!(b[0].x + b[0].width > 700 && b[0].x + b[0].width < 800, "{:?}", b[0]);
        assert!(b[1].y > b[0].y);
    }

    #[test]
    fn a_finding_across_two_lines_gets_a_bar_on_each() {
        let words = vec![word("-----BEGIN", 0, 0.0), word("PRIVATE", 0, 0.2), word("KEY-----", 0, 0.4), word("MIIEow", 1, 0.0), word("-----END", 2, 0.0), word("PRIVATE", 2, 0.2), word("KEY-----", 2, 0.4)];
        let l = layout(&words);
        let b = bars(&words, &l, &detect(&l.text), 1000, 1000);
        assert_eq!(b.len(), 3);
    }

    #[test]
    fn measures_how_dark_a_picture_is() {
        let mut px = vec![255u8; 100 * 100 * 4];
        assert_eq!(dark_share(&px), 0.0);
        for p in px.chunks_exact_mut(4).take(2500) {
            p[..3].copy_from_slice(&[30, 30, 30]);
        }
        assert!((dark_share(&px) - 0.25).abs() < 0.01);
        assert_eq!(dark_share(&[]), 0.0);
    }

    #[test]
    fn bars_stay_inside_the_picture_and_paint_black() {
        let words = vec![word("jane@example.com", 0, 0.95)];
        let l = layout(&words);
        let b = bars(&words, &l, &detect(&l.text), 100, 100);
        assert_eq!(b.len(), 1);
        assert!(b[0].x + b[0].width <= 100);
        let mut px = vec![255u8; 100 * 100 * 4];
        paint(&mut px, 100, 100, &b);
        let at = |x: u32, y: u32| px[((y * 100 + x) * 4) as usize];
        assert_eq!(at(97, 15), 0);
        assert_eq!(at(10, 15), 255);
        assert_eq!(at(97, 80), 255);
    }
}
