//! Measure the detectors against eval/corpus.jsonl.gz.
//!
//!   cargo test --test eval -- --nocapture
//!
//! A labeled span counts as redacted only when every byte of it is covered.
//! Anything less is a leak: `partial` if some of it was covered, `missed`
//! if none was. A finding that touches no labeled span is a false alarm.
//!
//! The test fails if results fall below the floors at the bottom, so a
//! change to the detectors that loses ground is caught.

use schrodinger_plugin_redact::detect::{detect_at, merge, Kind, Level, Span};
use schrodinger_plugin_redact::names;
use serde::Deserialize;
use std::collections::BTreeMap;

#[derive(Deserialize)]
struct Gold {
    start: usize,
    end: usize,
    kind: String,
    form: String,
}

#[derive(Deserialize)]
struct Clip {
    id: usize,
    text: String,
    spans: Vec<Gold>,
}

#[derive(Default, Clone, Copy)]
struct Tally {
    total: usize,
    redacted: usize,
    partial: usize,
}

impl Tally {
    fn recall(&self) -> f64 {
        if self.total == 0 {
            1.0
        } else {
            self.redacted as f64 / self.total as f64
        }
    }
}

/// A corpus file, gzipped or plain.
fn read_corpus(path: &str) -> String {
    let bytes = std::fs::read(path).unwrap_or_else(|e| panic!("{path}: {e}"));
    if path.ends_with(".gz") {
        use std::io::Read;
        let mut text = String::new();
        flate2::read::GzDecoder::new(&bytes[..]).read_to_string(&mut text).unwrap_or_else(|e| panic!("{path}: {e}"));
        text
    } else {
        String::from_utf8(bytes).unwrap_or_else(|e| panic!("{path}: {e}"))
    }
}

/// Run the names helper over every clip in one go (`--lines` mode).
fn tag_all(helper: &str, clips: &[Clip]) -> Vec<Vec<Span>> {
    use std::io::Write;
    let mut child = std::process::Command::new(helper)
        .arg("--lines")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap_or_else(|e| panic!("{helper}: {e}"));
    let mut stdin = child.stdin.take().unwrap();
    let input: String = clips.iter().map(|c| serde_json::to_string(&c.text).unwrap() + "\n").collect();
    let writer = std::thread::spawn(move || stdin.write_all(input.as_bytes()));
    let out = child.wait_with_output().unwrap();
    writer.join().unwrap().unwrap();
    let lines: Vec<&[u8]> = out.stdout.split(|b| *b == b'\n').filter(|l| !l.is_empty()).collect();
    assert_eq!(lines.len(), clips.len(), "one reply per clip");
    // Indexed by position; ids are positions in both corpora.
    clips.iter().zip(lines).map(|(c, l)| names::parse(l, &c.text, false)).collect()
}

#[test]
fn corpus() {
    // EVAL_CORPUS=eval/external.jsonl measures another set (no floors apply).
    let other = std::env::var("EVAL_CORPUS").ok();
    let path = other.clone().unwrap_or_else(|| concat!(env!("CARGO_MANIFEST_DIR"), "/eval/corpus.jsonl.gz").to_string());
    let clips: Vec<Clip> = read_corpus(&path).lines().map(|l| serde_json::from_str(l).unwrap()).collect();
    let verbose = std::env::var("EVAL_VERBOSE").is_ok();
    // EVAL_LEVEL=cautious measures the cautious level (no floors apply).
    let cautious = std::env::var("EVAL_LEVEL").map(|l| l == "cautious").unwrap_or(false);
    let level = if cautious { Level::Cautious } else { Level::Standard };
    // EVAL_NAMES=/path/to/schrodinger-names also runs the macOS name tagger
    // and scores NAME. Without it, labeled names are set aside like OTHER.
    // EVAL_NAMES=patterns scores only the names the text points at, which is
    // all that systems other than macOS get.
    let tagged = std::env::var("EVAL_NAMES").ok().map(|helper| {
        let from_tagger = if helper == "patterns" { clips.iter().map(|_| Vec::new()).collect() } else { tag_all(&helper, &clips) };
        clips.iter().zip(from_tagger).map(|(c, t)| merge(t, schrodinger_plugin_redact::detect::pointed_out_names(&c.text))).collect::<Vec<_>>()
    });
    let scored = |kind: &str| kind != "OTHER" && (kind != "NAME" || tagged.is_some());

    let mut by_kind: BTreeMap<String, Tally> = BTreeMap::new();
    let mut by_form: BTreeMap<(String, String), Tally> = BTreeMap::new();
    let mut found_by_kind: BTreeMap<Kind, (usize, usize)> = BTreeMap::new(); // (findings, false alarms)
    let (mut clean_clips, mut clean_flagged) = (0, 0);

    for clip in &clips {
        let mut found = detect_at(&clip.text, level);
        if let Some(tagged) = &tagged {
            found = merge(found, tagged[clip.id].clone());
        }
        // OTHER marks things the detectors do not attempt (names, addresses).
        // They are not scored, but a finding on one is not a false alarm.
        for g in clip.spans.iter().filter(|g| scored(&g.kind)) {
            let covered: usize = found.iter().map(|f| f.end.min(g.end).saturating_sub(f.start.max(g.start))).sum();
            let full = covered >= g.end - g.start;
            for tally in [by_kind.entry(g.kind.clone()).or_default(), by_form.entry((g.kind.clone(), g.form.clone())).or_default()] {
                tally.total += 1;
                tally.redacted += full as usize;
                tally.partial += (!full && covered > 0) as usize;
            }
            if verbose && !full {
                println!("LEAK  #{} {} ({}): {:?}\n      in {:?}", clip.id, g.kind, g.form, &clip.text[g.start..g.end], clip.text);
            }
        }
        for f in &found {
            let hit = clip.spans.iter().any(|g| f.start < g.end && g.start < f.end);
            let e = found_by_kind.entry(f.kind).or_default();
            e.0 += 1;
            e.1 += (!hit) as usize;
            if verbose && !hit {
                println!("FALSE #{} {}: {:?}\n      in {:?}", clip.id, f.kind.label(), f.text(&clip.text), clip.text);
            }
        }
        if clip.spans.is_empty() {
            // (in a set with OTHER labels, only clips with no labels at all)
            clean_clips += 1;
            clean_flagged += (!found.is_empty()) as usize;
        }
    }

    println!("\n{} level: {} clips, {} labeled spans\n", if cautious { "cautious" } else { "standard" }, clips.len(), by_kind.values().map(|t| t.total).sum::<usize>());
    println!("{:<12} {:>6} {:>9} {:>8} {:>7} {:>8} {:>9} {:>12}", "kind", "spans", "redacted", "partial", "missed", "recall", "findings", "false alarms");
    let mut all = Tally::default();
    let (mut all_found, mut all_false) = (0, 0);
    for (kind, t) in &by_kind {
        let (n, fp) = Kind::from_label(kind).and_then(|k| found_by_kind.get(&k).copied()).unwrap_or((0, 0));
        println!("{:<12} {:>6} {:>9} {:>8} {:>7} {:>7.1}% {:>9} {:>12}", kind, t.total, t.redacted, t.partial, t.total - t.redacted - t.partial, t.recall() * 100.0, n, fp);
        all.total += t.total;
        all.redacted += t.redacted;
        all.partial += t.partial;
        all_found += n;
        all_false += fp;
    }
    println!("{:<12} {:>6} {:>9} {:>8} {:>7} {:>7.1}% {:>9} {:>12}", "all", all.total, all.redacted, all.partial, all.total - all.redacted - all.partial, all.recall() * 100.0, all_found, all_false);
    let precision = 1.0 - all_false as f64 / all_found.max(1) as f64;
    println!("\nprecision {:.1}%   clips with nothing to redact that were flagged: {} of {}\n", precision * 100.0, clean_flagged, clean_clips);

    println!("forms below 100%:");
    for ((kind, form), t) in &by_form {
        if t.redacted < t.total {
            println!("  {:<12} {:<24} {:>3} of {:>3} redacted", kind, form, t.redacted, t.total);
        }
    }
    println!();

    // Floors. Forms the detectors are not expected to catch are in the
    // corpus on purpose and are why these are not 100%.
    let floor = |kind: &str, min: f64| {
        let r = by_kind[kind].recall();
        assert!(r >= min, "{kind} recall {:.3} fell below {min}", r);
    };
    if std::env::var("EVAL_NO_FLOORS").is_err() && other.is_none() && !cautious && tagged.is_none() {
        floor("EMAIL", 0.90);
        floor("CARD", 0.99);
        floor("IBAN", 0.99);
        floor("CREDENTIALS", 0.99);
        floor("IP", 0.99);
        floor("SSN", 0.85);
        floor("PHONE", 0.85);
        floor("MAC", 0.80);
        floor("SECRET", 0.88);
        assert!(precision >= 0.97, "precision {precision:.3} fell below 0.97");
        assert!(clean_flagged * 50 <= clean_clips, "{clean_flagged} of {clean_clips} clean clips flagged");
    }
}
