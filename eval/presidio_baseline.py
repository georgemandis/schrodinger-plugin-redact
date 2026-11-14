#!/usr/bin/env python3
"""Run Microsoft Presidio over a corpus and score it the way tests/eval.rs does.

    python3 -m venv eval/.venv && eval/.venv/bin/pip install presidio-analyzer spacy
    eval/.venv/bin/python -m spacy download en_core_web_sm
    eval/.venv/bin/python eval/presidio_baseline.py eval/corpus.jsonl

A development-time comparison only; the plugin does not use Presidio.
Presidio's findings of kinds this plugin does not attempt (names, places,
dates) are ignored on both sides, so the comparison is on common ground.
"""
import json, sys, collections
from presidio_analyzer import AnalyzerEngine
from presidio_analyzer.nlp_engine import NlpEngineProvider

MAP = {"EMAIL_ADDRESS": "EMAIL", "PHONE_NUMBER": "PHONE", "CREDIT_CARD": "CARD", "US_SSN": "SSN", "IBAN_CODE": "IBAN", "IP_ADDRESS": "IP", "US_ITIN": "SSN", "UK_NHS": "SSN", "US_BANK_NUMBER": "CARD", "US_DRIVER_LICENSE": None, "URL": None}
nlp = NlpEngineProvider(nlp_configuration={"nlp_engine_name": "spacy", "models": [{"lang_code": "en", "model_name": "en_core_web_sm"}]}).create_engine()
analyzer = AnalyzerEngine(nlp_engine=nlp, supported_languages=["en"])

tally = collections.defaultdict(lambda: [0, 0])  # kind -> [total, redacted]
found_n = false_n = clean = clean_flagged = 0
for line in open(sys.argv[1]):
    clip = json.loads(line)
    text = clip["text"]
    # Presidio reports character offsets; the corpus uses bytes.
    to_byte = [0]
    for ch in text:
        to_byte.append(to_byte[-1] + len(ch.encode()))
    found = [(to_byte[r.start], to_byte[r.end]) for r in analyzer.analyze(text=text, language="en") if MAP.get(r.entity_type)]
    gold = [g for g in clip["spans"] if g["kind"] != "OTHER"]
    for g in gold:
        covered = bytearray(g["end"] - g["start"])
        for s, e in found:
            for i in range(max(s, g["start"]), min(e, g["end"])):
                covered[i - g["start"]] = 1
        tally[g["kind"]][0] += 1
        tally[g["kind"]][1] += all(covered)
    for s, e in found:
        found_n += 1
        false_n += not any(s < g["end"] and g["start"] < e for g in clip["spans"])
    if not clip["spans"]:
        clean += 1
        clean_flagged += bool(found)

print(f"{'kind':<12} {'spans':>6} {'redacted':>9} {'recall':>8}")
tot = red = 0
for kind in sorted(tally):
    t, r = tally[kind]; tot += t; red += r
    print(f"{kind:<12} {t:>6} {r:>9} {100*r/t:>7.1f}%")
print(f"{'all':<12} {tot:>6} {red:>9} {100*red/tot:>7.1f}%")
print(f"precision {100*(1-false_n/max(found_n,1)):.1f}%   clean clips flagged: {clean_flagged} of {clean}")
