#!/usr/bin/env python3
"""Fetch an independent test set: English rows of ai4privacy/pii-masking-200k.

    python3 eval/fetch_external.py [rows]     ->  eval/external.jsonl  (not committed)

The corpus in corpus.jsonl was written alongside the detectors, so scores on
it flatter them. This set was made by other people for another purpose, and
is the number to believe. It is not committed: fetch it when you want to
measure. Labels the plugin does not attempt (addresses, job titles, user names,
vehicle numbers and so on) are kept as kind OTHER, so that a finding which
lands on one is not counted as a false alarm.
"""
import json, os, sys, time, urllib.request, urllib.parse

WANT = int(sys.argv[1]) if len(sys.argv) > 1 else 1500
MAP = {"EMAIL": "EMAIL", "PHONENUMBER": "PHONE", "CREDITCARDNUMBER": "CARD", "SSN": "SSN", "IBAN": "IBAN", "IP": "IP", "IPV4": "IP", "IPV6": "IP", "MAC": "MAC", "PASSWORD": "SECRET", "FIRSTNAME": "NAME", "MIDDLENAME": "NAME", "LASTNAME": "NAME"}
BASE = "https://datasets-server.huggingface.co/rows?"

out, offset = [], 0
while len(out) < WANT and offset < 60000:
    q = urllib.parse.urlencode({"dataset": "ai4privacy/pii-masking-200k", "config": "default", "split": "train", "offset": offset, "length": 100})
    rows = None
    for attempt in range(5):  # the endpoint returns the odd 502
        try:
            with urllib.request.urlopen(urllib.request.Request(BASE + q, headers={"User-Agent": "eval-fetch"}), timeout=60) as r:
                rows = json.load(r)["rows"]
            break
        except Exception as e:
            time.sleep(2 + attempt * 2)
    if rows is None:
        print(f"\ngiving up at offset {offset}", file=sys.stderr)
        break
    if not rows:
        break
    offset += len(rows)
    for row in rows:
        row = row["row"]
        if row.get("language") != "en":
            continue
        text = row["source_text"]
        spans = []
        for m in row["privacy_mask"]:
            start = len(text[: m["start"]].encode())
            end = len(text[: m["end"]].encode())
            spans.append({"start": start, "end": end, "kind": MAP.get(m["label"], "OTHER"), "form": m["label"].lower()})
        out.append({"id": len(out), "genre": "external", "text": text, "spans": spans})
        if len(out) >= WANT:
            break
    print(f"\r{len(out)} rows", end="", file=sys.stderr)

path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "external.jsonl")
with open(path, "w") as f:
    for c in out:
        f.write(json.dumps(c, ensure_ascii=False) + "\n")
print(f"\n{len(out)} clips -> {path}", file=sys.stderr)
