# Redact Plugin for Schrödinger

Paste a clip with its personal identifiers and secrets hidden.

```
Customer: Jane Doe <jane.doe@example.com>, cell (415) 555-2671      Customer: [NAME] <[EMAIL]>, cell [PHONE]
Card 4242 4242 4242 4242, SSH to 203.0.113.9                    →   Card [CARD], SSH to [IP]
export STRIPE_SECRET_KEY=sk_live_4eC3…p7dc                      export STRIPE_SECRET_KEY=[SECRET]
```

- **Redact: Everything** hides all of the below.
- **Redact: Secrets only** hides keys, tokens, passwords and URL credentials, and leaves the rest. Offered when a clip has both kinds.

It works on text, and on macOS on pictures of text (a screenshot, a photo of a letter): the matching words are covered with black bars.

The formats appear only when there is something to redact, and the picker shows the result before you paste it. Everything runs on your machine.

**It is not complete.** Identifiers with a checkable format are found reliably; names are a best effort and some get through. Read the numbers below before trusting it with something that matters, and look at the preview.

## What it finds

| Label | What | How it is recognized |
|---|---|---|
| `EMAIL` | E-mail addresses | Shape. Not file names like `icon@2x.png` or `git@github.com:…` |
| `PHONE` | Phone numbers | International (`+44 …`) and North American formats by shape; national formats only next to a word like "phone" or "call" |
| `CARD` | Payment card numbers | Checksum and issuer prefix; or any 13 to 19 digit number the sentence calls a card |
| `SSN` | US Social Security numbers, and other national numbers when labeled | `123-45-6789` with the valid ranges; other formats only when labeled "SSN", "social security", "tax ID" |
| `IBAN` | Bank account numbers | Checksum |
| `IP`, `MAC` | Network addresses | Shape and valid ranges. Not versions (`10.0.19041.1`), section numbers or loopback addresses |
| `SECRET` | API keys and tokens (AWS, GitHub, GitLab, Slack, Stripe, OpenAI, Anthropic, Google, npm, PyPI, SendGrid, Hugging Face), JWTs, private key blocks, bearer tokens | Their published formats |
| `SECRET` | Passwords and other assigned secrets | `PASSWORD=…`, `"client_secret": "…"`, `--password …`, `curl -u …`, "the password is …". Not code that only mentions them (`token = getToken()`, `password: string`) |
| `CREDENTIALS` | `user:password` inside a URL | Shape |
| `NAME` | Names of people | Where the text points at one ("Dear Omer,", "Mrs. Franey", "Customer: Jane Doe", a sign-off), on every system; on macOS, also the system's on-device language tagger |
| `PLACE` | Cities, regions, countries (off by default, macOS only) | The same tagger |

## How well it works

Measured two ways, at both settings of **How much to redact**. A labeled item counts as redacted only if every character of it is covered.

| | Own corpus (842 clips, 701 items) | Independent set (1,500 clips, 787 items) |
|---|---|---|
| **Standard** | 96.0% redacted, no false alarms | 85.1% redacted |
| **Cautious** | 98.7% redacted; 93 of 240 clean clips had something hidden | 98.2% redacted |
| Presidio (default settings) | 59.5% redacted; 64 of 240 clean clips flagged | 76.0% redacted |

- **Own corpus** (`eval/corpus.jsonl.gz`): synthetic clips in the shapes people copy (chat, e-mail, logs, `.env` files, code, CSV, support tickets), including 240 with nothing to redact that look as if they might have (versions, hashes, order numbers, code about tokens). It was written alongside the detectors, so it flatters them. Treat the first column as a regression test.
- **Independent set**: English rows from [ai4privacy/pii-masking-200k](https://huggingface.co/datasets/ai4privacy/pii-masking-200k), made by others for another purpose. This is the number to believe. Its sentences often drop a value in with no cue at all ("never share your 2113610009277549"), which is exactly what Standard cannot know and Cautious takes anyway. False alarms cannot be counted on this set, because it also labels names and addresses that this plugin does not attempt.
- **Presidio** is Microsoft's open-source PII detector, run for comparison at development time only. It has no detectors for secrets or MAC addresses, which is most of its gap on the own corpus.

By kind, Standard level:

| | Own corpus | Independent set |
|---|---|---|
| E-mail | 90.9% | 100% |
| Phone | 90.5% | 86.2% |
| Card | 100% | 52.1% |
| SSN | 88.6% | 74.0% |
| IBAN | 100% | 100% |
| IP | 100% | 98.8% |
| MAC | 100% | 97.7% |
| Secrets | 99.0% | 54.3% |
| URL credentials | 100% | (none in the set) |

### Names

Names are measured apart from the rest, because they are found differently: a card number can be checked, a name can only be guessed at from how the sentence reads. On the independent set (711 first, middle and last names):

| | Names redacted |
|---|---|
| macOS (tagger and pattern rules) | 88.6% |
| Windows and Linux (pattern rules only) | 44.0% |

On the own corpus, where names mostly sit in ticket fields, signatures and CSV rows, macOS gets 75.9%. What gets through: a first name on its own in the middle of a sentence ("will call Priya back"), names in lowercase, names in a column of data. About one finding in sixty is not a name ("Geriatric Medicine", "Music Club").

Organizations are not redacted: the tagger calls too many ordinary capitalized phrases one. Places can be turned on in the settings; the tagger finds about half of the cities and four in five of the regions.

### Pictures

A picture is read word by word with the system's text recognition (through [loupe](https://github.com/georgemandis/loupe)), the same detection runs on the words, and every word a finding touches gets a black bar. A copied image file comes back as a new file (`name-redacted.png`); the original is not changed.

This has not been measured the way text has. Expect it to do worse than the numbers above, for two reasons:

- **Misreadings.** One wrong character breaks a card number's checksum or a token's format, and then it is not recognized. Small or blurry text is read worse.
- **Light text on a dark panel** inside a light page (a terminal in a screenshot of a document) comes back as nonsense on a first reading. Pictures with a dark area are therefore read a second time with their colors inverted, and both readings are searched. That fixed the case it was built for; there will be layouts it does not fix.

Bars cover whole words, so `STRIPE_SECRET_KEY=sk_live_…` is covered from the `S`. Always look at the result before sending it.

What Standard misses, by design or by limit:

- A value with nothing around it to say what it is: a bare 16-digit number that fails the card checksum, a nine-digit number in a spreadsheet column, a password dropped into a sentence without the word "password".
- Phone numbers in a national format with no label ("020 7946 0958 is the direct line").
- E-mail addresses spelled out ("jane at example dot com").
- Street addresses, dates of birth, user names, and anything else that takes understanding the text.

The independent set's card and secret scores are low for the first reason: its "card numbers" are mostly random digits that fail the checksum, and its passwords sit in prose. Cautious covers both.

### Running the evaluation

```sh
cargo test --test eval -- --nocapture                       # own corpus; fails if recall drops below the floors
EVAL_LEVEL=cautious cargo test --test eval -- --nocapture
EVAL_VERBOSE=1 cargo test --test eval -- --nocapture        # list every leak and false alarm

python3 eval/fetch_external.py                              # fetch the independent set (not committed)
EVAL_CORPUS=$PWD/eval/external.jsonl cargo test --test eval -- --nocapture

sh scripts/package-macos.sh                                 # builds the names helper used below
EVAL_NAMES=$PWD/dist/redact/lib/schrodinger-names cargo test --test eval -- --nocapture   # also score names
EVAL_NAMES=patterns cargo test --test eval -- --nocapture   # names without the macOS tagger

python3 eval/generate.py                                    # regenerate the own corpus after editing it
```

`eval/presidio_baseline.py` has the steps for the Presidio comparison.

The corpus contains made-up keys in real formats (`sk_live_…`, `ghp_…`, `AKIA…`). They are random, but a secret scanner would flag them, so the corpus is committed compressed (`eval/corpus.jsonl.gz`) and the examples in the tests are written in two pieces.

## Settings

- **Replace with**: a label (`[EMAIL]`), a numbered label (`[EMAIL_1]`: the same value always gets the same number, so the text still shows who is who), or a bar (`████`, one mark per character)
- **Bar character**: `█`, `•`, `*` or `X`
- **How much to redact**: Standard, or Cautious, which also hides every number of nine or more digits and every token that looks generated. Cautious catches more and hides harmless things too (order numbers, hashes, IDs).
- **Redact IP and MAC addresses**: on by default
- **Redact names of people**: on by default
- **Redact places**: off by default; macOS only

## Limits

- A clip that is rich text comes back as plain text.
- Pictures are macOS only, one at a time, and always get black bars (the label and bar-character settings apply to text).
- Reading a picture takes about a second, twice that when it has a dark area. It happens when the picker first shows the clip.
- English-centered: the cue words ("phone", "password", "card", "Dear") are mostly English. The macOS tagger does handle names in other languages.
- Clips over 2 MB are left alone.
- If you change a setting, clips copied earlier keep the formats that were offered under the old setting.

## Building

```sh
cargo test
sh scripts/package-macos.sh     # builds the plugin and the names helper, and bundles loupe, into dist/redact/
```

The names helper (`helper/main.swift`, built to `lib/schrodinger-names`) is a small program that asks the macOS language tagger for the names in a text. It reads the text on standard input and sends nothing anywhere. Without it (other systems), names are found by the pattern rules alone.

## License

MIT
