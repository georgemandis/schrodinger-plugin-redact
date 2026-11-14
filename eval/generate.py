#!/usr/bin/env python3
"""Generate the Redact evaluation corpus: eval/corpus.jsonl.gz.

Every clip is synthetic. Each line is
    {"id": ..., "genre": ..., "text": ..., "spans": [{"start", "end", "kind", "form"}]}
with byte offsets into the UTF-8 text. `form` names how the value is written
("us-dashes", "env-assignment"), so results can be broken down by it.

The corpus is meant to be honest rather than flattering. It includes forms
the detectors are known to miss (a password stated in prose, a bare national
phone number with no label, an e-mail address spelled out with "at"), and
clips with nothing to redact that look as if they might have something
(versions, hashes, order numbers, code that merely mentions tokens).

Deterministic: python3 eval/generate.py   (re-run after editing; commit the result)
"""
import gzip, json, random, string, base64, os

R = random.Random(20261114)

# --- building text with labeled spans ---------------------------------------

class Clip:
    def __init__(self, genre):
        self.genre, self.parts = genre, []
    def t(self, s):
        self.parts.append((s, None)); return self
    def v(self, value, kind, form):
        self.parts.append((value, (kind, form))); return self
    def build(self, i):
        text, spans, pos = "", [], 0
        for s, tag in self.parts:
            b = len(s.encode())
            if tag:
                spans.append({"start": pos, "end": pos + b, "kind": tag[0], "form": tag[1]})
            text += s; pos += b
        # People are written into the templates as plain text ("Customer:
        # Jane Doe"). Label them, for when names are being scored.
        for m in FULL_NAME.finditer(text):
            start, end = len(text[: m.start()].encode()), len(text[: m.end()].encode())
            if all(end <= g["start"] or start >= g["end"] for g in spans):
                spans.append({"start": start, "end": end, "kind": "NAME", "form": "full-name"})
        spans.sort(key=lambda g: g["start"])
        return {"id": i, "genre": self.genre, "text": text, "spans": spans}

def fill(clip, template, values):
    """template: text with {0}, {1}... slots; values: [(value, kind, form)].
    A value whose slot the template lacks is left out."""
    rest = template
    for n, (value, kind, form) in enumerate(values):
        if "{%d}" % n not in rest:
            break
        before, rest = rest.split("{%d}" % n, 1)
        clip.t(before).v(value, kind, form)
    clip.t(rest)
    return clip

# --- fake people and places ---------------------------------------------------

FIRST = ["jane", "omar", "li", "priya", "tom", "sofia", "kwame", "ana", "yuki", "noah", "fatima", "lars", "chloe", "diego", "amara", "ben"]
LAST = ["doe", "haddad", "wei", "sharma", "becker", "rossi", "mensah", "silva", "tanaka", "cohen", "khan", "nilsson", "martin", "garcia", "okafor", "lee"]
DOMAINS = ["example.com", "example.org", "mail.example.co.uk", "acme.io", "corp.example.net", "exemple.fr", "beispiel.de", "uni.example.edu", "ejemplo.es", "startup.dev"]

import re
FULL_NAME = re.compile(r"\b(?:%s) (?:%s)\b|\bSam\b" % ("|".join(f.capitalize() for f in FIRST), "|".join(l.capitalize() for l in LAST)))

def digits(n): return "".join(R.choice(string.digits) for _ in range(n))
def alnum(n, chars=string.ascii_letters + string.digits): return "".join(R.choice(chars) for _ in range(n))

def email():
    f, l, d = R.choice(FIRST), R.choice(LAST), R.choice(DOMAINS)
    form = R.choice(["first.last", "initial", "plus-tag", "underscore-digits", "upper", "hyphen"])
    local = {"first.last": f"{f}.{l}", "initial": f"{f[0]}{l}", "plus-tag": f"{f}+{R.choice(['news','work','billing'])}", "underscore-digits": f"{f}_{l}{digits(2)}", "upper": f"{f.capitalize()}.{l.capitalize()}", "hyphen": f"{f}-{l}"}[form]
    return f"{local}@{d}", "EMAIL", form

def email_spelled_out():
    f, l = R.choice(FIRST), R.choice(LAST)
    return f"{f}.{l} at example dot com", "EMAIL", "spelled-out"

def us_number():
    return f"{R.randint(2,9)}{digits(2)}", f"{R.randint(2,9)}{digits(2)}", digits(4)

def phone_us():
    a, e, n = us_number()
    form = R.choice(["us-parens", "us-dashes", "us-dots", "us-spaces", "us-plus1", "us-plus1-parens", "us-1-dashes"])
    s = {"us-parens": f"({a}) {e}-{n}", "us-dashes": f"{a}-{e}-{n}", "us-dots": f"{a}.{e}.{n}", "us-spaces": f"{a} {e} {n}", "us-plus1": f"+1 {a} {e} {n}", "us-plus1-parens": f"+1 ({a}) {e}-{n}", "us-1-dashes": f"1-{a}-{e}-{n}"}[form]
    return s, "PHONE", form

def phone_us_bare():
    a, e, n = us_number()
    return f"{a}{e}{n}", "PHONE", "us-bare-digits"

def phone_intl():
    form = R.choice(["uk-landline", "uk-mobile", "fr", "de", "in", "au", "jp", "br", "es", "compact"])
    s = {"uk-landline": f"+44 20 {digits(4)} {digits(4)}", "uk-mobile": f"+44 7{digits(3)} {digits(6)}", "fr": f"+33 6 {digits(2)} {digits(2)} {digits(2)} {digits(2)}", "de": f"+49 30 {digits(7)}", "in": f"+91 9{digits(4)} {digits(5)}", "au": f"+61 4{digits(2)} {digits(3)} {digits(3)}", "jp": f"+81 90-{digits(4)}-{digits(4)}", "br": f"+55 11 9{digits(4)}-{digits(4)}", "es": f"+34 6{digits(2)} {digits(2)} {digits(2)} {digits(2)}", "compact": f"+4420{digits(8)}"}[form]
    return s, "PHONE", "intl-" + form

def phone_national():
    form = R.choice(["uk", "uk-mobile", "fr", "de", "au"])
    s = {"uk": f"020 {digits(4)} {digits(4)}", "uk-mobile": f"07{digits(3)} {digits(6)}", "fr": f"06 {digits(2)} {digits(2)} {digits(2)} {digits(2)}", "de": f"030 {digits(7)}", "au": f"04{digits(2)} {digits(3)} {digits(3)}"}[form]
    return s, "PHONE", "national-" + form

def luhn_complete(prefix, length):
    body = prefix + digits(length - len(prefix) - 1)
    total = 0
    for i, ch in enumerate(reversed(body)):
        d = int(ch)
        if i % 2 == 0:
            d *= 2
            if d > 9: d -= 9
        total += d
    return body + str((10 - total % 10) % 10)

def card():
    brand = R.choice(["visa", "mastercard", "amex", "discover"])
    number = {"visa": lambda: luhn_complete("4", 16), "mastercard": lambda: luhn_complete(str(R.randint(51, 55)), 16), "amex": lambda: luhn_complete(R.choice(["34", "37"]), 15), "discover": lambda: luhn_complete("6011", 16)}[brand]()
    sep = R.choice(["", " ", "-"])
    if brand == "amex":
        s = sep.join([number[:4], number[4:10], number[10:]])
    else:
        s = sep.join(number[i:i+4] for i in range(0, 16, 4))
    return s, "CARD", f"{brand}-{ {'': 'plain', ' ': 'spaces', '-': 'dashes'}[sep] }".replace(" ", "")

def ssn_parts():
    while True:
        a = R.randint(1, 899)
        if a != 666: break
    return f"{a:03d}", f"{R.randint(1,99):02d}", f"{R.randint(1,9999):04d}"

def ssn():
    a, g, s = ssn_parts()
    return f"{a}-{g}-{s}", "SSN", "dashed"

def iban():
    country = R.choice(["GB", "DE", "FR", "ES", "NL", "IT"])
    bban = {"GB": lambda: alnum(4, string.ascii_uppercase) + digits(14), "DE": lambda: digits(18), "FR": lambda: digits(10) + alnum(11, string.ascii_uppercase + string.digits) + digits(2), "ES": lambda: digits(20), "NL": lambda: alnum(4, string.ascii_uppercase) + digits(10), "IT": lambda: R.choice(string.ascii_uppercase) + digits(10) + alnum(12, string.ascii_uppercase + string.digits)}[country]()
    num = "".join(str(int(c, 36)) for c in bban + country + "00")
    check = 98 - int(num) % 97
    compact = f"{country}{check:02d}{bban}"
    if R.random() < 0.5:
        return compact, "IBAN", "compact"
    return " ".join(compact[i:i+4] for i in range(0, len(compact), 4)), "IBAN", "grouped"

def ipv4():
    first = R.choice([10, 172, 192, 203, 198, 8, 52, 34, 185, 91])
    rest = {10: lambda: [R.randint(0,255), R.randint(0,255), R.randint(1,254)], 172: lambda: [R.randint(16,31), R.randint(0,255), R.randint(1,254)], 192: lambda: [168, R.randint(0,255), R.randint(1,254)]}.get(first, lambda: [R.randint(0,255), R.randint(0,255), R.randint(1,254)])()
    return ".".join(map(str, [first] + rest)), "IP", "v4"

def ipv6():
    form = R.choice(["full", "compressed", "link-local"])
    g = lambda: "%x" % R.randint(0, 0xffff)
    s = {"full": ":".join("%04x" % R.randint(0, 0xffff) for _ in range(8)), "compressed": f"2001:db8:{g()}::{g()}:{g()}", "link-local": f"fe80::{g()}:{g()}:{g()}:{g()}"}[form]
    return s, "IP", "v6-" + form

def mac():
    octets = ["%02x" % R.randint(0, 255) for _ in range(6)]
    form = R.choice(["colons", "dashes", "upper"])
    s = {"colons": ":".join(octets), "dashes": "-".join(octets), "upper": ":".join(octets).upper()}[form]
    return s, "MAC", form

def mac_cisco():
    h = "%012x" % R.getrandbits(48)
    return f"{h[:4]}.{h[4:8]}.{h[8:]}", "MAC", "cisco-dotted"

def b64url(n): return alnum(n, string.ascii_letters + string.digits + "-_")

def jwt():
    enc = lambda obj: base64.urlsafe_b64encode(json.dumps(obj).encode()).decode().rstrip("=")
    return f"{enc({'alg':'HS256','typ':'JWT'})}.{enc({'sub': digits(10), 'name': R.choice(FIRST), 'iat': 1700000000 + R.randint(0, 9999999)})}.{b64url(43)}"

def token():
    form = R.choice(["aws-access-key", "github-classic", "github-fine-grained", "slack-bot", "stripe-live", "stripe-test", "openai", "anthropic", "google-api", "jwt", "npm", "sendgrid", "gitlab", "huggingface"])
    s = {
        "aws-access-key": lambda: "AKIA" + alnum(16, string.ascii_uppercase + string.digits),
        "github-classic": lambda: "ghp_" + alnum(36),
        "github-fine-grained": lambda: "github_pat_" + alnum(22) + "_" + alnum(59),
        "slack-bot": lambda: f"xoxb-{digits(12)}-{digits(13)}-{alnum(24)}",
        "stripe-live": lambda: "sk_live_" + alnum(24),
        "stripe-test": lambda: "sk_test_" + alnum(24),
        "openai": lambda: "sk-proj-" + b64url(48),
        "anthropic": lambda: "sk-ant-api03-" + b64url(60),
        "google-api": lambda: "AIza" + b64url(35),
        "jwt": jwt,
        "npm": lambda: "npm_" + alnum(36),
        "sendgrid": lambda: f"SG.{b64url(22)}.{b64url(43)}",
        "gitlab": lambda: "glpat-" + b64url(20),
        "huggingface": lambda: "hf_" + alnum(34),
    }[form]()
    return s, "SECRET", form

def password():
    form = R.choice(["mixed", "words-digits", "symbols", "hex"])
    s = {"mixed": lambda: alnum(R.randint(10, 20)), "words-digits": lambda: R.choice(["Summer", "hunter", "Dragon", "correct", "Tr0ub4dor"]) + digits(R.randint(2, 4)) + R.choice(["!", "#", "", "$"]), "symbols": lambda: alnum(6) + R.choice("!#%&*+-") + alnum(6), "hex": lambda: "%032x" % R.getrandbits(128)}[form]()
    return s, form

def aws_secret(): return alnum(40, string.ascii_letters + string.digits + "/+")

def private_key():
    kind = R.choice(["RSA PRIVATE KEY", "OPENSSH PRIVATE KEY", "PRIVATE KEY", "EC PRIVATE KEY"])
    body = "\n".join(alnum(64, string.ascii_letters + string.digits + "+/") for _ in range(R.randint(3, 6)))
    return f"-----BEGIN {kind}-----\n{body}\n-----END {kind}-----", "SECRET", "private-key-block"

def host(): return R.choice(["db.internal", "api.example.com", "pg-primary.example.net", "cache.prod.example.net", "localhost"])
def name(): return f"{R.choice(FIRST).capitalize()} {R.choice(LAST).capitalize()}"

# --- clips with something to redact -----------------------------------------

def positives():
    out = []
    def add(genre, template, values):
        out.append(fill(Clip(genre), template, values))

    for _ in range(40):
        add("chat", R.choice(["hey can you email {0} about the invoice?", "ping me at {0} when it's done", "cc {0} please", "new contact: <{0}>", "Her address is {0}.", "mailto:{0}", "Reach out ({0}) if anything breaks", "{0}, {1}"]), [email(), email()])
    for _ in range(8):
        add("chat", R.choice(["you can reach me at {0}", "it's {0} (no spam please)"]), [email_spelled_out()])

    for _ in range(45):
        add("chat", R.choice(["call me at {0}", "my number is {0}", "Tel: {0}", "Phone {0} (after 5pm)", "text {0} when you land", "{0} is the front desk", "Fax: {0}", "Mobile: {0}", "ring {0} and ask for Sam", "WhatsApp {0}"]), [phone_us()])
    for _ in range(40):
        add("email", R.choice(["Best,\n" + name() + "\nM: {0}\n", "You can reach our office on {0} during business hours.", "Phone: {0}", "t. {0}", "Dial {0} then press 2.", "{0}"]), [phone_intl()])
    for _ in range(14):
        add("email", R.choice(["Phone: {0}", "Tel {0}", "call {0} to confirm", "Mobile: {0}", "contact number {0}"]), [phone_national()])
    for _ in range(8):
        add("chat", R.choice(["{0} is the direct line", "try {0} instead", "Sam, {0}"]), [phone_national()[0:1] + ("PHONE", "national-unlabeled")])
    for _ in range(8):
        add("support", R.choice(["Customer phone: {0}", "callback number {0}", "cell {0}"]), [phone_us_bare()])
    for _ in range(6):
        add("csv", name() + ",{0}," + R.choice(["Austin", "Leeds", "Lyon"]) + ",active", [phone_us_bare()[0:1] + ("PHONE", "us-bare-unlabeled")])

    for _ in range(40):
        add(R.choice(["chat", "support", "email"]), R.choice(["card number {0} exp 0" + str(R.randint(1,9)) + "/2" + str(R.randint(6,9)), "Please charge {0}.", "cc: {0}", "I used {0} and it was declined", "Visa ending... actually the full number is {0}", "PAN={0}", "payment_method.card.number: {0}"]), [card()])

    for _ in range(25):
        add(R.choice(["support", "email", "form"]), R.choice(["SSN: {0}", "social security number {0}", "My social is {0}", "Taxpayer ID {0}", "ssn={0}", "Employee " + name() + ", {0}, hired 2019"]), [ssn()])
    for _ in range(6):
        a, g, s = ssn_parts()
        add("form", R.choice(["SSN {0}", "Social Security: {0}"]), [(R.choice([f"{a} {g} {s}", f"{a}{g}{s}"]), "SSN", "labeled-no-dashes")])
    for _ in range(4):
        a, g, s = ssn_parts()
        add("csv", name() + ",{0},1984-03-12", [(f"{a}{g}{s}", "SSN", "bare-unlabeled")])

    for _ in range(30):
        add(R.choice(["email", "invoice"]), R.choice(["IBAN: {0}", "Please wire to {0} by Friday.", "Bank details\nIBAN {0}\nBIC DEUTDEFF", "account {0}", "Zahlung an {0}"]), [iban()])

    for _ in range(40):
        add("log", R.choice(["Accepted publickey for deploy from {0} port " + str(R.randint(1024, 65000)) + " ssh2", "{0} - - [14/Nov/2026:16:02:11 +0000] \"GET /health HTTP/1.1\" 200 2", "connection refused: {0}:5432", "client={0} status=499 rt=0.004", "Host bastion\n  HostName {0}\n  User deploy", "ping {0}", "X-Forwarded-For: {0}, {1}", "allow from {0};"]), [ipv4(), ipv4()])
    for _ in range(16):
        add("log", R.choice(["inet6 {0} prefixlen 64", "client [{0}]:443 closed", "AAAA record -> {0}", "src={0}"]), [ipv6()])
    for _ in range(18):
        add("log", R.choice(["ether {0}", "DHCPACK to {0} via eth0", "wlan0: associated with {0}", "device {0} joined", "Wi-Fi Address: {0}"]), [mac()])
    for _ in range(4):
        add("log", "Vlan10 {0} DYNAMIC Gi1/0/" + str(R.randint(1, 48)), [mac_cisco()])

    for _ in range(70):
        add(R.choice(["chat", "code", "env", "log"]), R.choice(["here's the key: {0}", "export TOKEN={0}", "{0}", "curl -H \"Authorization: Bearer {0}\" https://api.example.com/v1/me", "const client = new Client(\"{0}\");", "api_key: {0}", "  token: \"{0}\"", "use this one {0} (rotate it after)", "\"apiKey\": \"{0}\",", "X-Api-Key: {0}", "client.login('{0}')"]), [token()])
    for _ in range(12):
        add(R.choice(["chat", "file"]), R.choice(["{0}", "id_rsa:\n{0}\n", "paste this into the CI secret:\n\n{0}\n\nthanks"]), [private_key()])
    for _ in range(14):
        add("code", R.choice(["Authorization: Bearer {0}", "curl -H 'authorization: bearer {0}' " + "https://api.example.com/items", "Authorization: Basic {0}"]), [(b64url(R.randint(24, 48)), "SECRET", "bearer-header")])

    for _ in range(60):
        pw, pform = password()
        key = R.choice(["DB_PASSWORD", "SECRET_KEY", "API_KEY", "JWT_SECRET", "REDIS_PASSWORD", "SMTP_PASSWORD", "APP_SECRET", "ADMIN_TOKEN"])
        lower = key.lower()
        template, form = R.choice([
            (key + "={0}", "env-assignment"),
            (key + "=\"{0}\"", "env-quoted"),
            (lower + ": {0}", "yaml"),
            (lower + ": \"{0}\"", "yaml-quoted"),
            ("\"" + lower + "\": \"{0}\",", "json"),
            (lower + " = '{0}'", "code-string"),
            ("export " + key + "='{0}'", "shell-export"),
            ("password: {0}", "yaml-password"),
            ("Password: {0}", "prose-labeled"),
            ("[client]\nuser=root\npassword={0}\n", "ini"),
        ])
        add("env" if "env" in form or "shell" in form else "config", template, [(pw, "SECRET", form)])
    for _ in range(8):
        add("env", "AWS_ACCESS_KEY_ID={0}\nAWS_SECRET_ACCESS_KEY={1}\nAWS_REGION=eu-west-1", [("AKIA" + alnum(16, string.ascii_uppercase + string.digits), "SECRET", "aws-access-key"), (aws_secret(), "SECRET", "aws-secret-env")])
    # Forms a pattern cannot reasonably know are secrets.
    for _ in range(8):
        pw, _f = password()
        add("chat", R.choice(["the wifi password is {0}", "login is admin / {0}", "temp pass: {0} — change it", "use {0} to get in"]), [(pw, "SECRET", "prose")])
    for _ in range(8):
        pw, _f = password()
        add("code", R.choice(["mysql -u root -p{0} app", "curl -u admin:{0} https://" + "api.example.com", "./deploy --password {0} --env prod", "sshpass -p {0} ssh deploy@host"]), [(pw, "SECRET", "cli-argument")])

    for _ in range(30):
        pw, _f = password()
        user = R.choice(["admin", "app", "deploy", "postgres", "svc_reports", R.choice(FIRST)])
        scheme = R.choice(["postgres", "postgresql", "mysql", "mongodb+srv", "redis", "https", "amqp", "ftp"])
        add(R.choice(["env", "code", "chat"]), R.choice(["DATABASE_URL=" + scheme + "://{0}@" + host() + "/app", scheme + "://{0}@" + host() + ":5432/prod?sslmode=require", "git clone https://{0}@github.com/acme/widgets.git", "conn = connect(\"" + scheme + "://{0}@" + host() + "\")"]), [(f"{user}:{pw}", "CREDENTIALS", "url-userinfo")])

    # Longer clips with several things in them.
    for _ in range(40):
        c = Clip(R.choice(["support", "email", "log", "config"]))
        kind = R.choice(["ticket", "signature", "envfile", "logblock", "handoff"])
        if kind == "ticket":
            fill(c, "Ticket #" + digits(6) + "\nCustomer: " + name() + "\nEmail: {0}\nPhone: {1}\nIssue: charged twice on card {2}. Order " + digits(10) + " placed 2026-11-0" + str(R.randint(1,9)) + ".\n", [email(), phone_us(), card()])
        elif kind == "signature":
            fill(c, "Thanks,\n" + name() + "\nHead of Operations | Acme Ltd\n{0} | {1}\n" + str(R.randint(1, 200)) + " High Street, Leeds LS1 4AP\n", [email(), phone_intl()])
        elif kind == "envfile":
            pw, _f = password()
            fill(c, "# production\nNODE_ENV=production\nPORT=8080\nDATABASE_URL=postgres://{0}@db.internal:5432/app\nSTRIPE_SECRET_KEY={1}\nSESSION_SECRET={2}\nLOG_LEVEL=info\nSUPPORT_EMAIL={3}\n", [(f"app:{pw}", "CREDENTIALS", "url-userinfo"), ("sk_live_" + alnum(24), "SECRET", "stripe-live"), ("%064x" % R.getrandbits(256), "SECRET", "env-assignment"), email()])
        elif kind == "logblock":
            fill(c, "2026-11-14T16:02:11Z INFO  request id=" + ("%032x" % R.getrandbits(128)) + " ip={0} user={1} path=/v2/orders/" + digits(8) + " ms=41\n2026-11-14T16:02:12Z WARN  retry 2/5 upstream={2}:8443 version=4.18.2\n", [ipv4(), email(), ipv4()])
        else:
            fill(c, "Handing over the staging box. SSH to {0} as deploy, the GitHub token is {1} and billing goes to {2} (" + name() + ", {3}). Release is v2.14.0, commit " + ("%040x" % R.getrandbits(160))[:12] + ".", [ipv4(), ("ghp_" + alnum(36), "SECRET", "github-classic"), iban(), phone_intl()])
        out.append(c)
    return out

# --- clips with nothing to redact ------------------------------------------

def uuid(): h = "%032x" % R.getrandbits(128); return f"{h[:8]}-{h[8:12]}-{h[12:16]}-{h[16:20]}-{h[20:]}"

def luhn_failing_16():
    while True:
        n = "4" + digits(15)
        if n != luhn_complete(n[:15], 16): return n

def negatives():
    sha = lambda n=40: ("%040x" % R.getrandbits(160))[:n]
    makers = [
        lambda: f"Bump lodash from 4.17.{R.randint(1,20)} to 4.17.21 (#{digits(4)})",
        lambda: f"Chrome version {R.randint(100,130)}.0.{digits(4)}.{digits(3)} on macOS 26.{R.randint(0,6)}",
        lambda: f"Windows build 10.0.{digits(5)}.{digits(4)} failed to install KB{digits(7)}",
        lambda: f"npm install react@18.{R.randint(0,3)}.{R.randint(0,9)} @types/node@20.{R.randint(0,19)}.{R.randint(0,9)}",
        lambda: f"commit {sha()}\nAuthor: build bot\nDate:   Sat Nov 14 16:02:11 2026 -0500",
        lambda: f"request_id={uuid()} trace={sha(32)} status=200",
        lambda: f"Your order #{digits(10)} has shipped. Tracking 1Z{alnum(16, string.ascii_uppercase + string.digits)}.",
        lambda: f"Invoice {digits(4)}-{digits(4)}-{digits(4)} for ${R.randint(10,9999)}.{digits(2)} is due 2026-12-{R.randint(10,28)}.",
        lambda: f"Meeting moved to 2026-11-{R.randint(10,28)} at {R.randint(1,12)}:{R.choice(['00','15','30','45'])} PM in room {digits(3)}.",
        lambda: f"ISBN 978-{R.randint(0,9)}-{digits(3)}-{digits(5)}-{R.randint(0,9)}",
        lambda: f"lat {R.randint(-89,89)}.{digits(6)}, lon {R.randint(-179,179)}.{digits(6)}",
        lambda: f"color: #{sha(6)}; background: url(logo@2x.png); margin: {R.randint(0,40)}px {R.randint(0,40)}px;",
        lambda: "const token = await getToken();\nif (!token) throw new Error('missing token');",
        lambda: "interface Credentials {\n  username: string;\n  password: string;\n  apiKey?: string;\n}",
        lambda: "API_KEY=${API_KEY}\nDB_PASSWORD=<set in vault>\nSECRET_KEY=changeme",
        lambda: "password = os.environ['DB_PASSWORD']\napi_key = settings.API_KEY\ntoken = request.headers.get('Authorization')",
        lambda: f"md5 {sha(32)}  release-{R.randint(1,9)}.{R.randint(0,20)}.{R.randint(0,9)}.tar.gz",
        lambda: f"sha256:{'%064x' % R.getrandbits(256)}",
        lambda: f"Listening on 127.0.0.1:{R.randint(3000,9000)} and 0.0.0.0:{R.randint(3000,9000)}",
        lambda: f"netmask 255.255.{R.choice([255,254,252,0])}.0 broadcast unset",
        lambda: f"use std::collections::HashMap;\nimpl fmt::Display for Error {{ }}\nab::cd::ef(0x{sha(8)});",
        lambda: f"git clone git@github.com:acme/{R.choice(['widgets','api','infra'])}.git && cd widgets",
        lambda: f"elapsed 00:{digits(2)}:{digits(2)}.{digits(3)}, {R.randint(100,999)} tests, {R.randint(0,9)} skipped",
        lambda: f"The card on file ends in {digits(4)}. Reference {luhn_failing_16()}.",
        lambda: f"SKU {digits(3)}-{digits(2)}-{digits(5)} qty {R.randint(1,99)} @ {R.randint(1,99)}.{digits(2)}",
        lambda: f"https://example.com/docs/v{R.randint(1,5)}/auth?token_type=bearer&page={R.randint(1,40)}",
        lambda: f"Section {R.randint(1,9)}.{R.randint(1,9)}.{R.randint(1,9)}.{R.randint(1,9)} of the spec covers token refresh.",
        lambda: f"{R.randint(1000,9999)} x {R.randint(100,999)} = {R.randint(100000,9999999)}; total {digits(3)},{digits(3)},{digits(3)}",
        lambda: f"@{R.choice(FIRST)} can you review PR #{digits(4)}? @channel fyi",
        lambda: f"Flight BA{digits(3)} departs {R.randint(1,23)}:{R.choice(['05','20','40'])}, gate {R.choice('ABCDE')}{digits(2)}, seat {digits(2)}{R.choice('ABCDEF')}",
        lambda: f"ZIP {digits(5)}-{digits(4)}; PO Box {digits(4)}",
        lambda: f"docker run -p {R.randint(3000,9000)}:{R.randint(3000,9000)} -e NODE_ENV=production app:{R.randint(1,9)}.{R.randint(0,30)}.{R.randint(0,9)}",
        lambda: f"<input type=\"password\" name=\"password\" autocomplete=\"current-password\" required>",
        lambda: f"Forgot your password? Reset it from Settings. Tokens expire after {R.randint(5,60)} minutes.",
        lambda: f"serial {alnum(4, string.ascii_uppercase)}-{digits(4)}-{alnum(4, string.ascii_uppercase)}-{digits(4)} model A{digits(4)}",
        lambda: f"{R.randint(1,12)}/{R.randint(1,28)}/2026 {R.randint(100,999)}.{digits(2)} {R.randint(100,999)}.{digits(2)} {R.randint(1000,9999)}.{digits(2)}",
        lambda: f"timestamp {1700000000 + R.randint(0, 99999999)} pid {digits(5)} tid 0x{sha(8)}",
        lambda: f"Dial extension {digits(4)} or press {R.randint(1,9)} for support.",
    ]
    out = []
    for i in range(240):
        out.append(Clip("negative").t(makers[i % len(makers)]()))
    return out

def main():
    clips = positives() + negatives()
    R.shuffle(clips)
    # Compressed, so that secret scanners do not trip over the made-up keys.
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "corpus.jsonl.gz")
    lines = "".join(json.dumps(c.build(i), ensure_ascii=False) + "\n" for i, c in enumerate(clips))
    with open(path, "wb") as raw, gzip.GzipFile(fileobj=raw, mode="wb", mtime=0, filename="") as f:
        f.write(lines.encode())
    built = [c.build(0) for c in clips]
    spans = sum(len(c["spans"]) for c in built)
    print(f"{len(clips)} clips ({sum(1 for c in built if not c['spans'])} with nothing to redact), {spans} labeled spans -> {path}")

if __name__ == "__main__":
    main()
