"""Context-aware scoring of public code search hits.

GitHub code search tokenises queries, so a hit for `"acme.com" password` only
means those tokens appear somewhere in the file - often a README sentence or a
library unrelated to the client. This module reads the file and asks:

1. Does the exact in-scope domain (or an @domain email) really appear?
2. Is there an actual secret - a known token format, a URL with embedded
   credentials, or a password/key *assignment* with a non-placeholder value?
3. How close is the secret to the domain mention (same line > nearby > far)?
4. What kind of file is it (config vs test/docs/vendored library)?

Secrets are never stored: previews are redacted before they leave here.
"""

from __future__ import annotations

import math
import re
from dataclasses import asdict, dataclass, field

MAX_LINES = 20000

# (kind, regex, base weight). Group "v" marks the secret part for redaction.
STRONG = [
    ("private_key", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----"), 65),
    ("aws_access_key", re.compile(r"\b(?P<v>(?:AKIA|ASIA)[0-9A-Z]{16})\b"), 55),
    ("github_token", re.compile(r"\b(?P<v>gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,})\b"), 55),
    ("slack_token", re.compile(r"\b(?P<v>xox[baprs]-[A-Za-z0-9-]{10,})"), 50),
    ("google_api_key", re.compile(r"\b(?P<v>AIza[0-9A-Za-z_\-]{35})"), 45),
    ("stripe_live_key", re.compile(r"\b(?P<v>(?:sk|rk)_live_[0-9a-zA-Z]{20,})"), 55),
    ("azure_storage_key", re.compile(r"AccountKey=(?P<v>[A-Za-z0-9+/=]{40,})"), 55),
    ("sendgrid_key", re.compile(r"\b(?P<v>SG\.[\w-]{22}\.[\w-]{43})"), 50),
    ("jwt", re.compile(r"\b(?P<v>eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})"), 35),
]

STRONG_KINDS = {k for k, _, _ in STRONG}

URL_CREDS = re.compile(
    r"(?P<scheme>[a-z][a-z0-9+.-]*)://(?P<user>[^:/\s@'\"<>]+):(?P<v>[^@/\s'\"<>]+)@(?P<host>[^/\s'\":<>]+)", re.I)

SECRET_KEY = (r"(?:pass(?:word|wd|phrase)?|pwd|secret|token|api[_-]?key|apikey|access[_-]?key|auth[_-]?key|"
              r"client[_-]?secret|private[_-]?key|credential|smtp[_-]?pass)")
# key = "value" / key: value / "key": "value" / <key>value</key> / -Password 'value'
_KEY = r"(?P<k>[\w.\-]*" + SECRET_KEY + r"[\w.\-]*)[\"']?\s*(?:[:=]|=>|:=)\s*"
# quoted value: anything up to the closing quote (may contain # ; ,)
ASSIGN_Q = re.compile(_KEY + r"(?P<q>[\"'`])(?P<v>[^\"'`\n]{4,200}?)(?P=q)", re.I)
# unquoted value (YAML/.env/ini): up to whitespace. A '#' only starts a comment
# after whitespace, so it is part of values like  PASSWORD=ab#cd  in .env files.
ASSIGN = re.compile(_KEY + r"(?P<v>[^\s\"'`;,<>)]{4,})", re.I)
XML_ASSIGN = re.compile(r"<(?P<k>[\w.\-]*" + SECRET_KEY + r"[\w.\-]*)>(?P<v>[^<\s]{4,})</", re.I)
PS_ASSIGN = re.compile(r"-(?P<k>\w*" + SECRET_KEY + r"\w*)\s+(?P<q>[\"'])(?P<v>[^\"']{4,})[\"']", re.I)

PLACEHOLDER = re.compile(
    r"^(?:changeme|change_me|password\d*|passw0rd|secret|example|sample|dummy|test\w*|demo|foo|bar|baz|"
    r"x{3,}|\*{3,}|\.{3,}|your[_\-]?\w*|my[_\-]?\w*|null|none|nil|true|false|undefined|redacted|placeholder|"
    r"todo|tbd|string|value|abc123|123456\w*|qwerty|letmein|admin|root|enter\w*|insert\w*|replace\w*)$"
    r"|^[<{\[(%$].*|.*[>}\])]$|^\$\{|process\.env|os\.environ|getenv|ENV\[|config\.|settings\.|\bvar\b",
    re.I)
IDENT_REF = re.compile(r"^[A-Za-z_][\w.]*(?:\(\))?$")  # unquoted identifier = a variable reference

NOISY_PATH = re.compile(r"(^|/)(tests?|spec|__tests__|fixtures?|mocks?|examples?|samples?|demo|docs?)(/|$)"
                        r"|(^|/)(readme|changelog|license)[^/]*$|\.(md|rst|txt|html?)$", re.I)
VENDOR_PATH = re.compile(r"(^|/)(node_modules|vendor|third[_-]?party|dist|build|bower_components)(/|$)|\.min\.js$",
                         re.I)
CONFIG_PATH = re.compile(r"(^|/)\.env|\.(ini|cfg|conf|config|properties|ya?ml|json|xml|tf|tfvars|ps1|psm1|sh|bat|"
                         r"cmd|py|rb|php|cs|java|js|ts|go)$", re.I)
INTERNAL_HOST = re.compile(r"\b(internal|intranet|corp|vpn|dev|test|staging|stage|uat|qa|sql|db|ldap|ad|dc\d*|"
                           r"jenkins|git|jira|confluence|smtp|mail|exchange|owa|sftp|ftp)\b", re.I)


@dataclass
class Signal:
    line: int
    kind: str
    weight: int
    distance: int | None  # lines to nearest exact domain mention
    preview: str


@dataclass
class Analysis:
    score: int = 0
    confidence: str = "low"  # high | medium | low
    category: str = "mention"  # credential | internal_reference | mention | not_matched
    reasons: list[str] = field(default_factory=list)
    signals: list[dict] = field(default_factory=list)

    def to_dict(self):
        return asdict(self)


def domain_regex(domains: list[str]) -> re.Pattern:
    alts = "|".join(re.escape(d.lower()) for d in sorted(domains, key=len, reverse=True))
    # exact domain or subdomain; not part of a longer label/domain (acme.com.evil.net, notacme.com)
    return re.compile(r"(?<![a-z0-9-])(?:[a-z0-9-]+\.)*(?:" + alts + r")(?![a-z0-9-]|\.[a-z0-9])", re.I)


def entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = {c: s.count(c) for c in set(s)}
    return -sum(n / len(s) * math.log2(n / len(s)) for n in counts.values())


def mask(v: str) -> str:
    if len(v) <= 6:
        return "*" * len(v)
    return f"{v[:2]}{'*' * min(len(v) - 4, 12)}{v[-2:]}"


def redact(line: str, values: list[str]) -> str:
    out = line
    for v in sorted(set(values), key=len, reverse=True):
        if v:
            out = out.replace(v, mask(v))
    out = out.strip()
    return out if len(out) <= 180 else out[:177] + "..."


def _is_placeholder(value: str, key: str, quoted: bool) -> bool:
    v = value.strip().strip("\"'`")
    if PLACEHOLDER.search(v):
        return True
    if v.lower() == key.lower() or v.lower().replace("_", "") == key.lower().replace("_", ""):
        return True
    if not quoted and IDENT_REF.match(v):
        return True  # password = config.password / getPassword()
    return len(set(v)) <= 2  # "aaaa", "1111"


def analyse(text: str, domains: list[str], path: str = "", repo_is_client: bool = False,
            is_fork: bool = False) -> Analysis:
    a = Analysis()
    lines = text.splitlines()[:MAX_LINES]
    dom_re = domain_regex(domains)
    dom_lines = [i for i, ln in enumerate(lines) if dom_re.search(ln)]
    if not dom_lines:
        a.category = "not_matched"
        a.reasons.append("in-scope domain not present verbatim (search matched tokens only)")
        return a

    def nearest(i: int) -> int:
        return min(abs(i - d) for d in dom_lines)

    sigs: list[Signal] = []
    for i, ln in enumerate(lines):
        if len(ln) > 2000:  # minified blobs
            ln = ln[:2000]
        for kind, rx, w in STRONG:
            m = rx.search(ln)
            if m:
                v = m.groupdict().get("v") or ""
                sigs.append(Signal(i + 1, kind, w, nearest(i), redact(ln, [v])))
        for m in URL_CREDS.finditer(ln):
            v, host = m.group("v"), m.group("host").lower()
            if _is_placeholder(v, "password", True):
                continue
            w = 45 + (20 if dom_re.search(host) else 0)
            sigs.append(Signal(i + 1, "url_with_credentials", w, 0 if dom_re.search(host) else nearest(i),
                               redact(ln, [v])))
        quoted_keys = set()
        for rx in (ASSIGN_Q, ASSIGN, XML_ASSIGN, PS_ASSIGN):
            for m in rx.finditer(ln):
                v = m.group("v")
                if rx is ASSIGN and m.group("k") in quoted_keys:
                    continue  # already handled as a quoted value
                quoted = rx is not ASSIGN
                if rx is ASSIGN_Q:
                    quoted_keys.add(m.group("k"))
                if _is_placeholder(v, m.group("k"), quoted):
                    continue
                w = 35
                if len(v) >= 10 and entropy(v) >= 3.3:
                    w += 12
                sigs.append(Signal(i + 1, "hardcoded_secret", w, nearest(i), redact(ln, [v])))

    # de-duplicate (same line + kind)
    uniq: dict[tuple[int, str], Signal] = {}
    for s in sigs:
        uniq.setdefault((s.line, s.kind), s)
    sigs = list(uniq.values())

    def adjusted(s: Signal) -> int:
        w = s.weight
        if s.distance is not None and s.distance <= 2:
            w += 15  # same line or adjacent (e.g. host: / user: / password: block)
        elif s.distance is not None and s.distance <= 8:
            w += 10
        elif s.distance is not None and s.distance > 40:
            # distinctive token formats are real secrets wherever they sit;
            # generic assignments far from the domain are weakly attributable
            w = int(w * (0.7 if s.kind in STRONG_KINDS else 0.5))
        return w

    if sigs:
        best = max(sigs, key=adjusted)
        score = adjusted(best)
        kinds = {s.kind for s in sigs if adjusted(s) >= 30}
        if len(kinds) > 1:
            score += 10
        a.category = "credential"
        a.reasons.append(f"{best.kind.replace('_', ' ')} on line {best.line}"
                         + (" (same line as domain)" if best.distance == 0 else
                            f" ({best.distance} lines from domain)" if best.distance is not None else ""))
        if len(sigs) > 1:
            a.reasons.append(f"{len(sigs)} secret indicators in file")
    else:
        internal = next((i for i in dom_lines
                         if any(INTERNAL_HOST.search(m.group(0)) for m in dom_re.finditer(lines[i]))), None)
        if internal is not None:
            a.category = "internal_reference"
            score = 25
            a.reasons.append("references internal-looking hostnames, no credentials found")
            sigs.append(Signal(internal + 1, "internal_hostname", 25, 0, redact(lines[internal], [])))
        else:
            score = 10
            a.reasons.append("domain mentioned; secret keyword not used as a credential")

    if VENDOR_PATH.search(path):
        score -= 25
        a.reasons.append("vendored/built third-party code")
    elif NOISY_PATH.search(path):
        score -= 20
        a.reasons.append("test/example/documentation file")
    elif CONFIG_PATH.search(path) and a.category == "credential":
        score += 10
        a.reasons.append("configuration or script file")
    if is_fork:
        score -= 10
        a.reasons.append("forked repository")
    if repo_is_client:
        score += 5
        a.reasons.append("repository belongs to the client's GitHub org")

    a.score = max(0, min(100, score))
    a.confidence = "high" if a.score >= 70 else "medium" if a.score >= 40 else "low"
    a.signals = [asdict(s) for s in sorted(sigs, key=adjusted, reverse=True)[:10]]
    return a
