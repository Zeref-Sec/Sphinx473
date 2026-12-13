"""Data model for everything Sphinx collects.

Every record keeps `sources` so each item in the report can be traced to
where it came from (and re-verified).
"""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path


def now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


@dataclass
class Subdomain:
    host: str
    root: str
    sources: set[str] = field(default_factory=set)
    a: list[str] = field(default_factory=list)
    aaaa: list[str] = field(default_factory=list)
    cname: list[str] = field(default_factory=list)
    resolves: bool | None = None  # None = not checked
    wildcard: bool = False
    takeover_candidate: str | None = None  # provider name if dangling CNAME
    http: dict = field(default_factory=dict)  # populated only with --active


@dataclass
class IPAsset:
    ip: str
    hostnames: set[str] = field(default_factory=set)
    asn: str | None = None
    asn_name: str | None = None
    netblock: str | None = None
    rdap_org: str | None = None
    country: str | None = None
    # client | third_party | cloud | cdn | unknown
    ownership: str = "unknown"
    provider: str | None = None
    ports: list[int] = field(default_factory=list)
    vulns: list[str] = field(default_factory=list)
    tags: list[str] = field(default_factory=list)
    shodan_last_update: str | None = None
    sources: set[str] = field(default_factory=set)


@dataclass
class Service:
    ip: str
    port: int
    transport: str = "tcp"
    product: str | None = None
    version: str | None = None
    module: str | None = None  # shodan module, e.g. "rdp", "https"
    hostnames: list[str] = field(default_factory=list)
    cpe: list[str] = field(default_factory=list)
    vulns: list[str] = field(default_factory=list)
    title: str | None = None
    ssl_subject: str | None = None
    ssl_expires: str | None = None
    banner: str | None = None  # truncated
    timestamp: str | None = None
    source: str = "shodan"


@dataclass
class Person:
    email: str | None
    name: str | None = None
    position: str | None = None
    department: str | None = None
    linkedin: str | None = None
    confidence: int | None = None
    sources: set[str] = field(default_factory=set)
    in_breaches: int = 0
    # True when the email was generated from the company's email pattern
    # rather than observed in a source. Report as "likely", not confirmed.
    email_inferred: bool = False
    profiles: list[str] = field(default_factory=list)  # GitHub etc.
    verification: str | None = None  # Hunter: valid | accept_all | unknown | invalid
    last_seen: str | None = None  # most recent date a source showed the address
    stale: bool = False  # address no longer on any page Hunter found it on


@dataclass
class BreachRecord:
    """Breach metadata only. Plaintext passwords and hashes are never stored."""

    email: str | None
    username: str | None
    name: str | None
    database_name: str | None
    has_password: bool = False
    has_hash: bool = False
    has_phone: bool = False
    has_address: bool = False
    has_ip: bool = False


@dataclass
class DorkHit:
    category: str
    dork: str
    url: str
    title: str | None = None
    snippet: str | None = None
    host: str | None = None
    provider: str | None = None


@dataclass
class CodeHit:
    repo: str
    path: str
    url: str
    query: str
    source: str = "github"
    # Context analysis (see code_analysis.py). Previews are redacted.
    score: int = 0
    confidence: str = "unscored"  # high | medium | low | unscored
    category: str = ""  # credential | internal_reference | mention | not_matched
    reasons: list[str] = field(default_factory=list)
    signals: list[dict] = field(default_factory=list)
    client_repo: bool = False
    fork: bool = False


@dataclass
class DocMeta:
    """Metadata pulled from a publicly hosted document."""

    url: str
    author: str | None = None
    last_modified_by: str | None = None
    creator_tool: str | None = None
    producer: str | None = None
    created: str | None = None
    modified: str | None = None
    title: str | None = None
    company: str | None = None


@dataclass
class Finding:
    id: str
    title: str
    severity: str  # critical | high | medium | low | info
    category: str
    description: str
    impact: str
    recommendation: str
    affected: list[str] = field(default_factory=list)
    evidence: list[str] = field(default_factory=list)
    references: list[str] = field(default_factory=list)


@dataclass
class CollectorRun:
    name: str
    status: str  # ok | skipped | error
    detail: str = ""
    count: int = 0
    started: str = field(default_factory=now_iso)


@dataclass
class Dataset:
    engagement: dict
    scope: dict
    generated: str = field(default_factory=now_iso)
    subdomains: dict[str, Subdomain] = field(default_factory=dict)
    ips: dict[str, IPAsset] = field(default_factory=dict)
    services: list[Service] = field(default_factory=list)
    dns: dict[str, dict] = field(default_factory=dict)
    whois: dict[str, dict] = field(default_factory=dict)
    people: dict[str, Person] = field(default_factory=dict)
    email_pattern: dict[str, str] = field(default_factory=dict)
    breaches: list[BreachRecord] = field(default_factory=list)
    dorks: list[DorkHit] = field(default_factory=list)
    code: list[CodeHit] = field(default_factory=list)
    urls: list[str] = field(default_factory=list)
    documents: list[DocMeta] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    runs: list[CollectorRun] = field(default_factory=list)

    # ---- helpers -------------------------------------------------------
    def add_subdomain(self, host: str, root: str, source: str) -> Subdomain:
        sd = self.subdomains.get(host)
        if sd is None:
            sd = self.subdomains[host] = Subdomain(host=host, root=root)
        sd.sources.add(source)
        return sd

    def add_ip(self, ip: str, source: str, hostname: str | None = None) -> IPAsset:
        asset = self.ips.get(ip)
        if asset is None:
            asset = self.ips[ip] = IPAsset(ip=ip)
        asset.sources.add(source)
        if hostname:
            asset.hostnames.add(hostname)
        return asset

    def add_person(self, email: str | None, source: str, **attrs) -> Person:
        """Add or merge a person. Matches on email first, then on normalised
        name, so a LinkedIn name and a Hunter email for the same person merge."""
        email = email.lower() if email else None
        name_key = norm_name(attrs.get("name"))
        p = self.people.get(email) if email else None
        if p is None and name_key:
            p = self.people.get(name_key) or next(
                (x for x in self.people.values() if norm_name(x.name) == name_key), None)
            if p is not None and email and p.email and p.email != email and not p.email_inferred:
                p = None  # same name, different confirmed email: two people
        if p is None:
            p = Person(email=email)
            self.people[email or name_key] = p
        elif email and (not p.email or p.email_inferred):
            # upgrade inferred/missing email to an observed one; re-key
            old = next(k for k, v in self.people.items() if v is p)
            del self.people[old]
            p.email, p.email_inferred = email, False
            self.people[email] = p
        p.sources.add(source)
        for k, v in attrs.items():
            if v and not getattr(p, k, None):
                setattr(p, k, v)
        return p

    # ---- serialisation -------------------------------------------------
    def to_dict(self) -> dict:
        return json.loads(json.dumps(asdict(self), default=_json_default))

    def save(self, path: Path) -> None:
        path.write_text(json.dumps(self.to_dict(), indent=2, sort_keys=False), encoding="utf-8")

    @classmethod
    def load(cls, path: Path) -> "Dataset":
        d = json.loads(path.read_text(encoding="utf-8"))
        ds = cls(engagement=d["engagement"], scope=d["scope"], generated=d.get("generated", now_iso()))
        ds.subdomains = {k: Subdomain(**{**v, "sources": set(v["sources"])}) for k, v in d["subdomains"].items()}
        ds.ips = {
            k: IPAsset(**{**v, "hostnames": set(v["hostnames"]), "sources": set(v["sources"])})
            for k, v in d["ips"].items()
        }
        ds.services = [Service(**s) for s in d["services"]]
        ds.dns = d["dns"]
        ds.whois = d["whois"]
        ds.people = {k: Person(**{**v, "sources": set(v["sources"])}) for k, v in d["people"].items()}
        ds.email_pattern = d.get("email_pattern", {})
        ds.breaches = [BreachRecord(**b) for b in d["breaches"]]
        ds.dorks = [DorkHit(**x) for x in d["dorks"]]
        ds.code = [CodeHit(**x) for x in d["code"]]
        ds.urls = d.get("urls", [])
        ds.documents = [DocMeta(**x) for x in d.get("documents", [])]
        ds.findings = [Finding(**f) for f in d["findings"]]
        ds.runs = [CollectorRun(**r) for r in d["runs"]]
        return ds


def norm_name(name: str | None) -> str | None:
    if not name:
        return None
    parts = "".join(c if c.isalpha() or c.isspace() else " " for c in name.lower()).split()
    return " ".join(parts) or None


def _json_default(o):
    if isinstance(o, set):
        return sorted(o)
    raise TypeError(f"not serialisable: {type(o)}")
