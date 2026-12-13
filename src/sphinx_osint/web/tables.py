"""Table definitions for the web UI: each row has a stable key used for
exclusions (must match review.TABLES keys)."""

from __future__ import annotations

from collections import defaultdict

from ..models import Dataset
from ..review import service_key


def _subdomains(ds: Dataset):
    cols = ["Host", "Resolves", "IPs", "CNAME", "Ownership", "Provider", "Flags", "HTTP", "Sources"]
    rows = []
    for sd in sorted(ds.subdomains.values(), key=lambda s: (s.root, s.host)):
        ips = sd.a + sd.aaaa
        flags = []
        if sd.wildcard:
            flags.append("wildcard")
        if sd.takeover_candidate:
            flags.append(f"takeover? ({sd.takeover_candidate})")
        http = sd.http.get("https") if "status" in sd.http.get("https", {}) else sd.http.get("http", {})
        rows.append((sd.host, [
            sd.host, {True: "yes", False: "no", None: "-"}[sd.resolves], ", ".join(ips[:4]), ", ".join(sd.cname),
            ", ".join(sorted({ds.ips[i].ownership for i in ips if i in ds.ips})),
            ", ".join(sorted({ds.ips[i].provider for i in ips if i in ds.ips and ds.ips[i].provider})),
            ", ".join(flags), f"{http.get('status', '')} {http.get('title') or ''}".strip() if http else "",
            ", ".join(sorted(sd.sources)),
        ]))
    return cols, rows


def _ips(ds: Dataset):
    cols = ["IP", "Ownership", "Provider", "ASN", "Netblock / owner", "Hostnames", "Ports", "CVEs", "Sources"]
    return cols, [(a.ip, [
        a.ip, a.ownership, a.provider or "", f"{a.asn or ''} {a.asn_name or ''}".strip(),
        f"{a.netblock or ''} {a.rdap_org or ''}".strip(), ", ".join(sorted(a.hostnames)[:5]),
        ", ".join(map(str, a.ports)), len(a.vulns), ", ".join(sorted(a.sources)),
    ]) for a in sorted(ds.ips.values(), key=lambda a: (a.ownership, a.ip))]


def _services(ds: Dataset):
    cols = ["IP:Port", "Product", "Title / TLS CN", "Hostnames", "CVEs", "Last seen", "Source"]
    return cols, [(service_key(s), [
        f"{s.ip}:{s.port}/{s.transport}", f"{s.product or s.module or ''} {s.version or ''}".strip(),
        s.title or s.ssl_subject or "", ", ".join(s.hostnames[:4]), ", ".join(s.vulns[:8]),
        (s.timestamp or "")[:10], s.source,
    ]) for s in sorted(ds.services, key=lambda s: (s.ip, s.port))]


def _people(ds: Dataset):
    cols = ["Name", "Email", "Email status", "Position", "LinkedIn / profiles", "Breaches", "Sources"]

    def status(p):
        if not p.email:
            return ""
        s = "inferred" if p.email_inferred else (p.verification or "observed")
        return s + (" · stale" if p.stale else "") + (f" · seen {p.last_seen}" if p.last_seen else "")

    return cols, [(k, [
        p.name or "", p.email or "", status(p),
        p.position or "", " ".join(([p.linkedin] if p.linkedin else []) + p.profiles), p.in_breaches,
        ", ".join(sorted(p.sources)),
    ]) for k, p in sorted(ds.people.items(), key=lambda kv: ((kv[1].name or "~").lower(), kv[0]))]


def _breaches(ds: Dataset):
    cols = ["Email", "Records", "Breaches", "Plaintext pw", "Hash", "Usernames"]
    by = defaultdict(list)
    for b in ds.breaches:
        by[b.email].append(b)
    return cols, [(e, [
        e, len(rs), "; ".join(sorted({r.database_name or "Unknown" for r in rs})),
        "yes" if any(r.has_password for r in rs) else "", "yes" if any(r.has_hash for r in rs) else "",
        ", ".join(sorted({r.username for r in rs if r.username})),
    ]) for e, rs in sorted(by.items(), key=lambda kv: -len(kv[1]))]


def _dorks(ds: Dataset):
    cols = ["Category", "URL", "Title", "Snippet"]
    return cols, [(h.url, [h.category, h.url, h.title or "", (h.snippet or "")[:200]]) for h in ds.dorks]


def _code(ds: Dataset):
    cols = ["Confidence", "Score", "Repository / path", "URL", "Why", "Redacted preview"]
    return cols, [(c.url, [
        c.confidence + (" (client repo)" if c.client_repo else ""), c.score, f"{c.repo} / {c.path}", c.url,
        "; ".join(c.reasons), (f"L{c.signals[0]['line']}: {c.signals[0]['preview']}" if c.signals else ""),
    ]) for c in sorted(ds.code, key=lambda c: -c.score)]


def _urls(ds: Dataset):
    return ["Archived URL"], [(u, [u]) for u in ds.urls]


def _documents(ds: Dataset):
    cols = ["URL", "Author", "Last modified by", "Software", "Company", "Created"]
    return cols, [(d.url, [d.url, d.author or "", d.last_modified_by or "",
                           " / ".join(x for x in (d.creator_tool, d.producer) if x), d.company or "",
                           (d.created or "")[:19]]) for d in ds.documents]


TABLES = {
    "subdomains": ("Subdomains", _subdomains),
    "ips": ("IP addresses", _ips),
    "services": ("Services", _services),
    "people": ("People", _people),
    "breaches": ("Breached accounts", _breaches),
    "dorks": ("Dork results", _dorks),
    "code": ("Code leaks", _code),
    "documents": ("Documents", _documents),
    "urls": ("Archived URLs", _urls),
}
