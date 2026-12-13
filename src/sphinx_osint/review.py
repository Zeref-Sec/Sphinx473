"""Analyst review layer.

Exclusions (false positives) and finding edits are stored in review.json next
to sphinx.json. The raw dataset is never modified, so a review can be undone
and the audit trail (who excluded what, why) stays with the engagement.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path

from . import findings as findings_mod
from .models import Dataset, now_iso

TABLES = ("subdomains", "ips", "services", "people", "breaches", "dorks", "code", "urls", "documents")
FINDING_FIELDS = ("exclude", "severity", "title", "description", "impact", "recommendation", "notes")


def service_key(s) -> str:
    return f"{s.ip}:{s.port}/{s.transport}"


def empty_review() -> dict:
    return {"excluded": {t: {} for t in TABLES}, "findings": {}, "updated": None}


def load_review(outdir: Path) -> dict:
    p = Path(outdir) / "review.json"
    rv = empty_review()
    if p.is_file():
        data = json.loads(p.read_text(encoding="utf-8"))
        for t in TABLES:
            rv["excluded"][t] = data.get("excluded", {}).get(t, {})
        rv["findings"] = data.get("findings", {})
        rv["updated"] = data.get("updated")
    return rv


def save_review(outdir: Path, rv: dict) -> None:
    rv["updated"] = now_iso()
    (Path(outdir) / "review.json").write_text(json.dumps(rv, indent=2), encoding="utf-8")


def set_excluded(rv: dict, table: str, key: str, excluded: bool, reason: str = "") -> None:
    if table not in TABLES:
        raise ValueError(f"unknown table {table}")
    if excluded:
        rv["excluded"][table][key] = {"reason": reason, "at": now_iso()}
    else:
        rv["excluded"][table].pop(key, None)


def set_finding(rv: dict, original_title: str, **fields) -> None:
    cur = rv["findings"].setdefault(original_title, {})
    for k, v in fields.items():
        if k not in FINDING_FIELDS:
            continue
        if v in (None, "") and k != "exclude":
            cur.pop(k, None)
        else:
            cur[k] = v
    if not cur:
        rv["findings"].pop(original_title, None)


def apply_review(ds: Dataset, rv: dict) -> Dataset:
    """Return a filtered copy with findings regenerated and edits applied."""
    out = copy.deepcopy(ds)
    ex = rv["excluded"]

    for h in ex["subdomains"]:
        out.subdomains.pop(h, None)
    for a in out.ips.values():
        a.hostnames -= set(ex["subdomains"])
    for ip in ex["ips"]:
        out.ips.pop(ip, None)
    out.services = [s for s in out.services if s.ip in out.ips and service_key(s) not in ex["services"]]
    for s in out.services:
        s.hostnames = [h for h in s.hostnames if h not in ex["subdomains"]]

    excluded_emails = set(ex["breaches"])
    for k in ex["people"]:
        p = out.people.pop(k, None)
        if p and p.email:
            excluded_emails.add(p.email)
    out.breaches = [b for b in out.breaches if b.email not in excluded_emails]
    for p in out.people.values():
        if p.email in ex["breaches"]:
            p.in_breaches = 0

    out.dorks = [d for d in out.dorks if d.url not in ex["dorks"]]
    out.code = [c for c in out.code if c.url not in ex["code"]]
    out.urls = [u for u in out.urls if u not in ex["urls"]]
    out.documents = [d for d in out.documents if d.url not in ex["documents"]]

    out.findings = findings_mod.generate(out)
    apply_finding_edits(out, rv)
    return out


def apply_finding_edits(ds: Dataset, rv: dict) -> None:
    edits = rv.get("findings", {})
    kept = []
    for f in ds.findings:
        e = edits.get(f.title, {})
        if e.get("exclude"):
            continue
        for k in ("severity", "description", "impact", "recommendation"):
            if e.get(k):
                setattr(f, k, e[k])
        if e.get("notes"):
            f.evidence = f.evidence + [f"Analyst note: {e['notes']}"]
        if e.get("title"):
            f.title = e["title"]
        kept.append(f)
    kept.sort(key=lambda f: (findings_mod.SEV_ORDER.get(f.severity, 9), f.category, f.title))
    for i, f in enumerate(kept, 1):
        f.id = f"SPX-{i:03d}"
    ds.findings = kept
