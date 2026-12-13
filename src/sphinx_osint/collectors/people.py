"""People & credential exposure: Hunter.io, DeHashed (metadata only),
GitHub code search, and manual CSV import (e.g. LinkedIn research done by
hand - automated LinkedIn scraping breaches its terms and is not included).
"""

from __future__ import annotations

import csv
import logging
from pathlib import Path

from ..models import BreachRecord, CodeHit, Dataset
from .base import Collector

log = logging.getLogger("sphinx")


class Hunter(Collector):
    name = "hunter"
    phase = "people"
    requires = ("HUNTER_API_KEY",)

    def collect(self) -> int:
        added = 0
        for dom in self.cfg.email_domains:
            offset, limit = 0, 100
            for _ in range(20):
                r = self.http.get(
                    "https://api.hunter.io/v2/domain-search",
                    params={"domain": dom, "api_key": self.cfg.key("HUNTER_API_KEY"), "limit": limit, "offset": offset},
                )
                if r.status_code == 400 and offset:
                    break  # plan limit on pagination
                r.raise_for_status()
                body = r.json()
                data = body.get("data", {})
                self.save(f"{dom}_{offset}", body, {"domain": dom, "offset": offset})
                if data.get("pattern"):
                    self.ds.email_pattern[dom] = f"{data['pattern']}@{dom}"
                emails = data.get("emails", [])
                for e in emails:
                    email = (e.get("value") or "").lower()
                    if not self.scope.email_in_scope(email):
                        continue
                    name = " ".join(x for x in (e.get("first_name"), e.get("last_name")) if x) or None
                    self.ds.add_person(
                        email, "hunter", name=name, position=e.get("position"),
                        department=e.get("department"), linkedin=e.get("linkedin"),
                        confidence=e.get("confidence"),
                    )
                    added += 1
                total = (body.get("meta") or {}).get("results", 0)
                offset += limit
                if not emails or offset >= total:
                    break
        return added


# Fields removed before anything is stored or archived.
_SECRET_FIELDS = {"password", "hashed_password", "hash", "salt"}


def _first(v):
    if isinstance(v, list):
        return v[0] if v else None
    return v or None


def _all(v) -> list:
    if v is None or v == "":
        return []
    return v if isinstance(v, list) else [v]


def redact_entry(e: dict) -> dict:
    """Drop secret fields, replace with presence flags."""
    out = {k: v for k, v in e.items() if k not in _SECRET_FIELDS}
    out["has_password"] = any(_all(e.get("password")))
    out["has_hash"] = any(_all(e.get("hashed_password")) + _all(e.get("hash")))
    return out


class DeHashed(Collector):
    """DeHashed v2 API. Plaintext passwords and hashes are stripped in memory
    before saving evidence; only presence flags are kept."""

    name = "dehashed"
    phase = "people"
    requires = ("DEHASHED_API_KEY",)
    endpoint = "https://api.dehashed.com/v2/search"

    def collect(self) -> int:
        cap = self.cfg.options.dehashed_max_results
        headers = {"Dehashed-Api-Key": self.cfg.key("DEHASHED_API_KEY"), "Content-Type": "application/json"}
        seen = set()
        for dom in self.cfg.email_domains:
            size = min(cap, 10000)
            page = 1
            fetched = 0
            while fetched < cap:
                body = {"query": f"domain:{dom}", "page": page, "size": size, "de_dupe": True}
                r = self.http.post(self.endpoint, json=body, headers=headers)
                if r.status_code in (401, 403):
                    raise RuntimeError(f"DeHashed rejected the API key ({r.status_code}): {r.text[:150]}")
                r.raise_for_status()
                data = r.json()
                entries = [redact_entry(e) for e in data.get("entries") or []]
                self.save(f"{dom}_p{page}", {"total": data.get("total"), "entries": entries}, body)
                for e in entries:
                    rec = self._to_record(e)
                    if rec is None:
                        continue
                    key = (rec.email, rec.username, rec.database_name)
                    if key in seen:
                        continue
                    seen.add(key)
                    self.ds.breaches.append(rec)
                fetched += len(entries)
                if not entries or fetched >= (data.get("total") or 0) or page * size >= 10000:
                    break
                page += 1
        _link_breaches_to_people(self.ds)
        return len(self.ds.breaches)

    def _to_record(self, e: dict) -> BreachRecord | None:
        emails = [x.lower() for x in _all(e.get("email")) if x]
        email = next((x for x in emails if self.scope.email_in_scope(x)), None)
        if email is None:
            return None  # domain: query can match loosely - enforce scope
        return BreachRecord(
            email=email,
            username=_first(e.get("username")),
            name=_first(e.get("name")),
            database_name=_first(e.get("database_name")),
            has_password=bool(e.get("has_password")),
            has_hash=bool(e.get("has_hash")),
            has_phone=bool(_all(e.get("phone"))),
            has_address=bool(_all(e.get("address"))),
            has_ip=bool(_all(e.get("ip_address"))),
        )


def _link_breaches_to_people(ds: Dataset) -> None:
    counts: dict[str, int] = {}
    names: dict[str, str] = {}
    for b in ds.breaches:
        if b.email:
            counts[b.email] = counts.get(b.email, 0) + 1
            if b.name:
                names.setdefault(b.email, b.name)
    for email, n in counts.items():
        p = ds.add_person(email, "dehashed", name=names.get(email))
        p.in_breaches = n


class GitHubCode(Collector):
    """GitHub code search for the client's domains next to secret-ish words.
    Returns file locations only - review each manually."""

    name = "github"
    phase = "people"
    requires = ("GITHUB_TOKEN",)
    TERMS = ["password", "passwd", "secret", "api_key", "apikey", "token", "smtp", "jdbc", "BEGIN RSA PRIVATE KEY"]

    def collect(self) -> int:
        import time

        headers = {
            "Authorization": f"Bearer {self.cfg.key('GITHUB_TOKEN')}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        }
        seen = {h.url for h in self.ds.code}
        for dom in self.cfg.domains:
            for term in self.TERMS:
                q = f'"{dom}" {term}'
                r = self.http.get("https://api.github.com/search/code", params={"q": q, "per_page": 100}, headers=headers)
                if r.status_code == 403 and "rate limit" in r.text.lower():
                    log.warning("github: rate limited, sleeping 60s")
                    time.sleep(60)
                    r = self.http.get("https://api.github.com/search/code", params={"q": q, "per_page": 100}, headers=headers)
                r.raise_for_status()
                data = r.json()
                items = data.get("items", [])
                self.save(q, [{"repo": i["repository"]["full_name"], "path": i["path"], "url": i["html_url"]} for i in items])
                for i in items:
                    if i["html_url"] in seen:
                        continue
                    seen.add(i["html_url"])
                    self.ds.code.append(CodeHit(repo=i["repository"]["full_name"], path=i["path"], url=i["html_url"], query=q))
                time.sleep(6.5)  # code search: 10 req/min
        return len(self.ds.code)


def import_people_csv(ds: Dataset, path: Path, scope) -> int:
    """Merge staff from a CSV. Accepts our template (name,email,position,
    department,linkedin) and CrossLinked's names.csv (Name,Title,URL)."""
    n = 0
    with open(path, newline="", encoding="utf-8-sig") as fh:
        for row in csv.DictReader(fh):
            row = {k.strip().lower(): (v or "").strip() for k, v in row.items() if k}
            email = row.get("email", "").lower() or None
            if email and not scope.email_in_scope(email):
                log.warning("skipping out-of-scope email %s", email)
                continue
            name = row.get("name") or row.get("full name") or None
            if not email and not name:
                continue
            url = row.get("linkedin") or row.get("url") or ""
            ds.add_person(
                email, "manual", name=name, position=row.get("position") or row.get("title") or None,
                department=row.get("department") or None,
                linkedin=url if "linkedin.com" in url else None,
            )
            n += 1
    return n


def import_harvester_json(ds: Dataset, path: Path, scope) -> int:
    """Merge theHarvester JSON output (-f out -> out.json): emails, hosts and
    any people/LinkedIn name lists it contains. Scope is enforced."""
    import json

    from ..scope import normalise_host

    data = json.loads(Path(path).read_text(encoding="utf-8"))
    n = 0
    for e in data.get("emails", []) or []:
        if scope.email_in_scope(e):
            ds.add_person(e.lower(), "theharvester")
            n += 1
    for key in ("linkedin_people", "people", "names"):
        for nm in data.get(key, []) or []:
            if isinstance(nm, str) and len(nm.split()) >= 2:
                ds.add_person(None, "theharvester", name=nm.strip())
                n += 1
    for h in data.get("hosts", []) or []:
        host = normalise_host(str(h).split(":", 1)[0])
        if host and scope.host_in_scope(host):
            ds.add_subdomain(host, scope.root_for(host), "theharvester")
            n += 1
    return n


def import_lines(ds: Dataset, path: Path, scope) -> int:
    """One email or full name per line (e.g. CrossLinked names.txt)."""
    n = 0
    for line in Path(path).read_text(encoding="utf-8-sig").splitlines():
        v = line.strip()
        if not v or v.startswith("#"):
            continue
        if "@" in v:
            if scope.email_in_scope(v):
                ds.add_person(v.lower(), "manual")
                n += 1
        elif len(v.split()) >= 2:
            ds.add_person(None, "manual", name=v)
            n += 1
    return n


def import_file(ds: Dataset, path: Path, scope, fmt: str = "auto") -> int:
    path = Path(path)
    if fmt == "auto":
        suffix = path.suffix.lower()
        fmt = {"json": "harvester", ".json": "harvester", ".csv": "csv"}.get(suffix, "lines")
    return {"csv": import_people_csv, "harvester": import_harvester_json, "lines": import_lines}[fmt](ds, path, scope)
