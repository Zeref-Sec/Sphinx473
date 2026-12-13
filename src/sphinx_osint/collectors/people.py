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
    """Hunter.io domain search.

    Free plans cap limit+offset at 10 (larger requests return a
    pagination_error), and each request of up to 10 results costs a search
    credit - so we start at the plan's page size and stop at
    options.hunter_max_results. Generic mailboxes (info@, sales@) are kept out
    of the staff list; Hunter's verification status and last-seen date are
    recorded so stale addresses can be spotted."""

    name = "hunter"
    phase = "people"
    requires = ("HUNTER_API_KEY",)
    API = "https://api.hunter.io/v2/domain-search"

    def _get(self, params: dict):
        r = self.http.get(self.API, params={**params, "api_key": self.cfg.key("HUNTER_API_KEY")})
        if r.status_code >= 400:
            try:
                err = (r.json().get("errors") or [{}])[0]
            except ValueError:
                err = {}
            return None, r.status_code, err.get("id", ""), err.get("details") or r.text[:200]
        return r.json(), r.status_code, "", ""

    def collect(self) -> int:
        from .base import Skip

        cap = max(1, self.cfg.options.hunter_max_results)
        added = generic = 0
        for dom in self.cfg.email_domains:
            limit, offset = min(100, cap), 0
            while offset < cap:
                body, status, err_id, details = self._get({"domain": dom, "limit": limit, "offset": offset})
                if body is None:
                    if err_id == "pagination_error" or (status == 400 and "limit" in details.lower()):
                        if offset == 0 and limit > 10:
                            log.info("hunter: plan limits results per domain; retrying with limit=10")
                            limit = 10
                            continue
                        self.note(f"{dom}: plan result limit reached at {offset}")
                        break
                    if status == 401:
                        raise RuntimeError(f"Hunter rejected the API key: {details}")
                    if status == 403 or err_id in ("usage_exceeded", "too_many_requests"):
                        if added:
                            self.note(f"stopped: {details}")
                            return added
                        raise Skip(f"Hunter: {details}")
                    raise RuntimeError(f"Hunter error {status} {err_id}: {details}")
                data = body.get("data", {})
                self.save(f"{dom}_{offset}", body, {"domain": dom, "offset": offset, "limit": limit})
                if data.get("pattern"):
                    self.ds.email_pattern[dom] = f"{data['pattern']}@{dom}"
                emails = data.get("emails", [])
                for e in emails:
                    email = (e.get("value") or "").lower()
                    if not self.scope.email_in_scope(email):
                        continue
                    if e.get("type") == "generic" and not (e.get("first_name") or e.get("last_name")):
                        generic += 1
                        continue
                    name = " ".join(x for x in (e.get("first_name"), e.get("last_name")) if x) or None
                    srcs = e.get("sources") or []
                    last_seen = max((x.get("last_seen_on") or "" for x in srcs), default="") or None
                    p = self.ds.add_person(
                        email, "hunter", name=name, position=e.get("position"),
                        department=e.get("department"), linkedin=e.get("linkedin"),
                        confidence=e.get("confidence"),
                        verification=(e.get("verification") or {}).get("status"), last_seen=last_seen,
                    )
                    if srcs and not any(x.get("still_on_page") for x in srcs):
                        p.stale = True
                    added += 1
                total = (body.get("meta") or {}).get("results", 0)
                offset += limit
                if not emails or offset >= total:
                    break
        if generic:
            self.note(f"{generic} generic mailbox(es) (info@, sales@...) not counted as staff")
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
    """GitHub code search for the client's domains next to secret keywords.

    Code search tokenises queries, so raw hits are noisy (README sentences,
    unrelated libraries, split tokens). Every matched file is fetched once and
    scored by code_analysis.analyse(): exact domain present, real secret
    formats/assignments, distance between them, file type. File contents and
    secret values are never stored - only redacted previews."""

    name = "github"
    phase = "people"
    requires = ("GITHUB_TOKEN",)
    TERMS = ["password", "passwd", "secret", "api_key", "apikey", "token", "smtp", "jdbc", "connectionstring",
             "PRIVATE KEY"]
    MAX_FILE_BYTES = 1_000_000

    def _headers(self, accept="application/vnd.github+json"):
        return {"Authorization": f"Bearer {self.cfg.key('GITHUB_TOKEN')}", "Accept": accept,
                "X-GitHub-Api-Version": "2022-11-28"}

    def _search(self, q: str) -> list[dict]:
        import time

        items = []
        for page in range(1, 4):  # up to 300 results per query
            for attempt in range(3):
                r = self.http.get("https://api.github.com/search/code",
                                  params={"q": q, "per_page": 100, "page": page}, headers=self._headers())
                if r.status_code in (403, 429) and ("rate limit" in r.text.lower() or "secondary" in r.text.lower()):
                    wait = int(r.headers.get("Retry-After") or 60)
                    log.warning("github: rate limited, waiting %ss", wait)
                    time.sleep(min(wait, 120))
                    continue
                break
            if r.status_code == 422:  # query rejected / past result window
                break
            r.raise_for_status()
            batch = r.json().get("items", [])
            items += batch
            time.sleep(6.5)  # code search: 10 requests/min
            if len(batch) < 100:
                break
        return items

    def _fetch(self, item: dict) -> str | None:
        """Raw file content via the contents API (pinned to the matched commit)."""
        r = self.http.get(item["url"], headers=self._headers("application/vnd.github.raw+json"), stream=True)
        if r.status_code != 200:
            return None
        buf = bytearray()
        for chunk in r.iter_content(65536):
            buf += chunk
            if len(buf) > self.MAX_FILE_BYTES:
                return None
        if b"\x00" in buf[:8000]:
            return None  # binary
        return buf.decode("utf-8", "replace")

    def collect(self) -> int:
        from ..code_analysis import analyse

        client_orgs = {o.lower() for o in self.cfg.github_orgs}
        found: dict[str, tuple[dict, str]] = {}
        for dom in self.cfg.domains:
            for term in self.TERMS:
                q = f'"{dom}" "{term}"' if " " in term else f'"{dom}" {term}'
                items = self._search(q)
                self.save(q, [{"repo": i["repository"]["full_name"], "path": i["path"], "url": i["html_url"]}
                              for i in items])
                for i in items:
                    found.setdefault(i["html_url"], (i, q))
        already = {h.url for h in self.ds.code}
        todo = [(i, q) for url, (i, q) in found.items() if url not in already]
        log.info("github: scoring %d unique files", len(todo))

        def work(pair):
            item, q = pair
            text = self._fetch(item)
            repo = item["repository"]
            hit = CodeHit(repo=repo["full_name"], path=item["path"], url=item["html_url"], query=q,
                          client_repo=repo["owner"]["login"].lower() in client_orgs, fork=bool(repo.get("fork")))
            if text is None:
                hit.confidence, hit.reasons = "unscored", ["file could not be fetched (binary, too large or removed)"]
                return hit
            a = analyse(text, self.cfg.domains, item["path"], hit.client_repo, hit.fork)
            hit.score, hit.confidence, hit.category = a.score, a.confidence, a.category
            hit.reasons, hit.signals = a.reasons, a.signals
            return hit

        for _, hit in self.parallel(work, todo, threads=4):
            if hit is not None:
                self.ds.code.append(hit)
        self.ds.code.sort(key=lambda h: -h.score)
        self.save("scored", [{"url": h.url, "score": h.score, "confidence": h.confidence, "reasons": h.reasons,
                              "signals": h.signals} for h in self.ds.code])
        return sum(1 for h in self.ds.code if h.confidence in ("high", "medium"))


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


def _sniff(path: Path) -> str:
    if path.suffix.lower() == ".gz":
        return "shodan"
    if path.suffix.lower() == ".csv":
        return "csv"
    if path.suffix.lower() in (".json", ".jsonl"):
        head = path.read_text(encoding="utf-8", errors="replace")[:4000]
        return "shodan" if '"ip_str"' in head else "harvester"
    return "lines"


def import_file(ds: Dataset, path: Path, scope, fmt: str = "auto") -> int:
    from .shodan_ import import_shodan_file

    path = Path(path)
    if fmt == "auto":
        fmt = _sniff(path)
    return {"csv": import_people_csv, "harvester": import_harvester_json, "lines": import_lines,
            "shodan": import_shodan_file}[fmt](ds, path, scope)
