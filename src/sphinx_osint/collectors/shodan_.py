"""Shodan: subdomain data, per-host service data, and cert/hostname search.

Shodan data is historical (crawled), so every service carries its Shodan
timestamp. CVEs from Shodan are version-inferred, not confirmed.

Plan notes: host lookups (/shodan/host/{ip}) work on any key and cost no
credits. Search with filters and /dns/domain need a membership/paid plan and
consume query credits. A pre-flight /api-info call checks the plan so that
search is skipped with a clear reason instead of failing.
"""

from __future__ import annotations

import gzip
import json
import logging
import re
import time
from pathlib import Path

import requests

from ..models import Dataset, Service
from ..scope import is_public_ip
from .base import Collector, Skip

log = logging.getLogger("sphinx")

API = "https://api.shodan.io"
_HOSTNAME = re.compile(r"(?:\*\.)?(?:[a-z0-9-]+\.)+[a-z]{2,63}", re.I)


class ShodanError(RuntimeError):
    def __init__(self, status: int | None, message: str):
        super().__init__(f"Shodan {status or ''}: {message}".replace("  ", " "))
        self.status = status
        self.message = message


def _error_message(r: requests.Response) -> str:
    try:
        return r.json().get("error") or r.text[:200]
    except ValueError:
        return r.text[:200] or r.reason


# ------------------------------------------------------- shared helpers
def ingest_banner(b: dict, source: str) -> Service:
    ssl = b.get("ssl") or {}
    cert = ssl.get("cert") or {}
    http = b.get("http") or {}
    vulns = b.get("vulns") or {}
    return Service(
        ip=b.get("ip_str"),
        port=int(b.get("port", 0)),
        transport=b.get("transport", "tcp"),
        product=b.get("product"),
        version=b.get("version"),
        module=(b.get("_shodan") or {}).get("module"),
        hostnames=b.get("hostnames", []),
        cpe=b.get("cpe23") or b.get("cpe") or [],
        vulns=sorted(vulns.keys()) if isinstance(vulns, dict) else list(vulns),
        title=http.get("title"),
        ssl_subject=(cert.get("subject") or {}).get("CN"),
        ssl_expires=cert.get("expires"),
        banner=(b.get("data") or "")[:400],
        timestamp=b.get("timestamp"),
        source=source,
    )


def cert_names(b: dict) -> list[str]:
    cert = (b.get("ssl") or {}).get("cert") or {}
    names = [(cert.get("subject") or {}).get("CN", "")]
    for ext in cert.get("extensions", []) or []:
        if ext.get("name") == "subjectAltName":
            # Shodan stores the raw extension; pull anything hostname-shaped out of it.
            names += _HOSTNAME.findall(str(ext.get("data", "")))
    return [n for n in names if n]


def attributable(b: dict, scope, allow_org: bool) -> str | None:
    """Why this banner belongs to the client, or None. Strict on purpose:
    shared hosting/CDN results that merely mention the domain are dropped."""
    if any(scope.host_in_scope(h) for h in b.get("hostnames", []) or []):
        return "hostname"
    if any(scope.host_in_scope(n) for n in cert_names(b)):
        return "tls_certificate"
    if scope.ip_in_netblocks(b.get("ip_str", "")):
        return "netblock"
    if allow_org and scope.org_matches(b.get("org")):
        return "org"
    return None


def merge_banner(ds: Dataset, scope, b: dict, source: str, known: set, add_host) -> bool:
    ip = b.get("ip_str")
    if not ip:
        return False
    asset = ds.add_ip(ip, source)
    for h in b.get("hostnames", []) or []:
        if scope.host_in_scope(h):
            add_host(h, source)
            asset.hostnames.add(h.lower())
    key = (ip, b.get("port"))
    if key in known:
        return False
    known.add(key)
    ds.services.append(ingest_banner(b, source))
    return True


# ------------------------------------------------------- collectors
class _ShodanBase(Collector):
    requires = ("SHODAN_API_KEY",)
    _last = 0.0
    _info_cache: dict[str, dict] = {}

    def call(self, path: str, **params) -> dict | None:
        """GET with 1 req/s pacing. Returns JSON, None on 404, raises ShodanError
        carrying Shodan's own error message."""
        wait = 1.05 - (time.monotonic() - _ShodanBase._last)
        if wait > 0:
            time.sleep(wait)
        _ShodanBase._last = time.monotonic()
        params["key"] = self.cfg.key("SHODAN_API_KEY")
        try:
            r = self.http.get(API + path, params=params, timeout=60)
        except requests.exceptions.RetryError:
            raise ShodanError(503, "kept returning server errors (Shodan search timeouts are common "
                                   "for broad queries - retry later or narrow the query)") from None
        if r.status_code == 404:
            return None
        if r.status_code >= 400:
            raise ShodanError(r.status_code, _error_message(r))
        return r.json()

    def api_info(self) -> dict:
        k = self.cfg.key("SHODAN_API_KEY")
        if k not in _ShodanBase._info_cache:
            info = self.call("/api-info") or {}
            _ShodanBase._info_cache[k] = info
            log.info("shodan: plan=%s query_credits=%s scan_credits=%s", info.get("plan"),
                     info.get("query_credits"), info.get("scan_credits"))
            self.save("api_info", info)
        return _ShodanBase._info_cache[k]

    def require_search(self, what: str) -> dict:
        try:
            info = self.api_info()
        except ShodanError as exc:
            if exc.status == 401:
                raise ShodanError(401, "API key rejected - check SHODAN_API_KEY (Settings > API keys > Test)") from None
            raise
        if (info.get("query_credits") or 0) <= 0:
            raise Skip(f"{what} needs Shodan query credits; plan '{info.get('plan')}' has "
                       f"{info.get('query_credits', 0)} left (host lookups still run)")
        return info


class ShodanDNS(_ShodanBase):
    """Shodan's passive DNS view of each root domain (1 query credit each)."""

    name = "shodan_dns"
    phase = "enum"

    def collect(self) -> int:
        self.require_search("Shodan DNS")
        added = 0
        for root in self.cfg.domains:
            try:
                data = self.call(f"/dns/domain/{root}") or {}
            except ShodanError as exc:
                if exc.status in (401, 403):
                    raise Skip(f"Shodan DNS not available on this plan: {exc.message}") from None
                self.note(f"{root}: {exc.message}")
                continue
            self.save(root, data)
            for sub in data.get("subdomains", []):
                added += self.add_host(f"{sub}.{root}" if sub else root)
        return added


class ShodanHosts(_ShodanBase):
    """Host lookup for every attributed IP (CDN edges are skipped - their
    open ports belong to the CDN, not the client). Free on every plan."""

    name = "shodan_hosts"
    phase = "services"

    def collect(self) -> int:
        count, failures = 0, 0
        targets = [a for a in self.ds.ips.values() if a.ownership != "cdn" and is_public_ip(a.ip)]
        log.info("shodan: looking up %d hosts (skipping CDN edges)", len(targets))
        for asset in targets:
            try:
                d = self.call(f"/shodan/host/{asset.ip}")
            except ShodanError as exc:
                if exc.status == 401:
                    raise ShodanError(401, "API key rejected - check SHODAN_API_KEY") from None
                failures += 1
                log.warning("shodan: %s failed: %s", asset.ip, exc.message)
                if failures >= 10 and failures > count:
                    raise
                continue
            if d is None:
                continue
            self.save(asset.ip, d)
            asset.ports = sorted(d.get("ports", []))
            asset.vulns = sorted(d.get("vulns", []))
            asset.tags = d.get("tags", [])
            asset.shodan_last_update = d.get("last_update")
            asset.country = asset.country or d.get("country_code")
            asset.sources.add("shodan")
            for b in d.get("data", []):
                self.ds.services.append(ingest_banner(b, "shodan_host"))
                count += 1
            for h in d.get("hostnames", []):
                self.add_host(h, "shodan_host")
        if failures:
            self.note(f"{failures} host lookup(s) failed")
        return count


class ShodanSearch(_ShodanBase):
    """Find client hosts Shodan knows about that DNS enumeration missed:
    hostname matches, TLS certificates naming the domain, and (if org names
    are configured) the client's registered org.

    Each query's first page costs 1 query credit with filters; further pages
    1 credit per 100 results. Results are kept only when they can be
    attributed to the client (in-scope hostname, cert name, netblock, org)."""

    name = "shodan_search"
    phase = "services"
    MAX_PAGES = 3

    def queries(self) -> list[str]:
        qs = []
        for root in self.cfg.domains:
            qs += [f"hostname:{root}", f'ssl.cert.subject.cn:"{root}"', f'ssl:"{root}"']
        qs += [f'org:"{org}"' for org in self.cfg.org_names]
        return qs

    def collect(self) -> int:
        info = self.require_search("Shodan search")
        budget = int(info.get("query_credits") or 0)
        known = {(s.ip, s.port) for s in self.ds.services}
        added, ok, errors = 0, 0, []
        for q in self.queries():
            for page in range(1, self.MAX_PAGES + 1):
                if budget <= 0:
                    self.note("stopped: out of query credits")
                    return added
                try:
                    data = self.call("/shodan/host/search", query=q, page=page, minify="false")
                except ShodanError as exc:
                    if exc.status in (401, 403):
                        raise Skip(f"Shodan search not permitted on this plan: {exc.message}") from None
                    errors.append(f"{q}: {exc.message}")
                    log.warning("shodan search '%s' failed: %s", q, exc.message)
                    break  # next query
                budget -= 1
                ok += 1
                data = data or {}
                matches = data.get("matches", [])
                self.save(f"{q}_p{page}", {"total": data.get("total"), "matches": matches})
                for b in matches:
                    why = attributable(b, self.scope, allow_org=q.startswith("org:"))
                    if why and merge_banner(self.ds, self.scope, b, "shodan_search", known, self.add_host):
                        added += 1
                if page * 100 >= (data.get("total") or 0):
                    break
        if errors:
            self.note(f"{len(errors)} query error(s): " + " | ".join(errors[:3]))
            if not ok:
                raise ShodanError(None, "all searches failed - " + errors[0])
        return added


# ------------------------------------------------------- import
def import_shodan_file(ds: Dataset, path: Path, scope) -> int:
    """Import `shodan download` output (.json.gz or JSON lines) or a saved
    /shodan/host/search response. Same attribution rules as ShodanSearch."""
    path = Path(path)
    opener = gzip.open if path.suffix == ".gz" else open
    banners: list[dict] = []
    with opener(path, "rt", encoding="utf-8") as fh:
        text = fh.read()
    stripped = text.lstrip()
    if stripped.startswith("{") and '"matches"' in stripped[:2000]:
        banners = json.loads(text).get("matches", [])
    else:
        for line in text.splitlines():
            line = line.strip()
            if line:
                try:
                    banners.append(json.loads(line))
                except json.JSONDecodeError:
                    continue
    known = {(s.ip, s.port) for s in ds.services}

    def add_host(h, source):
        from ..scope import normalise_host

        host = normalise_host(h)
        if host and scope.host_in_scope(host):
            ds.add_subdomain(host, scope.root_for(host), source)

    n = 0
    for b in banners:
        if attributable(b, scope, allow_org=True) and merge_banner(ds, scope, b, "shodan_import", known, add_host):
            n += 1
    return n
