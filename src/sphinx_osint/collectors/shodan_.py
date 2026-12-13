"""Shodan: subdomain data, per-host service data, and cert/hostname search.

Shodan data is historical (crawled), so every service carries its Shodan
timestamp. CVEs from Shodan are version-inferred, not confirmed.
"""

from __future__ import annotations

import logging
import time

from ..models import Service
from ..scope import is_public_ip
from .base import Collector

log = logging.getLogger("sphinx")

API = "https://api.shodan.io"


class _ShodanBase(Collector):
    requires = ("SHODAN_API_KEY",)
    _last = 0.0

    def get(self, path: str, **params):
        # Shodan allows ~1 req/s; keep it serial and polite.
        wait = 1.05 - (time.monotonic() - _ShodanBase._last)
        if wait > 0:
            time.sleep(wait)
        _ShodanBase._last = time.monotonic()
        params["key"] = self.cfg.key("SHODAN_API_KEY")
        return self.http.get(API + path, params=params)

    def ingest_banner(self, b: dict, source: str) -> Service:
        ssl = b.get("ssl") or {}
        cert = ssl.get("cert") or {}
        http = b.get("http") or {}
        vulns = b.get("vulns") or {}
        svc = Service(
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
        return svc


class ShodanDNS(_ShodanBase):
    """Shodan's passive DNS view of each root domain."""

    name = "shodan_dns"
    phase = "enum"

    def collect(self) -> int:
        added = 0
        for root in self.cfg.domains:
            r = self.get(f"/dns/domain/{root}")
            if r.status_code in (401, 403):
                raise RuntimeError(f"Shodan DNS not permitted for this key ({r.status_code})")
            r.raise_for_status()
            data = r.json()
            self.save(root, data)
            for sub in data.get("subdomains", []):
                added += self.add_host(f"{sub}.{root}" if sub else root)
        return added


class ShodanHosts(_ShodanBase):
    """Host lookup for every attributed IP (CDN edges are skipped - their
    open ports belong to the CDN, not the client)."""

    name = "shodan_hosts"
    phase = "services"

    def collect(self) -> int:
        count = 0
        targets = [a for a in self.ds.ips.values() if a.ownership != "cdn" and is_public_ip(a.ip)]
        log.info("shodan: looking up %d hosts (skipping CDN edges)", len(targets))
        for asset in targets:
            r = self.get(f"/shodan/host/{asset.ip}")
            if r.status_code == 404:
                continue
            if r.status_code in (401, 403):
                raise RuntimeError(f"Shodan rejected key ({r.status_code})")
            r.raise_for_status()
            d = r.json()
            self.save(asset.ip, d)
            asset.ports = sorted(d.get("ports", []))
            asset.vulns = sorted(d.get("vulns", []))
            asset.tags = d.get("tags", [])
            asset.shodan_last_update = d.get("last_update")
            asset.country = asset.country or d.get("country_code")
            asset.sources.add("shodan")
            for b in d.get("data", []):
                self.ds.services.append(self.ingest_banner(b, "shodan_host"))
                count += 1
            for h in d.get("hostnames", []):
                self.add_host(h, "shodan_host")
        return count


class ShodanSearch(_ShodanBase):
    """Find client hosts Shodan knows about that DNS enumeration missed:
    hostname matches, TLS certificates naming the domain, and (if org names
    are configured) the client's registered org. Uses query credits.

    Results are kept only when they can be attributed to the client:
    an in-scope hostname, an in-scope cert CN/SAN, or an org match."""

    name = "shodan_search"
    phase = "services"

    def collect(self) -> int:
        queries = []
        for root in self.cfg.domains:
            queries += [f"hostname:{root}", f"ssl.cert.subject.cn:{root}"]
        for org in self.cfg.org_names:
            queries.append(f'org:"{org}"')

        known = {(s.ip, s.port) for s in self.ds.services}
        added = 0
        for q in queries:
            for page in range(1, 6):
                r = self.get("/shodan/host/search", query=q, page=page)
                if r.status_code in (401, 403):
                    raise RuntimeError("Shodan search requires a paid membership / query credits")
                r.raise_for_status()
                data = r.json()
                matches = data.get("matches", [])
                self.save(f"{q}_p{page}", {"total": data.get("total"), "matches": matches})
                for b in matches:
                    if not self._attributable(b, q):
                        continue
                    ip = b.get("ip_str")
                    asset = self.ds.add_ip(ip, "shodan_search")
                    for h in b.get("hostnames", []):
                        if self.add_host(h, "shodan_search") or self.scope.host_in_scope(h):
                            asset.hostnames.add(h.lower())
                    if (ip, b.get("port")) not in known:
                        self.ds.services.append(self.ingest_banner(b, "shodan_search"))
                        known.add((ip, b.get("port")))
                        added += 1
                if page * 100 >= (data.get("total") or 0):
                    break
        return added

    def _attributable(self, b: dict, q: str) -> bool:
        if any(self.scope.host_in_scope(h) for h in b.get("hostnames", [])):
            return True
        cert = ((b.get("ssl") or {}).get("cert") or {})
        names = [(cert.get("subject") or {}).get("CN", "")]
        for ext in cert.get("extensions", []) or []:
            if ext.get("name") == "subjectAltName":
                names += [n.strip().removeprefix("DNS:") for n in str(ext.get("data", "")).split(",")]
        if any(self.scope.host_in_scope(n) for n in names if n):
            return True
        if q.startswith("org:") and self.scope.org_matches(b.get("org")):
            return True
        return self.scope.ip_in_netblocks(b.get("ip_str", ""))
