"""Passive subdomain enumeration sources.

All sources only query third-party datasets; nothing here touches the
client's infrastructure.
"""

from __future__ import annotations

import logging
import re
from urllib.parse import urlparse

from .base import Collector

log = logging.getLogger("sphinx")


class CrtSh(Collector):
    """Certificate Transparency logs via crt.sh."""

    name = "crtsh"

    def collect(self) -> int:
        added = 0
        for root in self.cfg.domains:
            r = self.http.get("https://crt.sh/", params={"q": f"%.{root}", "output": "json"}, timeout=90)
            r.raise_for_status()
            rows = r.json() if r.text.strip() else []
            names = set()
            for row in rows:
                for n in (row.get("name_value") or "").split("\n"):
                    names.add(n)
                if row.get("common_name"):
                    names.add(row["common_name"])
            self.save(root, sorted(names), {"q": f"%.{root}"})
            added += sum(self.add_host(n) for n in names)
        return added


class CertSpotter(Collector):
    """SSLMate CertSpotter CT search (free tier, unauthenticated)."""

    name = "certspotter"

    def collect(self) -> int:
        added = 0
        for root in self.cfg.domains:
            after = None
            names = set()
            for _ in range(20):  # page guard
                params = {"domain": root, "include_subdomains": "true", "expand": "dns_names"}
                if after:
                    params["after"] = after
                r = self.http.get("https://api.certspotter.com/v1/issuances", params=params)
                if r.status_code == 429:
                    log.warning("certspotter rate limited; partial results for %s", root)
                    break
                r.raise_for_status()
                items = r.json()
                if not items:
                    break
                for it in items:
                    names.update(it.get("dns_names", []))
                after = items[-1]["id"]
            self.save(root, sorted(names), {"domain": root})
            added += sum(self.add_host(n) for n in names)
        return added


class HackerTarget(Collector):
    name = "hackertarget"

    def collect(self) -> int:
        added = 0
        for root in self.cfg.domains:
            r = self.http.get("https://api.hackertarget.com/hostsearch/", params={"q": root})
            r.raise_for_status()
            text = r.text.strip()
            if "API count exceeded" in text or text.startswith("error"):
                raise RuntimeError(text[:120])
            self.save(root, text.splitlines(), {"q": root})
            for line in text.splitlines():
                host = line.split(",", 1)[0]
                added += self.add_host(host)
        return added


class AlienVaultOTX(Collector):
    name = "otx"

    def collect(self) -> int:
        added = 0
        headers = {}
        if self.cfg.key("OTX_API_KEY"):
            headers["X-OTX-API-KEY"] = self.cfg.key("OTX_API_KEY")
        for root in self.cfg.domains:
            r = self.http.get(
                f"https://otx.alienvault.com/api/v1/indicators/domain/{root}/passive_dns", headers=headers
            )
            r.raise_for_status()
            data = r.json()
            self.save(root, data, {"domain": root})
            for rec in data.get("passive_dns", []):
                added += self.add_host(rec.get("hostname", ""))
        return added


class VirusTotal(Collector):
    name = "virustotal"
    requires = ("VIRUSTOTAL_API_KEY",)

    def collect(self) -> int:
        added = 0
        headers = {"x-apikey": self.cfg.key("VIRUSTOTAL_API_KEY")}
        for root in self.cfg.domains:
            url = f"https://www.virustotal.com/api/v3/domains/{root}/subdomains?limit=40"
            names = []
            for _ in range(25):
                r = self.http.get(url, headers=headers)
                r.raise_for_status()
                data = r.json()
                names += [d["id"] for d in data.get("data", [])]
                url = data.get("links", {}).get("next")
                if not url:
                    break
            self.save(root, names, {"domain": root})
            added += sum(self.add_host(n) for n in names)
        return added


class SecurityTrails(Collector):
    name = "securitytrails"
    requires = ("SECURITYTRAILS_API_KEY",)

    def collect(self) -> int:
        added = 0
        headers = {"APIKEY": self.cfg.key("SECURITYTRAILS_API_KEY")}
        for root in self.cfg.domains:
            r = self.http.get(
                f"https://api.securitytrails.com/v1/domain/{root}/subdomains",
                params={"children_only": "false"},
                headers=headers,
            )
            r.raise_for_status()
            data = r.json()
            self.save(root, data, {"domain": root})
            for label in data.get("subdomains", []):
                added += self.add_host(f"{label}.{root}")
        return added


# File extensions in archived URLs worth reporting.
INTERESTING_EXT = re.compile(
    r"\.(pdf|docx?|xlsx?|pptx?|csv|txt|sql|bak|backup|old|zip|tar|gz|tgz|7z|rar|env|ini|conf|cfg|config|"
    r"ya?ml|json|xml|log|key|pem|p12|pfx|ps1|sh|git|svn|DS_Store)(\?|$)",
    re.I,
)


class Wayback(Collector):
    """Wayback Machine CDX: archived hostnames and interesting file URLs."""

    name = "wayback"

    def collect(self) -> int:
        added = 0
        interesting = set(self.ds.urls)
        for root in self.cfg.domains:
            params = {
                "url": f"*.{root}/*",
                "output": "json",
                "fl": "original",
                "collapse": "urlkey",
                "limit": "100000",
            }
            r = self.http.get("https://web.archive.org/cdx/search/cdx", params=params, timeout=180)
            r.raise_for_status()
            rows = r.json() if r.text.strip() else []
            urls = [row[0] for row in rows[1:]]  # first row is header
            hosts = set()
            for u in urls:
                try:
                    p = urlparse(u if "://" in u else "http://" + u)
                except ValueError:
                    continue
                if p.hostname:
                    hosts.add(p.hostname)
                if INTERESTING_EXT.search(p.path or "") and self.scope.host_in_scope(p.hostname or ""):
                    interesting.add(u)
            self.save(root, {"hosts": sorted(hosts), "interesting": sorted(interesting)}, {"url": params["url"]})
            added += sum(self.add_host(h) for h in hosts)
        self.ds.urls = sorted(interesting)
        return added
