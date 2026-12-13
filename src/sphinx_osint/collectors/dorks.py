"""Search-engine dorking for publicly indexed files and pages.

Queries run through official search APIs (Google Programmable Search,
SerpAPI or Brave). Scraping google.com directly breaches Google's terms and
triggers CAPTCHAs, so it is deliberately not supported. Every dork is also
written to a manual checklist with clickable links.
"""

from __future__ import annotations

import logging
import time
from dataclasses import dataclass
from urllib.parse import quote_plus, urlparse

from ..models import DorkHit
from .base import Collector

log = logging.getLogger("sphinx")


@dataclass(frozen=True)
class Dork:
    category: str
    template: str
    severity: str  # severity if hits are confirmed sensitive
    third_party: bool = False  # results live on other sites (paste, code, cloud)
    description: str = ""

    def render(self, domain: str) -> str:
        return self.template.format(d=domain)


DORKS: list[Dork] = [
    Dork("Documents", "site:{d} (filetype:pdf OR filetype:doc OR filetype:docx OR filetype:xls OR filetype:xlsx OR filetype:ppt OR filetype:pptx OR filetype:csv OR filetype:rtf OR filetype:odt)",
         "medium", description="Office documents and PDFs (check metadata: usernames, software, internal paths)"),
    Dork("Confidential documents", 'site:{d} ("confidential" OR "internal use only" OR "not for distribution" OR "restricted") (filetype:pdf OR filetype:docx OR filetype:xlsx OR filetype:pptx)',
         "high", description="Documents marked confidential/internal"),
    Dork("Configuration files", "site:{d} (ext:env OR ext:ini OR ext:conf OR ext:cfg OR ext:config OR ext:yml OR ext:yaml OR ext:properties OR ext:toml OR ext:xml)",
         "high", description="Configuration files that may contain credentials or internal hostnames"),
    Dork("Backups and database dumps", "site:{d} (ext:sql OR ext:bak OR ext:backup OR ext:old OR ext:dump OR ext:db OR ext:sqlite OR ext:mdb OR ext:tar OR ext:gz OR ext:zip OR ext:7z OR ext:rar)",
         "high", description="Backups, archives and database exports"),
    Dork("Log files", "site:{d} (ext:log OR ext:txt) (\"error\" OR \"password\" OR \"username\" OR \"exception\")",
         "high", description="Application/server logs"),
    Dork("Keys and certificates", "site:{d} (ext:pem OR ext:key OR ext:ppk OR ext:p12 OR ext:pfx OR ext:crt OR ext:asc)",
         "critical", description="Private keys or certificate bundles"),
    Dork("Directory listings", 'site:{d} intitle:"index of"',
         "medium", description="Open directory listings"),
    Dork("Source control exposure", 'site:{d} (inurl:".git" OR inurl:".svn" OR inurl:".hg" OR intitle:"index of" ".git")',
         "high", description="Exposed VCS metadata"),
    Dork("Error and debug pages", 'site:{d} ("sql syntax" OR "warning: mysql" OR "stack trace" OR "Traceback (most recent call last)" OR "phpinfo()" OR "Whitelabel Error Page" OR "Fatal error")',
         "low", description="Verbose errors revealing technology/internal paths"),
    Dork("Login and admin portals", 'site:{d} (inurl:login OR inurl:signin OR inurl:admin OR inurl:portal OR inurl:wp-admin OR intitle:"login" OR intitle:"admin")',
         "info", description="Authentication surfaces (inventory for MFA/brute-force protection)"),
    Dork("Remote access / VPN", 'site:{d} (inurl:vpn OR inurl:remote OR inurl:citrix OR inurl:owa OR inurl:"/dana-na/" OR intitle:"GlobalProtect" OR intitle:"FortiGate" OR intitle:"Citrix Gateway")',
         "medium", description="Remote access gateways - high-value edge targets"),
    Dork("API documentation", 'site:{d} (inurl:swagger OR inurl:api-docs OR inurl:openapi OR inurl:graphql OR intitle:"Swagger UI")',
         "medium", description="Exposed API specs/consoles"),
    Dork("Non-production environments", "site:{d} (inurl:dev OR inurl:test OR inurl:staging OR inurl:uat OR inurl:qa OR inurl:sandbox)",
         "low", description="Indexed dev/test/staging content"),
    Dork("Subdomains indexed", "site:*.{d} -site:www.{d}",
         "info", description="Subdomains known to the search engine"),
    Dork("Paste sites", '(site:pastebin.com OR site:paste.ee OR site:ghostbin.co OR site:justpaste.it OR site:controlc.com OR site:rentry.co) "{d}"',
         "medium", third_party=True, description="Mentions on paste sites (leaks, dumps, configs)"),
    Dork("Code repositories", '(site:github.com OR site:gitlab.com OR site:bitbucket.org OR site:gist.github.com) "{d}"',
         "medium", third_party=True, description="Public code mentioning the domain"),
    Dork("Public cloud storage", '(site:s3.amazonaws.com OR site:blob.core.windows.net OR site:storage.googleapis.com OR site:digitaloceanspaces.com) "{d}"',
         "high", third_party=True, description="Files in public cloud buckets referencing the client"),
    Dork("Shared documents", '(site:docs.google.com OR site:drive.google.com OR site:onedrive.live.com OR site:1drv.ms OR site:dropbox.com OR site:box.com) "{d}"',
         "high", third_party=True, description="Publicly shared docs/drives"),
    Dork("Project boards", '(site:trello.com OR site:atlassian.net OR site:notion.site OR site:airtable.com) "{d}"',
         "medium", third_party=True, description="Public boards/wikis that may hold internal info"),
]


def manual_links(domains: list[str]) -> list[dict]:
    rows = []
    for d in domains:
        for dk in DORKS:
            q = dk.render(d)
            rows.append({
                "domain": d, "category": dk.category, "dork": q,
                "google": f"https://www.google.com/search?q={quote_plus(q)}",
                "bing": f"https://www.bing.com/search?q={quote_plus(q)}",
                "description": dk.description,
            })
    return rows


class _Provider:
    def __init__(self, collector: "GoogleDorks"):
        self.c = collector

    def search(self, q: str, limit: int) -> list[dict]:  # pragma: no cover
        raise NotImplementedError


class GoogleCSE(_Provider):
    # Engine must be set to "Search the entire web".
    def search(self, q, limit):
        out = []
        for start in range(1, min(limit, 100) + 1, 10):
            r = self.c.http.get("https://www.googleapis.com/customsearch/v1", params={
                "key": self.c.cfg.key("GOOGLE_CSE_API_KEY"), "cx": self.c.cfg.key("GOOGLE_CSE_ID"),
                "q": q, "start": start, "num": 10,
            })
            if r.status_code == 400 and start > 1:
                break
            r.raise_for_status()
            items = r.json().get("items", [])
            out += [{"url": i.get("link"), "title": i.get("title"), "snippet": i.get("snippet")} for i in items]
            if len(items) < 10:
                break
        return out


class SerpAPI(_Provider):
    def search(self, q, limit):
        out = []
        for start in range(0, limit, 10):
            r = self.c.http.get("https://serpapi.com/search.json", params={
                "engine": "google", "q": q, "start": start, "num": 10,
                "api_key": self.c.cfg.key("SERPAPI_API_KEY"),
            })
            r.raise_for_status()
            items = r.json().get("organic_results", [])
            out += [{"url": i.get("link"), "title": i.get("title"), "snippet": i.get("snippet")} for i in items]
            if len(items) < 10:
                break
        return out


class Brave(_Provider):
    def search(self, q, limit):
        out = []
        for offset in range(0, min(limit, 200), 20):
            r = self.c.http.get("https://api.search.brave.com/res/v1/web/search",
                                params={"q": q, "count": 20, "offset": offset // 20},
                                headers={"X-Subscription-Token": self.c.cfg.key("BRAVE_API_KEY"), "Accept": "application/json"})
            r.raise_for_status()
            items = (r.json().get("web") or {}).get("results", [])
            out += [{"url": i.get("url"), "title": i.get("title"), "snippet": i.get("description")} for i in items]
            if len(items) < 20:
                break
        return out


PROVIDERS = {
    "google_cse": (GoogleCSE, ("GOOGLE_CSE_API_KEY", "GOOGLE_CSE_ID")),
    "serpapi": (SerpAPI, ("SERPAPI_API_KEY",)),
    "brave": (Brave, ("BRAVE_API_KEY",)),
}


class GoogleDorks(Collector):
    name = "dorks"
    phase = "dorks"

    def available(self):
        p = self.cfg.options.dork_provider
        if p in ("none", "", None):
            return False, "dork_provider is 'none' (manual checklist still generated)"
        if p not in PROVIDERS:
            return False, f"unknown dork_provider '{p}'"
        missing = [k for k in PROVIDERS[p][1] if not self.cfg.key(k)]
        if missing:
            return False, f"missing {', '.join(missing)} (manual checklist still generated)"
        return True, ""

    def collect(self) -> int:
        cls, _ = PROVIDERS[self.cfg.options.dork_provider]
        provider = cls(self)
        limit = self.cfg.options.dork_max_results_per_query
        seen = {(h.category, h.url) for h in self.ds.dorks}
        for d in self.cfg.domains:
            for dk in DORKS:
                q = dk.render(d)
                try:
                    results = provider.search(q, limit)
                except Exception as exc:  # noqa: BLE001
                    log.warning("dork failed [%s]: %s", dk.category, exc)
                    continue
                self.save(f"{d}_{dk.category}", results, {"q": q})
                for res in results:
                    url = res.get("url")
                    if not url:
                        continue
                    host = (urlparse(url).hostname or "").lower()
                    # site: dorks must land on in-scope hosts; third-party dorks
                    # must at least mention the domain somewhere.
                    if not dk.third_party and not self.scope.host_in_scope(host):
                        continue
                    if dk.third_party:
                        blob = f"{url} {res.get('title') or ''} {res.get('snippet') or ''}".lower()
                        if d not in blob:
                            continue
                    if (dk.category, url) in seen:
                        continue
                    seen.add((dk.category, url))
                    self.ds.dorks.append(DorkHit(
                        category=dk.category, dork=q, url=url, title=res.get("title"),
                        snippet=res.get("snippet"), host=host, provider=self.cfg.options.dork_provider,
                    ))
                    if not dk.third_party:
                        self.add_host(host, "dorks")
                time.sleep(self.cfg.options.dork_delay)
        return len(self.ds.dorks)
