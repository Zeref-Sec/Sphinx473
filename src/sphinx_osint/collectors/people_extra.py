"""Additional staff-discovery sources.

- LinkedInSearch: public LinkedIn profile titles via the configured search
  API (the CrossLinked technique, but through an official API - LinkedIn
  itself is never queried or scraped).
- GitHubOrg: public members of the client's GitHub org + commit author emails.
- CompaniesHouse: current UK directors/officers (official, free API).
- DocumentMetadata: authors/usernames/software in public documents.
- InferEmails: fill in likely emails from the observed address pattern.
"""

from __future__ import annotations

import io
import logging
import re
import unicodedata
import zipfile
from collections import Counter
from urllib.parse import urlparse
from xml.etree import ElementTree

from ..models import DocMeta, norm_name
from .base import Collector
from .dorks import PROVIDERS

log = logging.getLogger("sphinx")


# ------------------------------------------------------------------ helpers
_NAME_RE = re.compile(r"^[A-Za-zÀ-ÖØ-öø-ÿ'’.-]+(?: [A-Za-zÀ-ÖØ-öø-ÿ'’.-]+){1,3}$")
_NOT_NAMES = {"linkedin", "profile", "login", "sign", "jobs", "admin", "user", "administrator", "owner"}


def looks_like_name(s: str | None) -> bool:
    if not s:
        return False
    s = " ".join(s.split())
    if not _NAME_RE.match(s) or len(s) > 60:
        return False
    return not any(w.lower().strip(".") in _NOT_NAMES for w in s.split())


def parse_linkedin_title(title: str) -> tuple[str | None, str | None, list[str]]:
    """'Jane Doe - CFO - ACME | LinkedIn' -> ('Jane Doe', 'CFO', ['CFO', 'ACME'])."""
    t = re.sub(r"\s*[|\-–—]\s*LinkedIn.*$", "", title or "", flags=re.I).strip()
    parts = [p.strip() for p in re.split(r"\s+[-–—|]\s+", t) if p.strip()]
    if not parts:
        return None, None, []
    name = re.sub(r",.*$", "", parts[0])  # drop ", CPA" etc.
    name = re.sub(r"\s*\(.*?\)", "", name).strip()
    position = parts[1] if len(parts) >= 3 else None
    return (name if looks_like_name(name) else None), position, parts[1:]


def ascii_fold(s: str) -> str:
    return "".join(c for c in unicodedata.normalize("NFKD", s) if not unicodedata.combining(c)).lower()


def _name_parts(name: str) -> tuple[str, str] | None:
    words = [re.sub(r"[^a-z]", "", ascii_fold(w)) for w in name.split()]
    words = [w for w in words if w]
    if len(words) < 2:
        return None
    return words[0], words[-1]


PATTERNS = ["{first}.{last}", "{first}{last}", "{f}{last}", "{first}_{last}", "{f}.{last}", "{first}",
            "{last}.{first}", "{last}{f}", "{first}{l}", "{first}-{last}", "{last}"]


def render_pattern(pattern: str, name: str) -> str | None:
    np = _name_parts(name)
    if not np:
        return None
    first, last = np
    return pattern.format(first=first, last=last, f=first[0], l=last[0])


# ----------------------------------------------------------- LinkedIn search
class LinkedInSearch(Collector):
    name = "linkedin_search"
    phase = "people"

    def available(self):
        p = self.cfg.options.dork_provider
        if p not in PROVIDERS:
            return False, "needs a search provider (dork_provider: serpapi | brave | google_cse)"
        missing = [k for k in PROVIDERS[p][1] if not self.cfg.key(k)]
        return (False, f"missing {', '.join(missing)}") if missing else (True, "")

    def collect(self) -> int:
        from .dorks import GoogleDorks

        provider = PROVIDERS[self.cfg.options.dork_provider][0](GoogleDorks(self.ctx))
        added = 0
        for company in self.cfg.linkedin_company_names:
            c = company.lower()
            for q in (f'site:linkedin.com/in "{company}"', f'site:linkedin.com/in "at {company}"'):
                try:
                    results = provider.search(q, 100)
                except Exception as exc:  # noqa: BLE001
                    log.warning("linkedin_search: %s", exc)
                    continue
                self.save(q, results, {"q": q})
                for r in results:
                    url = r.get("url") or ""
                    if "linkedin.com/in/" not in url:
                        continue
                    name, position, rest = parse_linkedin_title(r.get("title") or "")
                    if not name:
                        continue
                    snippet = (r.get("snippet") or "").lower()
                    # Accuracy gate: company must be a title segment or
                    # appear as current employer in the snippet.
                    seg_match = any(seg.lower() == c or seg.lower().startswith(c + " ") for seg in rest)
                    snip_match = any(k in snippet for k in (f"at {c}", f"experience: {c}", f"@ {c}")) or any(
                        d in snippet for d in self.cfg.domains)
                    if not (seg_match or snip_match):
                        continue
                    self.ds.add_person(None, "linkedin_search", name=name, position=position,
                                       linkedin=url.split("?")[0])
                    added += 1
        return added


# --------------------------------------------------------------- GitHub org
class GitHubOrg(Collector):
    name = "github_org"
    phase = "people"
    requires = ("GITHUB_TOKEN",)

    def available(self):
        if not self.cfg.github_orgs:
            return False, "no scope.github_orgs configured"
        return super().available()

    def _get(self, url, **params):
        r = self.http.get(url, params=params, headers={
            "Authorization": f"Bearer {self.cfg.key('GITHUB_TOKEN')}",
            "Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"})
        r.raise_for_status()
        return r.json()

    def collect(self) -> int:
        added = 0
        for org in self.cfg.github_orgs:
            members = []
            for page in range(1, 11):
                batch = self._get(f"https://api.github.com/orgs/{org}/public_members", per_page=100, page=page)
                members += batch
                if len(batch) < 100:
                    break
            for m in members:
                u = self._get(f"https://api.github.com/users/{m['login']}")
                email = (u.get("email") or "").lower() or None
                if email and not self.scope.email_in_scope(email):
                    email = None
                name = u.get("name") if looks_like_name(u.get("name")) else None
                if not email and not name:
                    continue  # nothing attributable beyond a handle
                p = self.ds.add_person(email, "github_org", name=name)
                if u.get("html_url") and u["html_url"] not in p.profiles:
                    p.profiles.append(u["html_url"])
                added += 1
            repos = self._get(f"https://api.github.com/orgs/{org}/repos", type="public", per_page=100, sort="pushed")
            self.save(f"{org}_members", {"members": [m["login"] for m in members],
                                         "repos": [r["full_name"] for r in repos]})
            for repo in [r for r in repos if not r.get("fork")][:30]:
                try:
                    commits = self._get(f"https://api.github.com/repos/{repo['full_name']}/commits", per_page=100)
                except Exception:  # noqa: BLE001 - empty repos 409
                    continue
                for c in commits:
                    a = (c.get("commit") or {}).get("author") or {}
                    email = (a.get("email") or "").lower()
                    if email and "noreply" not in email and self.scope.email_in_scope(email):
                        self.ds.add_person(email, "github_commits",
                                           name=a.get("name") if looks_like_name(a.get("name")) else None)
                        added += 1
        return added


# ----------------------------------------------------------- Companies House
def ch_name(raw: str) -> str:
    """'SMITH, John Andrew' -> 'John Andrew Smith'."""
    if "," in raw:
        last, first = raw.split(",", 1)
        raw = f"{first.strip()} {last.strip()}"
    return " ".join(w.capitalize() if w.isupper() else w for w in raw.split())


class CompaniesHouse(Collector):
    name = "companies_house"
    phase = "people"
    requires = ("COMPANIES_HOUSE_API_KEY",)

    def available(self):
        if not self.cfg.companies_house_numbers:
            return False, "no scope.companies_house_numbers configured"
        return super().available()

    def collect(self) -> int:
        added = 0
        for num in self.cfg.companies_house_numbers:
            r = self.http.get(f"https://api.company-information.service.gov.uk/company/{num}/officers",
                              params={"items_per_page": 100}, auth=(self.cfg.key("COMPANIES_HOUSE_API_KEY"), ""))
            r.raise_for_status()
            data = r.json()
            self.save(num, data)
            for o in data.get("items", []):
                if o.get("resigned_on") or o.get("officer_role", "").startswith("corporate"):
                    continue
                role = (o.get("officer_role") or "officer").replace("-", " ").title()
                self.ds.add_person(None, "companies_house", name=ch_name(o.get("name", "")),
                                   position=f"{role} (appointed {o.get('appointed_on', '?')})")
                added += 1
        return added


# --------------------------------------------------------- document metadata
DOC_EXT = (".pdf", ".docx", ".xlsx", ".pptx", ".docm", ".xlsm", ".pptm")
_NS = {
    "dc": "http://purl.org/dc/elements/1.1/",
    "cp": "http://schemas.openxmlformats.org/package/2006/metadata/core-properties",
    "dcterms": "http://purl.org/dc/terms/",
    "ep": "http://schemas.openxmlformats.org/officeDocument/2006/extended-properties",
}
MAX_DOC_BYTES = 25 * 1024 * 1024


def ooxml_meta(data: bytes) -> dict:
    out = {}
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        names = set(z.namelist())
        if "docProps/core.xml" in names:
            root = ElementTree.fromstring(z.read("docProps/core.xml"))
            for key, path in (("author", "dc:creator"), ("last_modified_by", "cp:lastModifiedBy"),
                              ("title", "dc:title"), ("created", "dcterms:created"),
                              ("modified", "dcterms:modified")):
                el = root.find(path, _NS)
                if el is not None and el.text:
                    out[key] = el.text.strip()
        if "docProps/app.xml" in names:
            root = ElementTree.fromstring(z.read("docProps/app.xml"))
            for key, path in (("creator_tool", "ep:Application"), ("company", "ep:Company")):
                el = root.find(path, _NS)
                if el is not None and el.text:
                    out[key] = el.text.strip()
            ver = root.find("ep:AppVersion", _NS)
            if ver is not None and ver.text and out.get("creator_tool"):
                out["creator_tool"] += f" {ver.text.strip()}"
    return out


def pdf_meta(data: bytes) -> dict:
    from pypdf import PdfReader

    info = PdfReader(io.BytesIO(data)).metadata or {}
    return {k: str(info.get(v)).strip() for k, v in (
        ("author", "/Author"), ("creator_tool", "/Creator"), ("producer", "/Producer"), ("title", "/Title"),
        ("created", "/CreationDate"), ("modified", "/ModDate")) if info.get(v)}


class DocumentMetadata(Collector):
    """Reads metadata from public documents. Archived (Wayback) copies are
    always fetched from archive.org (passive). Live copies on client hosts are
    fetched only with options.fetch_documents: true."""

    name = "doc_metadata"
    phase = "people"

    def collect(self) -> int:
        live = [h.url for h in self.ds.dorks if h.url.lower().split("?")[0].endswith(DOC_EXT)
                and self.scope.host_in_scope(urlparse(h.url).hostname or "")]
        archived = [u for u in self.ds.urls if u.lower().split("?")[0].endswith(DOC_EXT)]
        targets: list[tuple[str, str]] = []
        if self.cfg.options.fetch_documents:
            targets += [(u, u) for u in live]
        targets += [(u, f"https://web.archive.org/web/2id_/{u}") for u in archived if u not in live]
        targets = targets[: self.cfg.options.max_documents]
        done = {d.url for d in self.ds.documents}

        def fetch(t):
            url, fetch_url = t
            r = self.http.get(fetch_url, stream=True, timeout=30)
            if r.status_code != 200:
                return None
            buf = io.BytesIO()
            for chunk in r.iter_content(65536):
                buf.write(chunk)
                if buf.tell() > MAX_DOC_BYTES:
                    return None
            data = buf.getvalue()
            try:
                meta = pdf_meta(data) if data[:5] == b"%PDF-" else ooxml_meta(data) if data[:2] == b"PK" else {}
            except Exception:  # noqa: BLE001 - malformed documents
                return None
            return url, meta

        n = 0
        for _, res in self.parallel(fetch, [t for t in targets if t[0] not in done], threads=6):
            if not res or not res[1]:
                continue
            url, meta = res
            self.ds.documents.append(DocMeta(url=url, **meta))
            n += 1
            for who in (meta.get("author"), meta.get("last_modified_by")):
                if looks_like_name(who):
                    self.ds.add_person(None, "doc_metadata", name=who)
        self.save("documents", [d.__dict__ for d in self.ds.documents])
        return n


# ------------------------------------------------------------ email pattern
def derive_pattern(pairs: list[tuple[str, str]]) -> tuple[str, int] | None:
    """Most common pattern from (name, local-part) pairs; None if < 3 agree."""
    votes = Counter()
    for name, local in pairs:
        for p in PATTERNS:
            if render_pattern(p, name) == local:
                votes[p] += 1
                break
    if not votes:
        return None
    pat, n = votes.most_common(1)[0]
    return (pat, n) if n >= 3 else None


class InferEmails(Collector):
    name = "infer_emails"
    phase = "people"

    def available(self):
        if not self.cfg.options.infer_emails:
            return False, "options.infer_emails is false"
        return True, ""

    def collect(self) -> int:
        dom = self.cfg.email_domains[0]
        pattern = None
        hunter = self.ds.email_pattern.get(dom)
        if hunter:
            pattern = hunter.split("@")[0]
        else:
            pairs = [(p.name, p.email.split("@")[0]) for p in self.ds.people.values()
                     if p.name and p.email and not p.email_inferred and p.email.endswith("@" + dom)]
            got = derive_pattern(pairs)
            if got:
                pattern = got[0]
                self.ds.email_pattern[dom] = f"{pattern}@{dom} (derived from {got[1]} observed addresses)"
        if not pattern:
            log.info("infer_emails: no email pattern known for %s", dom)
            return 0
        n = 0
        for p in list(self.ds.people.values()):
            if p.email or not p.name:
                continue
            local = render_pattern(pattern, p.name)
            if not local:
                continue
            email = f"{local}@{dom}"
            old = next(k for k, v in self.ds.people.items() if v is p)
            existing = self.ds.people.get(email)
            if existing is not None:
                # Observed address (e.g. from breach data) matches this name:
                # merge the name/role onto it - stronger evidence, not inferred.
                if existing.name and norm_name(existing.name) != norm_name(p.name):
                    continue
                for attr in ("name", "position", "department", "linkedin"):
                    if not getattr(existing, attr) and getattr(p, attr):
                        setattr(existing, attr, getattr(p, attr))
                existing.sources |= p.sources
                existing.profiles += [x for x in p.profiles if x not in existing.profiles]
                del self.ds.people[old]
                continue
            del self.ds.people[old]
            p.email, p.email_inferred = email, True
            self.ds.people[email] = p
            n += 1
        return n


__all__ = ["LinkedInSearch", "GitHubOrg", "CompaniesHouse", "DocumentMetadata", "InferEmails",
           "parse_linkedin_title", "derive_pattern", "render_pattern", "ch_name", "norm_name"]
