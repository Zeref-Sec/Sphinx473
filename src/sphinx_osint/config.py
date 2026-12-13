"""Engagement config + API key loading."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

import yaml

API_KEY_NAMES = [
    "SHODAN_API_KEY",
    "DEHASHED_API_KEY",
    "HUNTER_API_KEY",
    "VIRUSTOTAL_API_KEY",
    "SECURITYTRAILS_API_KEY",
    "OTX_API_KEY",
    "GITHUB_TOKEN",
    "GOOGLE_CSE_API_KEY",
    "GOOGLE_CSE_ID",
    "SERPAPI_API_KEY",
    "BRAVE_API_KEY",
    "COMPANIES_HOUSE_API_KEY",
]


def load_dotenv(path: Path) -> dict[str, str]:
    """Minimal .env parser (KEY=VALUE, # comments, optional quotes)."""
    values: dict[str, str] = {}
    if not path.is_file():
        return values
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, val = line.partition("=")
        val = val.strip().strip('"').strip("'")
        values[key.strip()] = val
    return values


@dataclass
class Engagement:
    name: str
    client: str
    reference: str = ""
    authorisation: str = ""


@dataclass
class Options:
    active: bool = False
    dns_resolvers: list[str] = field(default_factory=lambda: ["1.1.1.1", "8.8.8.8"])
    threads: int = 20
    http_timeout: int = 15
    dehashed_max_results: int = 5000
    # Hunter: max emails per domain (each 10 results = 1 search credit).
    hunter_max_results: int = 100
    dork_provider: str = "google_cse"
    dork_max_results_per_query: int = 20
    dork_delay: float = 1.5
    # Download public documents from in-scope hosts to read their metadata
    # (authors, usernames, software). Sends requests to client web servers.
    fetch_documents: bool = False
    max_documents: int = 150
    # Generate likely emails for named staff from the observed email pattern.
    infer_emails: bool = True


@dataclass
class Config:
    engagement: Engagement
    domains: list[str]
    netblocks: list[str]
    org_names: list[str]
    exclude: list[str]
    email_domains: list[str]
    options: Options
    keys: dict[str, str]
    github_orgs: list[str] = field(default_factory=list)
    companies_house_numbers: list[str] = field(default_factory=list)
    linkedin_company_names: list[str] = field(default_factory=list)

    def key(self, name: str) -> str | None:
        v = self.keys.get(name)
        return v or None


def load_config(path: str | Path, env_file: str | Path = ".env") -> Config:
    data = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
    eng = data.get("engagement", {}) or {}
    scope = data.get("scope", {}) or {}
    opts = data.get("options", {}) or {}

    domains = [d.strip().lower().rstrip(".") for d in scope.get("domains", []) if d]
    if not domains:
        raise ValueError("scope.domains must contain at least one root domain")

    env = load_dotenv(Path(env_file))
    keys = {k: os.environ.get(k) or env.get(k, "") for k in API_KEY_NAMES}

    known = Options.__dataclass_fields__.keys()
    options = Options(**{k: v for k, v in opts.items() if k in known})

    return Config(
        engagement=Engagement(
            name=eng.get("name", "OSINT Assessment"),
            client=eng.get("client", domains[0]),
            reference=eng.get("reference", ""),
            authorisation=eng.get("authorisation", ""),
        ),
        domains=domains,
        netblocks=scope.get("netblocks", []) or [],
        org_names=scope.get("org_names", []) or [],
        exclude=[e.strip().lower() for e in scope.get("exclude", []) or []],
        email_domains=[e.lower() for e in (scope.get("email_domains") or domains)],
        options=options,
        keys=keys,
        github_orgs=scope.get("github_orgs", []) or [],
        companies_house_numbers=[str(n).strip().upper() for n in scope.get("companies_house_numbers", []) or []],
        linkedin_company_names=scope.get("linkedin_company_names") or scope.get("org_names") or
        [eng.get("client", domains[0])],
    )
