"""Settings management for the web UI: API keys in .env and engagement YAML.

API key values are write-only from the browser's point of view: the UI only
ever receives "set / not set" plus the last 4 characters.
"""

from __future__ import annotations

import ipaddress
import os
import re
from pathlib import Path

import yaml

from ..config import API_KEY_NAMES, Options, load_dotenv
from ..scope import normalise_host

# name -> (label, group, where to get it)
KEY_INFO = {
    "SHODAN_API_KEY": ("Shodan", "Infrastructure", "https://account.shodan.io/"),
    "VIRUSTOTAL_API_KEY": ("VirusTotal", "Subdomains", "https://www.virustotal.com/gui/my-apikey"),
    "SECURITYTRAILS_API_KEY": ("SecurityTrails", "Subdomains", "https://securitytrails.com/app/account/credentials"),
    "OTX_API_KEY": ("AlienVault OTX (optional)", "Subdomains", "https://otx.alienvault.com/api"),
    "DEHASHED_API_KEY": ("DeHashed", "Breaches", "https://app.dehashed.com/"),
    "HUNTER_API_KEY": ("Hunter.io", "People", "https://hunter.io/api-keys"),
    "COMPANIES_HOUSE_API_KEY": ("Companies House", "People", "https://developer.company-information.service.gov.uk/"),
    "GITHUB_TOKEN": ("GitHub token (read-only, no scopes needed)", "People / code", "https://github.com/settings/tokens"),
    "SERPAPI_API_KEY": ("SerpAPI", "Search (dorks + LinkedIn)", "https://serpapi.com/manage-api-key"),
    "BRAVE_API_KEY": ("Brave Search API", "Search (dorks + LinkedIn)", "https://api-dashboard.search.brave.com/"),
    "GOOGLE_CSE_API_KEY": ("Google Programmable Search key", "Search (dorks + LinkedIn)",
                           "https://developers.google.com/custom-search/v1/overview"),
    "GOOGLE_CSE_ID": ("Google Programmable Search engine ID (cx)", "Search (dorks + LinkedIn)",
                      "https://programmablesearchengine.google.com/"),
}

_KEY_LINE = re.compile(r"^\s*([A-Z0-9_]+)\s*=")
SAFE_FILE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}\.yaml$")
READ_ONLY = {"example.yaml"}  # tracked in git - duplicate it instead


# ------------------------------------------------------------------ .env
def key_status(env_path: Path) -> list[dict]:
    values = load_dotenv(env_path)
    out = []
    ordered = [k for k in KEY_INFO if k in API_KEY_NAMES] + [k for k in API_KEY_NAMES if k not in KEY_INFO]
    for name in ordered:
        label, group, url = KEY_INFO.get(name, (name, "Other", ""))
        file_val = values.get(name, "")
        env_val = os.environ.get(name, "")
        val = env_val or file_val
        out.append({
            "name": name, "label": label, "group": group, "url": url,
            "set": bool(val),
            "hint": f"…{val[-4:]}" if len(val) >= 8 else ("set" if val else ""),
            "from_environment": bool(env_val),  # env var overrides .env
            "testable": name in TESTS,
        })
    return out


def write_env(env_path: Path, updates: dict[str, str | None]) -> None:
    """Set (str) or clear (None/'') keys, preserving comments and order."""
    for k, v in updates.items():
        if k not in API_KEY_NAMES:
            raise ValueError(f"unknown key {k}")
        if v and ("\n" in v or "\r" in v):
            raise ValueError("key values cannot contain newlines")
    lines = env_path.read_text(encoding="utf-8").splitlines() if env_path.is_file() else []
    done = set()
    out = []
    for line in lines:
        m = _KEY_LINE.match(line)
        if m and m.group(1) in updates:
            k = m.group(1)
            if k in done:
                continue  # drop duplicates
            out.append(f"{k}={(updates[k] or '').strip()}")
            done.add(k)
        else:
            out.append(line)
    for k, v in updates.items():
        if k not in done:
            out.append(f"{k}={(v or '').strip()}")
    tmp = env_path.with_suffix(".env.tmp")
    tmp.write_text("\n".join(out) + "\n", encoding="utf-8")
    os.replace(tmp, env_path)


# ----------------------------------------------------------- key testing
def _shodan(s, k):
    r = s.get("https://api.shodan.io/api-info", params={"key": k})
    r.raise_for_status()
    d = r.json()
    return f"plan {d.get('plan')}, {d.get('query_credits')} query credits, {d.get('scan_credits')} scan credits"


def _hunter(s, k):
    r = s.get("https://api.hunter.io/v2/account", params={"api_key": k})
    r.raise_for_status()
    d = r.json().get("data", {})
    req = (d.get("requests") or {}).get("searches") or {}
    return f"plan {d.get('plan_name')}, searches used {req.get('used')}/{req.get('available')}"


def _github(s, k):
    r = s.get("https://api.github.com/rate_limit", headers={"Authorization": f"Bearer {k}"})
    r.raise_for_status()
    c = r.json()["resources"].get("code_search") or r.json()["resources"]["search"]
    return f"valid, code search limit {c['limit']}/min"


def _vt(s, k):
    r = s.get("https://www.virustotal.com/api/v3/domains/example.com", headers={"x-apikey": k})
    r.raise_for_status()
    return "valid"


def _st(s, k):
    r = s.get("https://api.securitytrails.com/v1/ping", headers={"APIKEY": k})
    r.raise_for_status()
    return "valid"


def _serpapi(s, k):
    r = s.get("https://serpapi.com/account.json", params={"api_key": k})
    r.raise_for_status()
    d = r.json()
    return f"plan {d.get('plan_name')}, {d.get('total_searches_left')} searches left"


def _ch(s, k):
    r = s.get("https://api.company-information.service.gov.uk/search/companies", params={"q": "test", "items_per_page": 1},
              auth=(k, ""))
    r.raise_for_status()
    return "valid"


def _otx(s, k):
    r = s.get("https://otx.alienvault.com/api/v1/user/me", headers={"X-OTX-API-KEY": k})
    r.raise_for_status()
    return f"valid ({r.json().get('username', 'user')})"


# Only endpoints that don't spend search/lookup credits.
TESTS = {
    "SHODAN_API_KEY": _shodan, "HUNTER_API_KEY": _hunter, "GITHUB_TOKEN": _github,
    "VIRUSTOTAL_API_KEY": _vt, "SECURITYTRAILS_API_KEY": _st, "SERPAPI_API_KEY": _serpapi,
    "COMPANIES_HOUSE_API_KEY": _ch, "OTX_API_KEY": _otx,
}


def test_key(session, env_path: Path, name: str) -> tuple[bool, str]:
    if name not in TESTS:
        return False, "no free test endpoint for this provider"
    val = os.environ.get(name) or load_dotenv(env_path).get(name)
    if not val:
        return False, "not set"
    try:
        return True, TESTS[name](session, val)
    except Exception as exc:  # noqa: BLE001
        status = getattr(getattr(exc, "response", None), "status_code", None)
        if status in (401, 403):
            return False, f"rejected by provider ({status}) - check the key"
        return False, f"test failed: {type(exc).__name__} {status or ''}".strip()


# ----------------------------------------------------------- engagements
def list_engagements(root: Path) -> list[dict]:
    d = root / "engagements"
    out = []
    for p in sorted(d.glob("*.yaml")) if d.is_dir() else []:
        try:
            data = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
            eng = data.get("engagement") or {}
            domains = (data.get("scope") or {}).get("domains") or []
        except yaml.YAMLError:
            eng, domains = {"client": "(invalid YAML)"}, []
        out.append({"file": p.name, "client": eng.get("client", ""), "name": eng.get("name", ""),
                    "domains": domains, "read_only": p.name in READ_ONLY})
    return out


def read_engagement(root: Path, file: str) -> dict:
    p = _eng_path(root, file, must_exist=True)
    data = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
    eng, scope, opts = data.get("engagement") or {}, data.get("scope") or {}, data.get("options") or {}
    defaults = Options()
    return {
        "engagement": {k: eng.get(k, "") for k in ("name", "client", "reference", "authorisation")},
        "scope": {k: list(scope.get(k) or []) for k in (
            "domains", "netblocks", "org_names", "exclude", "email_domains", "linkedin_company_names",
            "github_orgs", "companies_house_numbers")},
        "options": {k: opts.get(k, getattr(defaults, k)) for k in Options.__dataclass_fields__},
        "read_only": p.name in READ_ONLY,
    }


def validate_engagement(data: dict) -> tuple[dict, list[str]]:
    """Clean form data into the YAML structure; return (doc, errors)."""
    errs = []
    eng = {k: str((data.get("engagement") or {}).get(k, "")).strip()
           for k in ("name", "client", "reference", "authorisation")}
    if not eng["client"]:
        errs.append("Client name is required")
    elif not eng["name"]:
        eng["name"] = f"{eng['client']} External Exposure Assessment"
    if not eng["authorisation"]:
        errs.append("Record the authorisation you hold (e.g. signed SoW reference)")

    raw = data.get("scope") or {}

    def lst(key):
        v = raw.get(key) or []
        if isinstance(v, str):
            v = re.split(r"[\n,]+", v)
        return [str(x).strip() for x in v if str(x).strip()]

    domains = []
    for d in lst("domains"):
        h = normalise_host(d)
        if not h:
            errs.append(f"Not a valid domain: {d}")
        elif h not in domains:
            domains.append(h)
    if not domains:
        errs.append("At least one root domain is required")
    nets = []
    for n in lst("netblocks"):
        try:
            nets.append(str(ipaddress.ip_network(n, strict=False)))
        except ValueError:
            errs.append(f"Not a valid CIDR: {n}")
    exclude = []
    for e in lst("exclude"):
        h = normalise_host(e)
        if not h:
            errs.append(f"Not a valid exclude host: {e}")
        else:
            exclude.append(h)
    email_domains = []
    for e in lst("email_domains"):
        h = normalise_host(e)
        if not h:
            errs.append(f"Not a valid email domain: {e}")
        else:
            email_domains.append(h)
    ch = [c.upper() for c in lst("companies_house_numbers")]
    for c in ch:
        if not re.fullmatch(r"[A-Z0-9]{8}", c):
            errs.append(f"Companies House numbers are 8 characters: {c}")
    gh = lst("github_orgs")
    for g in gh:
        if not re.fullmatch(r"[A-Za-z0-9-]{1,39}", g):
            errs.append(f"Not a valid GitHub org name: {g}")

    opts_in = data.get("options") or {}
    defaults = Options()
    opts = {}
    for k, f in Options.__dataclass_fields__.items():
        v = opts_in.get(k, getattr(defaults, k))
        default = getattr(defaults, k)
        try:
            if isinstance(default, bool):
                v = v if isinstance(v, bool) else str(v).lower() in ("1", "true", "yes", "on")
            elif isinstance(default, int):
                v = int(v)
            elif isinstance(default, float):
                v = float(v)
            elif isinstance(default, list):
                v = [x.strip() for x in (re.split(r"[\n,]+", v) if isinstance(v, str) else v) if str(x).strip()]
            else:
                v = str(v)
        except (TypeError, ValueError):
            errs.append(f"Invalid value for {k}")
            continue
        opts[k] = v
    if opts.get("dork_provider") not in ("google_cse", "serpapi", "brave", "none"):
        errs.append("dork_provider must be google_cse, serpapi, brave or none")
    for r in opts.get("dns_resolvers", []):
        try:
            ipaddress.ip_address(r)
        except ValueError:
            errs.append(f"Resolver must be an IP address: {r}")
    for k, lo, hi in (("threads", 1, 100), ("http_timeout", 3, 300), ("dehashed_max_results", 1, 10000),
                      ("dork_max_results_per_query", 1, 100), ("max_documents", 0, 2000),
                      ("hunter_max_results", 1, 1000)):
        if k in opts and not lo <= opts[k] <= hi:
            errs.append(f"{k} must be between {lo} and {hi}")

    doc = {
        "engagement": eng,
        "scope": {"domains": domains, "netblocks": nets, "org_names": lst("org_names"), "exclude": exclude,
                  "linkedin_company_names": lst("linkedin_company_names"), "github_orgs": gh,
                  "companies_house_numbers": ch, "email_domains": email_domains},
        "options": opts,
    }
    return doc, errs


HEADER = """# Sphinx engagement file - managed by the web UI (sphinx web).
# Hand edits are fine; comments are not preserved when saved from the UI.
"""


def save_engagement(root: Path, file: str, data: dict, overwrite: bool) -> list[str]:
    p = _eng_path(root, file, must_exist=False)
    if p.name in READ_ONLY:
        return [f"{p.name} is the tracked template - save under a new name"]
    if p.exists() and not overwrite:
        return [f"{p.name} already exists"]
    doc, errs = validate_engagement(data)
    if errs:
        return errs
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(HEADER + yaml.safe_dump(doc, sort_keys=False, allow_unicode=True), encoding="utf-8")
    return []


def delete_engagement(root: Path, file: str) -> None:
    p = _eng_path(root, file, must_exist=True)
    if p.name in READ_ONLY:
        raise ValueError("the template cannot be deleted")
    p.unlink()


def slug_file(name: str) -> str:
    s = re.sub(r"[^a-z0-9]+", "_", name.lower()).strip("_")[:58] or "engagement"
    return f"{s}.yaml"


def _eng_path(root: Path, file: str, must_exist: bool) -> Path:
    if not SAFE_FILE.match(file or ""):
        raise ValueError("file names may contain a-z, 0-9, _ and - and must end in .yaml")
    p = (root / "engagements" / file).resolve()
    if p.parent != (root / "engagements").resolve():
        raise ValueError("bad path")
    if must_exist and not p.is_file():
        raise FileNotFoundError(file)
    return p
