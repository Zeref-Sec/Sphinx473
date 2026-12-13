"""Collector behaviour against a fake HTTP session: GitHub scoring, Shodan
plan handling/errors, Hunter pagination limits, Shodan import."""

import gzip
import json
from types import SimpleNamespace

import pytest

from sphinx_osint.code_analysis import analyse, domain_regex
from sphinx_osint.collectors.base import Context, Skip
from sphinx_osint.collectors.people import GitHubCode, Hunter, import_file
from sphinx_osint.collectors.shodan_ import ShodanError, ShodanHosts, ShodanSearch, _ShodanBase
from sphinx_osint.config import Options
from sphinx_osint.models import Dataset
from sphinx_osint.scope import Scope


class Resp:
    def __init__(self, status=200, body=None, text=None, headers=None):
        self.status_code = status
        self._body = body
        self.text = text if text is not None else json.dumps(body or {})
        self.headers = headers or {}
        self.reason = "x"

    def json(self):
        if self._body is None:
            raise ValueError
        return self._body

    def iter_content(self, n):
        yield self.text.encode()

    def raise_for_status(self):
        if self.status_code >= 400:
            raise RuntimeError(self.status_code)


class FakeHTTP:
    def __init__(self, router):
        self.router = router
        self.calls = []

    def get(self, url, params=None, headers=None, **kw):
        self.calls.append((url, dict(params or {})))
        return self.router(url, params or {})


class NullEvidence:
    def save(self, *a, **k):
        pass


def ctx(router, keys=None, **opts):
    cfg = SimpleNamespace(options=Options(**opts), domains=["acme.com"], email_domains=["acme.com"],
                          org_names=["ACME Corp"], github_orgs=["acme-corp"],
                          key=lambda k: (keys or {}).get(k, "k"))
    ds = Dataset(engagement={}, scope={})
    return Context(cfg=cfg, scope=Scope(["acme.com"], org_names=["ACME Corp"]), ds=ds, session=FakeHTTP(router),
                   evidence=NullEvidence())


@pytest.fixture(autouse=True)
def _no_sleep(monkeypatch):
    import time
    monkeypatch.setattr(time, "sleep", lambda s: None)
    _ShodanBase._info_cache.clear()


# ------------------------------------------------------------ code analysis
@pytest.mark.parametrize("text,path,expect", [
    ("smtp:\n  host: mail.acme.com\n  password: 'Xk9#pL2vQw8!zR'\n", "config/app.yml", "high"),
    ('DB = "postgres://svc:S3cr3tP4ss@db01.acme.com/prod"\n', "settings.py", "high"),
    ("Email support@acme.com if you forgot your password.\n", "README.md", "low"),
    ("host = acme.com\npassword = 'changeme'\ntoken = os.environ['T']\n", "config.ini", "low"),
    ("acme company com password\n", "notes.txt", "low"),  # tokens only, no exact domain
    ("u = 'https://acme.com.evil.net'\npassword='Hunter2Hunter2xx'\n", "app.js", "low"),  # lookalike
])
def test_analyse_levels(text, path, expect):
    assert analyse(text, ["acme.com"], path).confidence == expect


def test_analyse_redacts_and_never_returns_secret():
    a = analyse("api.acme.com\nAPI_TOKEN=4e8f1c2a9b7d6e5f\n", ["acme.com"], ".env")
    blob = json.dumps(a.to_dict())
    assert "4e8f1c2a9b7d6e5f" not in blob and "4e" in a.signals[0]["preview"]


def test_domain_regex():
    rx = domain_regex(["acme.com"])
    assert rx.search("x@acme.com") and rx.search("https://vpn.acme.com/x")
    assert not rx.search("notacme.com") and not rx.search("acme.com.evil.net") and not rx.search("acme-com")


def test_github_collector_scores_and_dedupes():
    items = [
        {"url": "https://api.github.com/repos/acme-corp/app/contents/.env?ref=1", "path": ".env",
         "html_url": "https://github.com/acme-corp/app/blob/1/.env",
         "repository": {"full_name": "acme-corp/app", "owner": {"login": "acme-corp"}, "fork": False}},
        {"url": "https://api.github.com/repos/x/docs/contents/README.md?ref=2", "path": "README.md",
         "html_url": "https://github.com/x/docs/blob/2/README.md",
         "repository": {"full_name": "x/docs", "owner": {"login": "x"}, "fork": False}},
    ]
    files = {".env": "SMTP_HOST=mail.acme.com\nSMTP_PASSWORD=Zq8!vL2#pW9xK4\n",
             "README.md": "Questions? support@acme.com. Never share your password.\n"}

    def router(url, params):
        if "search/code" in url:
            return Resp(body={"items": items})
        return Resp(text=files[url.split("/contents/")[1].split("?")[0]])

    c = ctx(router)
    GitHubCode(c).collect()
    hits = {h.path: h for h in c.ds.code}
    assert len(c.ds.code) == 2  # same files across 10 queries -> fetched/scored once
    assert hits[".env"].confidence == "high" and hits[".env"].client_repo
    assert hits["README.md"].confidence == "low"
    assert "Zq8!vL2#pW9xK4" not in json.dumps([h.__dict__ for h in c.ds.code])
    from sphinx_osint import findings
    f = [x for x in findings.generate(c.ds) if "source code" in x.title]
    assert len(f) == 1 and f[0].severity == "high" and len(f[0].affected) == 1


# ------------------------------------------------------------------ shodan
def test_shodan_search_skips_without_credits():
    def router(url, params):
        if url.endswith("/api-info"):
            return Resp(body={"plan": "oss", "query_credits": 0})
        raise AssertionError("search must not be called")

    with pytest.raises(Skip, match="query credits"):
        ShodanSearch(ctx(router)).collect()


def test_shodan_search_plan_denied_is_skip_with_shodan_message():
    def router(url, params):
        if url.endswith("/api-info"):
            return Resp(body={"plan": "dev", "query_credits": 100})
        return Resp(403, {"error": "Access denied (403 Forbidden)"})

    with pytest.raises(Skip, match="Access denied"):
        ShodanSearch(ctx(router)).collect()


def test_shodan_search_continues_past_failed_query_and_attributes():
    banner_in = {"ip_str": "198.51.100.7", "port": 443, "hostnames": ["vpn.acme.com"], "org": "Hosting"}
    banner_cert = {"ip_str": "198.51.100.8", "port": 8443, "hostnames": [], "org": "Cloud",
                   "ssl": {"cert": {"subject": {"CN": "portal.acme.com"}}}}
    banner_out = {"ip_str": "198.51.100.9", "port": 80, "hostnames": ["acme.com.evil.net"], "org": "Other"}

    def router(url, params):
        if url.endswith("/api-info"):
            return Resp(body={"plan": "dev", "query_credits": 50})
        q = params["query"]
        if q.startswith("hostname:"):
            return Resp(503, {"error": "Search request timed out"})
        if q.startswith("ssl.cert"):
            return Resp(body={"total": 3, "matches": [banner_in, banner_cert, banner_out]})
        return Resp(body={"total": 0, "matches": []})

    c = ctx(router)
    col = ShodanSearch(c)
    assert col.collect() == 2
    assert {s.ip for s in c.ds.services} == {"198.51.100.7", "198.51.100.8"}
    assert any("timed out" in n for n in col.notes)


def test_shodan_bad_key_message():
    def router(url, params):
        return Resp(401, text="<html>Unauthorized</html>")

    c = ctx(router)
    c.ds.add_ip("93.184.216.34", "dns").ownership = "client"  # must be a public IP to be looked up
    with pytest.raises(ShodanError, match="rejected"):
        ShodanHosts(c).collect()


def test_import_shodan_download(tmp_path):
    p = tmp_path / "acme.json.gz"
    with gzip.open(p, "wt", encoding="utf-8") as fh:
        fh.write(json.dumps({"ip_str": "198.51.100.7", "port": 22, "hostnames": ["ssh.acme.com"]}) + "\n")
        fh.write(json.dumps({"ip_str": "203.0.113.1", "port": 80, "hostnames": ["other.org"]}) + "\n")
    ds = Dataset(engagement={}, scope={})
    assert import_file(ds, p, Scope(["acme.com"])) == 1
    assert "ssh.acme.com" in ds.subdomains and ds.services[0].source == "shodan_import"


# ------------------------------------------------------------------ hunter
def _email(i, typ="personal"):
    return {"value": f"user{i}@acme.com", "type": typ, "first_name": f"U{i}" if typ == "personal" else None,
            "last_name": "Test" if typ == "personal" else None, "confidence": 90,
            "verification": {"status": "valid"},
            "sources": [{"last_seen_on": "2026-01-01", "still_on_page": i != 0}]}


def test_hunter_free_plan_falls_back_to_limit_10():
    def router(url, params):
        if params["limit"] > 10:
            return Resp(400, {"errors": [{"id": "pagination_error", "details": "limit too high for plan"}]})
        if params["offset"] >= 10:
            return Resp(400, {"errors": [{"id": "pagination_error", "details": "upgrade"}]})
        emails = [_email(i) for i in range(9)] + [_email(99, "generic")]
        return Resp(body={"data": {"pattern": "{first}.{last}", "emails": emails}, "meta": {"results": 40}})

    c = ctx(router)
    col = Hunter(c)
    assert col.collect() == 9
    assert [p["limit"] for _, p in c.session.calls] == [100, 10, 10]
    assert c.ds.email_pattern["acme.com"] == "{first}.{last}@acme.com"
    assert c.ds.people["user1@acme.com"].verification == "valid"
    assert c.ds.people["user0@acme.com"].stale
    assert "user99@acme.com" not in c.ds.people
    assert any("generic" in n for n in col.notes) and any("limit" in n for n in col.notes)


def test_hunter_respects_max_results_and_errors():
    def router(url, params):
        return Resp(body={"data": {"emails": [_email(i + params["offset"]) for i in range(params["limit"])]},
                          "meta": {"results": 500}})

    c = ctx(router, hunter_max_results=20)
    assert Hunter(c).collect() == 20

    c2 = ctx(lambda u, p: Resp(401, {"errors": [{"id": "authentication_failed", "details": "No user found"}]}))
    with pytest.raises(RuntimeError, match="No user found"):
        Hunter(c2).collect()
    c3 = ctx(lambda u, p: Resp(429, {"errors": [{"id": "too_many_requests", "details": "usage limit reached"}]}))
    with pytest.raises(Skip, match="usage limit"):
        Hunter(c3).collect()
