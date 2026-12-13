"""Offline tests: scope enforcement, redaction, findings, exports, round-trip."""

from pathlib import Path

import pytest

from sphinx_osint import findings, reporting
from sphinx_osint.collectors.dorks import DORKS, manual_links
from sphinx_osint.collectors.infra import classify_provider
from sphinx_osint.collectors.people import import_people_csv, redact_entry
from sphinx_osint.models import BreachRecord, Dataset, DorkHit, Service
from sphinx_osint.scope import Scope, normalise_host


@pytest.fixture
def scope():
    return Scope(["acme.com"], netblocks=["203.0.113.0/24"], org_names=["ACME Corp"], exclude=["old.acme.com"])


@pytest.fixture
def ds():
    d = Dataset(engagement={"name": "Test", "client": "ACME"}, scope={"domains": ["acme.com"]})
    for h in ("www.acme.com", "dev-api.acme.com", "shop.acme.com"):
        sd = d.add_subdomain(h, "acme.com", "crtsh")
        sd.resolves = True
        sd.a = ["203.0.113.10"]
    d.subdomains["shop.acme.com"].cname = ["acme-shop.azurewebsites.net"]
    d.subdomains["shop.acme.com"].takeover_candidate = "Azure App Service"
    a = d.add_ip("203.0.113.10", "dns", "www.acme.com")
    a.ownership = "client"
    a.vulns = ["CVE-2024-0001"]
    d.services.append(Service(ip="203.0.113.10", port=3389, product="Remote Desktop", timestamp="2026-12-01T00:00"))
    d.services.append(Service(ip="203.0.113.10", port=443, title="FortiGate - Login"))
    cdn = d.add_ip("104.16.0.1", "dns", "www.acme.com")
    cdn.ownership = "cdn"
    d.services.append(Service(ip="104.16.0.1", port=3306))  # CDN: must not produce a finding
    d.dns["acme.com"] = {"MX": ["10 mx.acme.com"], "TXT": [], "SPF": ["v=spf1 include:x +all"], "DMARC": []}
    d.whois["acme.com"] = {"days_to_expiry": 20, "expires": "2027-01-01", "status": ["active"]}
    d.breaches = [
        BreachRecord(email="a@acme.com", username=None, name="A", database_name="LinkedIn", has_password=True),
        BreachRecord(email="b@acme.com", username=None, name=None, database_name="Adobe", has_hash=True),
    ]
    d.dorks = [DorkHit(category="Configuration files", dork="site:acme.com ext:env", url="https://www.acme.com/.env")]
    return d


def test_normalise_host():
    assert normalise_host("*.Foo.ACME.com.") == "foo.acme.com"
    assert normalise_host("https://a.acme.com:8443/x") == "a.acme.com"
    assert normalise_host("not a host") is None
    assert normalise_host("") is None


def test_scope_hosts(scope):
    assert scope.host_in_scope("acme.com")
    assert scope.host_in_scope("x.y.acme.com")
    assert not scope.host_in_scope("acme.com.evil.net")
    assert not scope.host_in_scope("notacme.com")
    assert not scope.host_in_scope("old.acme.com")
    assert not scope.host_in_scope("a.old.acme.com")


def test_scope_ip_org_email(scope):
    assert scope.ip_in_netblocks("203.0.113.5")
    assert not scope.ip_in_netblocks("198.51.100.1")
    assert scope.org_matches("ACME Corp Ltd")
    assert not scope.org_matches("Amazon.com, Inc.")
    assert scope.email_in_scope("Bob@ACME.com")
    assert scope.email_in_scope("bob@uk.acme.com")
    assert not scope.email_in_scope("bob@acme.com.attacker.io")


def test_dehashed_redaction_drops_secrets():
    e = {"email": ["a@acme.com"], "password": ["hunter2"], "hashed_password": ["abc"], "database_name": "X"}
    r = redact_entry(e)
    assert "password" not in r and "hashed_password" not in r
    assert r["has_password"] and r["has_hash"]
    assert "hunter2" not in str(r)
    assert not redact_entry({"email": "a@acme.com", "password": []})["has_password"]


def test_classify_provider():
    assert classify_provider("AMAZON-02", None) == ("AWS", "cloud")
    assert classify_provider("CLOUDFLARENET", None) == ("Cloudflare", "cdn")
    assert classify_provider("Some ISP", "Random Ltd") == (None, None)


def test_findings(ds):
    fs = findings.generate(ds)
    titles = [f.title for f in fs]
    assert "RDP exposed to the internet" in titles
    assert not any("MySQL" in t for t in titles)  # CDN service ignored
    assert any("subdomain takeover" in t.lower() for t in titles)
    assert any("Permissive SPF" in t for t in titles)
    assert any("No DMARC" in t for t in titles)
    assert any("expires soon" in t for t in titles)
    assert any("transfer lock" in t for t in titles)
    assert any("Non-production" in t for t in titles)
    assert any("remote access" in t.lower() for t in titles)
    breach = next(f for f in fs if "breaches" in f.title)
    assert breach.severity == "high"
    dork = next(f for f in fs if f.title.startswith("Publicly indexed"))
    assert dork.severity == "medium"  # unreviewed dork hits capped
    assert [f.id for f in fs] == [f"SPX-{i:03d}" for i in range(1, len(fs) + 1)]
    sev_rank = [findings.SEV_ORDER[f.severity] for f in fs]
    assert sev_rank == sorted(sev_rank)


def test_exports_and_roundtrip(ds, tmp_path: Path):
    ds.findings = findings.generate(ds)
    ds.save(tmp_path / "sphinx.json")
    reporting.write_selected(ds, tmp_path)
    for p in ("sphinx.json", "sphinx_report.xlsx", "report.md", "findings/findings_canopy.csv",
              "csv/subdomains.csv", "csv/breached_accounts.csv", "csv/dork_checklist.csv"):
        assert (tmp_path / p).exists(), p
    again = Dataset.load(tmp_path / "sphinx.json")
    assert set(again.subdomains) == set(ds.subdomains)
    assert again.ips["203.0.113.10"].hostnames == {"www.acme.com"}
    assert len(again.findings) == len(ds.findings)
    # no secrets ever written
    blob = (tmp_path / "sphinx.json").read_text()
    assert "password\":" not in blob.replace("has_password", "")


def test_manual_dorks():
    rows = manual_links(["acme.com"])
    assert len(rows) == len(DORKS)
    assert all("acme.com" in r["dork"] for r in rows)
    assert rows[0]["google"].startswith("https://www.google.com/search?q=")


def test_import_people(tmp_path, scope):
    ds = Dataset(engagement={}, scope={"domains": ["acme.com"]})
    f = tmp_path / "p.csv"
    f.write_text("name,email,title,linkedin\nJane Doe,jane@acme.com,CFO,https://linkedin.com/in/jd\n"
                 "Evil,x@other.com,,\nNo Email,,Engineer,\n", encoding="utf-8")
    assert import_people_csv(ds, f, scope) == 2
    assert ds.people["jane@acme.com"].position == "CFO"
