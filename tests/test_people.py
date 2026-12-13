"""People discovery: parsing, merging, email inference, importers, review."""

import io
import json
import zipfile

from sphinx_osint.collectors.people import import_file
from sphinx_osint.collectors.people_extra import (ch_name, derive_pattern, looks_like_name, ooxml_meta,
                                                  parse_linkedin_title, render_pattern)
from sphinx_osint.models import BreachRecord, Dataset, DorkHit
from sphinx_osint.review import apply_review, empty_review, set_excluded, set_finding
from sphinx_osint.scope import Scope


def test_parse_linkedin_title():
    assert parse_linkedin_title("Jane Doe - Chief Financial Officer - ACME | LinkedIn") == (
        "Jane Doe", "Chief Financial Officer", ["Chief Financial Officer", "ACME"])
    name, pos, rest = parse_linkedin_title("John O'Neil, CISSP – ACME Ltd | LinkedIn")
    assert name == "John O'Neil" and pos is None and rest == ["ACME Ltd"]
    assert parse_linkedin_title("LinkedIn Login, Sign in | LinkedIn")[0] is None


def test_names_and_patterns():
    assert looks_like_name("Jane Doe") and not looks_like_name("jdoe") and not looks_like_name("Admin User")
    assert render_pattern("{first}.{last}", "José Álvarez") == "jose.alvarez"
    assert render_pattern("{f}{last}", "Jane van Doe") == "jdoe"
    pairs = [("Jane Doe", "jane.doe"), ("Bob Smith", "bob.smith"), ("Ann Lee", "ann.lee"), ("Tim Roe", "troe")]
    assert derive_pattern(pairs) == ("{first}.{last}", 3)
    assert derive_pattern(pairs[:2]) is None  # too little evidence
    assert ch_name("SMITH, John Andrew") == "John Andrew Smith"


def test_add_person_merges_by_name():
    ds = Dataset(engagement={}, scope={})
    ds.add_person(None, "linkedin_search", name="Jane Doe", position="CFO")
    ds.add_person("jane.doe@acme.com", "hunter", name="Jane  Doe")
    assert len(ds.people) == 1
    p = ds.people["jane.doe@acme.com"]
    assert p.position == "CFO" and p.sources == {"linkedin_search", "hunter"}
    # same name, different confirmed email => different people
    ds.add_person("jane.doe2@acme.com", "hunter", name="Jane Doe")
    assert len(ds.people) == 2


def _ctx(ds, cfg_overrides=None):
    from types import SimpleNamespace

    from sphinx_osint.collectors.base import Context
    from sphinx_osint.config import Options

    opts = Options(**(cfg_overrides or {}))
    cfg = SimpleNamespace(options=opts, email_domains=["acme.com"], domains=["acme.com"], key=lambda k: None)
    return Context(cfg=cfg, scope=Scope(["acme.com"]), ds=ds, session=None, evidence=None)


def test_infer_emails_from_derived_pattern_and_merge():
    from sphinx_osint.collectors.people_extra import InferEmails

    ds = Dataset(engagement={}, scope={})
    for n in ("Jane Doe", "Bob Smith", "Ann Lee"):
        first, last = n.lower().split()
        ds.add_person(f"{first}.{last}@acme.com", "hunter", name=n)
    ds.add_person("tom.hall@acme.com", "dehashed")  # observed, no name yet
    ds.add_person(None, "linkedin_search", name="Tom Hall", position="IT Manager")
    ds.add_person(None, "companies_house", name="Sara Khan", position="Director")
    InferEmails(_ctx(ds)).collect()
    assert "sara.khan@acme.com" in ds.people and ds.people["sara.khan@acme.com"].email_inferred
    tom = ds.people["tom.hall@acme.com"]
    assert tom.name == "Tom Hall" and tom.position == "IT Manager" and not tom.email_inferred
    assert not any(p.email is None for p in ds.people.values())


def test_ooxml_meta():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("docProps/core.xml", """<?xml version="1.0"?>
<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties"
 xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:dcterms="http://purl.org/dc/terms/">
<dc:creator>Jane Doe</dc:creator><cp:lastModifiedBy>jdoe</cp:lastModifiedBy></cp:coreProperties>""")
        z.writestr("docProps/app.xml", """<?xml version="1.0"?>
<Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/extended-properties">
<Application>Microsoft Office Word</Application><AppVersion>16.0000</AppVersion><Company>ACME</Company></Properties>""")
    m = ooxml_meta(buf.getvalue())
    assert m["author"] == "Jane Doe" and m["last_modified_by"] == "jdoe"
    assert m["creator_tool"] == "Microsoft Office Word 16.0000" and m["company"] == "ACME"


def test_importers(tmp_path):
    scope = Scope(["acme.com"])
    ds = Dataset(engagement={}, scope={})
    h = tmp_path / "h.json"
    h.write_text(json.dumps({"emails": ["a@acme.com", "x@evil.com"], "hosts": ["vpn.acme.com:1.2.3.4", "evil.com"]}))
    assert import_file(ds, h, scope) == 2
    assert "vpn.acme.com" in ds.subdomains and "a@acme.com" in ds.people
    c = tmp_path / "names.csv"
    c.write_text("Datetime,Search,Name,Title,URL\nx,google,Bob Smith,Engineer at ACME,https://linkedin.com/in/bob\n")
    assert import_file(ds, c, scope) == 1
    assert ds.people["bob smith"].linkedin == "https://linkedin.com/in/bob"
    t = tmp_path / "names.txt"
    t.write_text("Carol White\nc.white@acme.com\nnoise\n")
    assert import_file(ds, t, scope) == 2


def test_review_filters_and_edits():
    ds = Dataset(engagement={}, scope={"domains": ["acme.com"]})
    ds.add_person("a@acme.com", "dehashed")
    ds.breaches = [BreachRecord(email="a@acme.com", username=None, name=None, database_name="X", has_password=True),
                   BreachRecord(email="b@acme.com", username=None, name=None, database_name="X")]
    ds.dorks = [DorkHit(category="Configuration files", dork="d", url="https://acme.com/.env"),
                DorkHit(category="Configuration files", dork="d", url="https://acme.com/fp.env")]
    rv = empty_review()
    set_excluded(rv, "breaches", "a@acme.com", True, "test account")
    set_excluded(rv, "dorks", "https://acme.com/fp.env", True, "false positive")
    out = apply_review(ds, rv)
    assert [b.email for b in out.breaches] == ["b@acme.com"]
    assert [d.url for d in out.dorks] == ["https://acme.com/.env"]
    assert len(ds.breaches) == 2  # raw untouched
    breach = next(f for f in out.findings if "breaches" in f.title)
    assert breach.severity == "medium"  # plaintext record excluded -> severity drops
    set_finding(rv, breach.title, severity="low", notes="client confirmed resets")
    set_finding(rv, "Publicly indexed content: Configuration files", exclude=True)
    out = apply_review(ds, rv)
    b2 = next(f for f in out.findings if "breaches" in f.title)
    assert b2.severity == "low" and "Analyst note: client confirmed resets" in b2.evidence
    assert not any(f.title.startswith("Publicly indexed") for f in out.findings)
