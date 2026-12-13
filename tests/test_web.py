"""Web UI: guards, review endpoints, export."""

import zipfile

import pytest

from sphinx_osint.models import BreachRecord, Dataset, DorkHit
from sphinx_osint.web.app import create_app


@pytest.fixture
def client(tmp_path):
    out = tmp_path / "output"
    eng = out / "acme_2026-12-13"
    eng.mkdir(parents=True)
    ds = Dataset(engagement={"name": "T", "client": "ACME"}, scope={"domains": ["acme.com"]})
    sd = ds.add_subdomain("www.acme.com", "acme.com", "crtsh")
    sd.resolves = True
    ds.dorks = [DorkHit(category="Configuration files", dork="d", url="https://www.acme.com/.env",
                        snippet="<script>alert(1)</script>")]
    ds.breaches = [BreachRecord(email="a@acme.com", username=None, name=None, database_name="X")]
    ds.save(eng / "sphinx.json")
    app = create_app(tmp_path, out)
    app.testing = True
    c = app.test_client()
    c.token = app.config["TOKEN"]
    return c


H = {"Host": "127.0.0.1:8473"}


def post(c, url, body, token=True):
    headers = dict(H)
    if token:
        headers["X-Sphinx-Token"] = c.token
    return c.post(url, json=body, headers=headers)


def test_guards(client):
    assert client.get("/", headers={"Host": "evil.example"}).status_code == 403  # DNS rebinding
    assert post(client, "/api/e/acme_2026-12-13/exclude", {"table": "dorks", "keys": ["x"]}, token=False).status_code == 403
    assert client.get("/api/e/..%2f..%2fetc/summary", headers=H).status_code == 404
    r = client.get("/", headers=H)
    assert r.status_code == 200 and "Content-Security-Policy" in r.headers


def test_listing_and_tables(client):
    data = client.get("/api/engagements", headers=H).get_json()
    assert data["engagements"][0]["client"] == "ACME"
    t = client.get("/api/e/acme_2026-12-13/table/dorks", headers=H).get_json()
    assert t["rows"][0]["key"] == "https://www.acme.com/.env"
    assert client.get("/e/acme_2026-12-13", headers=H).status_code == 200


def test_exclude_finding_edit_and_export(client):
    eid = "acme_2026-12-13"
    f = client.get(f"/api/e/{eid}/findings", headers=H).get_json()["findings"]
    assert any(x["title"].startswith("Publicly indexed") for x in f)
    assert post(client, f"/api/e/{eid}/exclude", {"table": "dorks", "keys": ["https://www.acme.com/.env"],
                                                  "excluded": True, "reason": "fp"}).status_code == 200
    f = client.get(f"/api/e/{eid}/findings", headers=H).get_json()["findings"]
    assert not any(x["title"].startswith("Publicly indexed") for x in f)
    breach = next(x for x in f if "breaches" in x["title"])
    assert post(client, f"/api/e/{eid}/finding", {"original_title": breach["original_title"],
                                                  "fields": {"severity": "bogus"}}).status_code == 400
    assert post(client, f"/api/e/{eid}/finding", {"original_title": breach["original_title"],
                                                  "fields": {"severity": "low", "title": "Renamed"}}).status_code == 200
    f = client.get(f"/api/e/{eid}/findings", headers=H).get_json()["findings"]
    b = next(x for x in f if x["original_title"] == breach["original_title"])
    assert b["title"] == "Renamed" and b["severity"] == "low" and b["edited"]

    r = post(client, f"/api/e/{eid}/export", {"formats": ["canopy_csv", "finding_md"]}).get_json()
    z = client.get(r["download"], headers=H)
    assert z.status_code == 200
    import io
    names = zipfile.ZipFile(io.BytesIO(z.data)).namelist()
    assert "findings/findings_canopy.csv" in names and not any(n.endswith(".xlsx") for n in names)
    csv_text = zipfile.ZipFile(io.BytesIO(z.data)).read("findings/findings_canopy.csv").decode("utf-8-sig")
    assert "Renamed" in csv_text and "Publicly indexed" not in csv_text
    assert post(client, f"/api/e/{eid}/export", {"formats": []}).status_code == 400


def test_finding_save_stores_only_changes(client):
    eid = "acme_2026-12-13"
    f = client.get(f"/api/e/{eid}/findings", headers=H).get_json()["findings"]
    b = next(x for x in f if "breaches" in x["title"])
    post(client, f"/api/e/{eid}/finding", {"original_title": b["original_title"], "fields": {
        "severity": "low", "description": b["description"], "impact": b["impact"], "recommendation": "Custom"}})
    import json
    from pathlib import Path
    rv = json.loads((Path(client.application.config["OUTPUT"]) / eid / "review.json").read_text())
    assert rv["findings"][b["original_title"]] == {"severity": "low", "recommendation": "Custom"}
