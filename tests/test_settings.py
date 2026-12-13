"""Settings: .env management and engagement editor (backend + routes)."""

import shutil
from pathlib import Path

import pytest

from sphinx_osint.config import load_config
from sphinx_osint.web import settings as st
from sphinx_osint.web.app import create_app

REPO = Path(__file__).resolve().parents[1]
H = {"Host": "127.0.0.1:8473"}


@pytest.fixture
def root(tmp_path, monkeypatch):
    (tmp_path / "engagements").mkdir()
    shutil.copy(REPO / "engagements" / "example.yaml", tmp_path / "engagements" / "example.yaml")
    for k in ("SHODAN_API_KEY", "HUNTER_API_KEY"):
        monkeypatch.delenv(k, raising=False)
    return tmp_path


def test_write_env_preserves_comments_and_masks(root):
    env = root / ".env"
    env.write_text("# my keys\nSHODAN_API_KEY=old\nOTHER=keep\nSHODAN_API_KEY=dupe\n")
    st.write_env(env, {"SHODAN_API_KEY": "abcd1234wxyz", "HUNTER_API_KEY": "h" * 10})
    text = env.read_text()
    assert "# my keys" in text and "OTHER=keep" in text and "dupe" not in text
    assert "SHODAN_API_KEY=abcd1234wxyz" in text and "HUNTER_API_KEY=hhhhhhhhhh" in text
    status = {k["name"]: k for k in st.key_status(env)}
    assert status["SHODAN_API_KEY"]["set"] and status["SHODAN_API_KEY"]["hint"] == "…wxyz"
    assert "abcd1234wxyz" not in str(status)
    st.write_env(env, {"SHODAN_API_KEY": None})
    assert not {k["name"]: k for k in st.key_status(env)}["SHODAN_API_KEY"]["set"]
    with pytest.raises(ValueError):
        st.write_env(env, {"NOT_A_KEY": "x"})
    with pytest.raises(ValueError):
        st.write_env(env, {"SHODAN_API_KEY": "a\nINJECTED=1"})


GOOD = {
    "engagement": {"client": "ACME", "name": "Test", "reference": "R1", "authorisation": "SoW"},
    "scope": {"domains": "acme.com\n*.Acme.co.uk", "org_names": "ACME Corp", "netblocks": "203.0.113.0/24",
              "companies_house_numbers": "01234567", "github_orgs": "acme-corp"},
    "options": {"dork_provider": "serpapi", "threads": "10", "infer_emails": True, "fetch_documents": False,
                "dns_resolvers": "1.1.1.1"},
}


def test_validate_and_save_roundtrip(root):
    assert st.save_engagement(root, "acme.yaml", GOOD, overwrite=False) == []
    cfg = load_config(root / "engagements" / "acme.yaml", root / ".env")
    assert cfg.domains == ["acme.com", "acme.co.uk"]
    assert cfg.options.threads == 10 and cfg.options.dork_provider == "serpapi"
    assert cfg.companies_house_numbers == ["01234567"]
    form = st.read_engagement(root, "acme.yaml")
    assert form["scope"]["netblocks"] == ["203.0.113.0/24"]
    assert st.save_engagement(root, "acme.yaml", GOOD, overwrite=False) == ["acme.yaml already exists"]
    assert st.save_engagement(root, "example.yaml", GOOD, overwrite=True)  # template is read-only


def test_validation_errors(root):
    bad = {"engagement": {"client": ""}, "scope": {"domains": "not a domain", "netblocks": "10.0.0.0/33",
                                                   "companies_house_numbers": "123"},
           "options": {"dork_provider": "bing", "threads": "0", "dns_resolvers": "dns.google"}}
    errs = st.save_engagement(root, "bad.yaml", bad, overwrite=False)
    joined = " | ".join(errs)
    for needle in ("Client name", "authorisation", "Not a valid domain", "CIDR", "8 characters", "dork_provider",
                   "threads", "Resolver"):
        assert needle in joined, needle
    assert not (root / "engagements" / "bad.yaml").exists()
    with pytest.raises(ValueError):
        st.save_engagement(root, "../evil.yaml", GOOD, overwrite=True)


def test_settings_routes(root, tmp_path):
    app = create_app(root, root / "output")
    c = app.test_client()
    tok = {"X-Sphinx-Token": app.config["TOKEN"], **H}
    assert c.get("/settings", headers=H).status_code == 200
    assert c.post("/api/keys", json={"updates": {"SHODAN_API_KEY": "x" * 12}}, headers=H).status_code == 403
    r = c.post("/api/keys", json={"updates": {"SHODAN_API_KEY": "secretvalue1234"}}, headers=tok)
    assert r.status_code == 200 and "secretvalue1234" not in r.get_data(as_text=True)
    assert "secretvalue1234" not in c.get("/api/keys", headers=H).get_data(as_text=True)
    r = c.post("/api/engagement-files", json={"data": GOOD}, headers=tok)
    assert r.get_json() == {"ok": True, "file": "acme.yaml"}
    r = c.post("/api/engagement-files", json={"file": "x.yaml", "data": {"engagement": {}}}, headers=tok)
    assert r.status_code == 400 and r.get_json()["errors"]
    assert c.get("/api/engagement-files/acme.yaml", headers=H).get_json()["engagement"]["client"] == "ACME"
    files = {f["file"] for f in c.get("/api/engagement-files", headers=H).get_json()["files"]}
    assert files == {"acme.yaml", "example.yaml"}
    assert c.post("/api/engagement-files/example.yaml/delete", headers=tok).status_code == 400
    assert c.post("/api/engagement-files/acme.yaml/delete", headers=tok).status_code == 200
    assert not (root / "engagements" / "acme.yaml").exists()
    r = c.post("/api/keys/test", json={"name": "DEHASHED_API_KEY"}, headers=tok).get_json()
    assert r["ok"] is False
