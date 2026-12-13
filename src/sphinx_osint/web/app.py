"""Local web UI for reviewing results, excluding false positives, editing
findings, launching runs and exporting chosen formats.

Security: binds to 127.0.0.1 by default. State-changing requests need the
per-process token (sent as X-Sphinx-Token), and the Host header must be a
loopback name - this blocks CSRF from other sites and DNS rebinding.
"""

from __future__ import annotations

import os
import re
import secrets
import shutil
import subprocess
import sys
import threading
import time
import uuid
from datetime import datetime
from pathlib import Path

from flask import Flask, abort, jsonify, render_template, request, send_file

from .. import findings as findings_mod
from ..models import Dataset
from ..reporting import FORMATS, stats, write_selected
from ..review import (TABLES as REVIEW_TABLES, apply_finding_edits, apply_review, load_review, save_review,
                      set_excluded, set_finding)
from . import settings as st
from .tables import TABLES

SAFE_NAME = re.compile(r"^[A-Za-z0-9_.-]+$")


def create_app(root: Path, output: Path) -> Flask:
    app = Flask(__name__)
    app.json.sort_keys = False  # keep stats/table column order
    app.config["TOKEN"] = secrets.token_urlsafe(24)
    app.config["ROOT"] = root.resolve()
    app.config["OUTPUT"] = output.resolve()
    jobs: dict[str, dict] = {}
    cache: dict[Path, tuple[float, Dataset]] = {}
    lock = threading.Lock()

    # ------------------------------------------------------------ guards
    @app.before_request
    def guard():
        host = (request.host or "").split(":")[0].strip("[]")
        allowed = {"127.0.0.1", "localhost", "::1"} | set(app.config.get("EXTRA_HOSTS", []))
        if host not in allowed:
            abort(403, "host not allowed")
        if request.method not in ("GET", "HEAD") and not secrets.compare_digest(
                request.headers.get("X-Sphinx-Token", ""), app.config["TOKEN"]):
            abort(403, "missing or bad token")

    @app.after_request
    def headers(resp):
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["Referrer-Policy"] = "no-referrer"
        resp.headers["Content-Security-Policy"] = (
            "default-src 'self'; style-src 'self'; script-src 'self'; img-src 'self' data:; frame-ancestors 'none'")
        return resp

    # ------------------------------------------------------------ helpers
    def eng_dir(eid: str) -> Path:
        if not SAFE_NAME.match(eid):
            abort(404)
        d = app.config["OUTPUT"] / eid
        if not (d / "sphinx.json").is_file():
            abort(404)
        return d

    def load(eid: str) -> tuple[Path, Dataset]:
        d = eng_dir(eid)
        p = d / "sphinx.json"
        mtime = p.stat().st_mtime
        with lock:
            hit = cache.get(p)
            if hit and hit[0] == mtime:
                return d, hit[1]
        ds = Dataset.load(p)
        if not ds.findings:
            ds.findings = findings_mod.generate(ds)
        with lock:
            cache[p] = (mtime, ds)
        return d, ds

    def engagements() -> list[dict]:
        out = []
        base = app.config["OUTPUT"]
        if base.is_dir():
            for d in sorted(base.iterdir(), key=lambda x: x.stat().st_mtime, reverse=True):
                if (d / "sphinx.json").is_file():
                    try:
                        _, ds = load(d.name)
                    except Exception:  # noqa: BLE001
                        continue
                    rv = load_review(d)
                    out.append({
                        "id": d.name, "client": ds.engagement.get("client"), "name": ds.engagement.get("name"),
                        "generated": ds.generated, "domains": ds.scope.get("domains", []),
                        "subdomains": len(ds.subdomains), "people": len(ds.people), "findings": len(ds.findings),
                        "excluded": sum(len(v) for v in rv["excluded"].values()),
                    })
        return out

    def configs() -> list[str]:
        d = app.config["ROOT"] / "engagements"
        return sorted(p.name for p in d.glob("*.yaml")) if d.is_dir() else []

    def env_path() -> Path:
        return app.config["ROOT"] / ".env"

    # ------------------------------------------------------------ pages
    @app.get("/")
    def index():
        return render_template("index.html", token=app.config["TOKEN"])

    @app.get("/e/<eid>")
    def engagement(eid):
        _, ds = load(eid)
        return render_template("engagement.html", token=app.config["TOKEN"], eid=eid, eng=ds.engagement,
                               tables=[(k, v[0]) for k, v in TABLES.items()], formats=FORMATS)

    # ------------------------------------------------------------ API
    @app.get("/api/engagements")
    def api_engagements():
        return jsonify(engagements=engagements(), configs=configs(),
                       jobs=sorted(({k: v[k] for k in ("id", "config", "active", "status", "started", "outdir")}
                                    for v in jobs.values()), key=lambda j: j["started"], reverse=True))

    @app.get("/api/e/<eid>/summary")
    def api_summary(eid):
        d, ds = load(eid)
        rv = load_review(d)
        reviewed = apply_review(ds, rv)
        sev = {s: 0 for s in ("critical", "high", "medium", "low", "info")}
        for f in reviewed.findings:
            sev[f.severity] = sev.get(f.severity, 0) + 1
        return jsonify(
            engagement=ds.engagement, scope=ds.scope, generated=ds.generated,
            raw=stats(ds), reviewed=stats(reviewed), severity=sev,
            excluded={k: len(v) for k, v in rv["excluded"].items()},
            runs=[r.__dict__ for r in ds.runs], review_updated=rv.get("updated"),
            email_pattern=ds.email_pattern,
        )

    @app.get("/api/e/<eid>/table/<name>")
    def api_table(eid, name):
        if name not in TABLES:
            abort(404)
        d, ds = load(eid)
        ex = load_review(d)["excluded"].get(name, {})
        cols, rows = TABLES[name][1](ds)
        return jsonify(columns=cols, rows=[
            {"key": k, "cells": cells, "excluded": k in ex, "reason": (ex.get(k) or {}).get("reason", "")}
            for k, cells in rows])

    @app.post("/api/e/<eid>/exclude")
    def api_exclude(eid):
        d = eng_dir(eid)
        body = request.get_json(force=True)
        table = body.get("table")
        if table not in REVIEW_TABLES:
            abort(400, "bad table")
        keys = body.get("keys") or []
        with lock:
            rv = load_review(d)
            for k in keys:
                set_excluded(rv, table, str(k), bool(body.get("excluded", True)), str(body.get("reason", ""))[:500])
            save_review(d, rv)
        return jsonify(ok=True, count=len(keys))

    @app.get("/api/e/<eid>/findings")
    def api_findings(eid):
        d, ds = load(eid)
        rv = load_review(d)
        base = apply_review(ds, {**rv, "findings": {}})  # exclusions applied, no edits
        edits = rv.get("findings", {})
        out = []
        for f in base.findings:
            e = edits.get(f.title, {})
            out.append({
                "original_title": f.title, "title": e.get("title") or f.title,
                "severity": e.get("severity") or f.severity, "generated_severity": f.severity,
                "category": f.category,
                "description": e.get("description") or f.description,
                "impact": e.get("impact") or f.impact,
                "recommendation": e.get("recommendation") or f.recommendation,
                "notes": e.get("notes", ""), "excluded": bool(e.get("exclude")),
                "edited": bool(set(e) - {"exclude"}),
                "affected": f.affected, "evidence": f.evidence, "references": f.references,
            })
        order = findings_mod.SEV_ORDER
        out.sort(key=lambda x: (x["excluded"], order.get(x["severity"], 9), x["category"], x["title"]))
        return jsonify(findings=out)

    @app.post("/api/e/<eid>/finding")
    def api_finding(eid):
        d = eng_dir(eid)
        body = request.get_json(force=True)
        title = body.get("original_title")
        if not title:
            abort(400)
        fields = body.get("fields") or {}
        if fields.get("severity") and fields["severity"] not in findings_mod.SEV_ORDER:
            abort(400, "bad severity")
        # Store only real changes, so text regenerated from new data (e.g. a
        # re-run finds more breaches) isn't masked by a stale identical copy.
        _, ds = load(eid)
        with lock:
            base = apply_review(ds, {**load_review(d), "findings": {}})
        gen = next((f for f in base.findings if f.title == title), None)
        if gen is not None:
            for k in ("title", "severity", "description", "impact", "recommendation"):
                if k in fields and isinstance(fields[k], str) and fields[k].strip() == (getattr(gen, k) or "").strip():
                    fields[k] = ""
        with lock:
            rv = load_review(d)
            if body.get("reset"):
                rv["findings"].pop(title, None)
            else:
                set_finding(rv, title, **{k: (str(v)[:20000] if not isinstance(v, bool) else v)
                                          for k, v in fields.items()})
            save_review(d, rv)
        return jsonify(ok=True)

    @app.post("/api/e/<eid>/export")
    def api_export(eid):
        d, ds = load(eid)
        body = request.get_json(force=True)
        formats = [f for f in body.get("formats", []) if f in FORMATS]
        if not formats:
            abort(400, "choose at least one format")
        reviewed = apply_review(ds, load_review(d))
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        target = d / "exports" / stamp
        write_selected(reviewed, target, formats)
        shutil.make_archive(str(target), "zip", root_dir=target)
        return jsonify(ok=True, download=f"/e/{eid}/download/{stamp}.zip", folder=str(target),
                       findings=len(reviewed.findings))

    @app.get("/e/<eid>/download/<name>")
    def download(eid, name):
        d = eng_dir(eid)
        if not re.match(r"^\d{8}_\d{6}\.zip$", name):
            abort(404)
        p = d / "exports" / name
        if not p.is_file():
            abort(404)
        return send_file(p, as_attachment=True, download_name=f"{eid}_{name}")

    # ------------------------------------------------------------ settings
    @app.get("/settings")
    def settings_page():
        return render_template("settings.html", token=app.config["TOKEN"])

    @app.get("/api/keys")
    def api_keys():
        return jsonify(keys=st.key_status(env_path()), env_file=str(env_path()))

    @app.post("/api/keys")
    def api_keys_set():
        body = request.get_json(force=True)
        updates = {k: (v if isinstance(v, str) else None) for k, v in (body.get("updates") or {}).items()}
        try:
            with lock:
                st.write_env(env_path(), updates)
        except ValueError as exc:
            abort(400, str(exc))
        return jsonify(ok=True, keys=st.key_status(env_path()))

    @app.post("/api/keys/test")
    def api_keys_test():
        name = (request.get_json(force=True) or {}).get("name", "")
        from ..http import make_session

        ok, msg = st.test_key(make_session(15), env_path(), name)
        return jsonify(ok=ok, message=msg)

    @app.get("/api/engagement-files")
    def api_eng_files():
        return jsonify(files=st.list_engagements(app.config["ROOT"]))

    @app.get("/api/engagement-files/<file>")
    def api_eng_file(file):
        try:
            return jsonify(st.read_engagement(app.config["ROOT"], file))
        except FileNotFoundError:
            abort(404)
        except ValueError as exc:
            abort(400, str(exc))

    @app.post("/api/engagement-files")
    def api_eng_save():
        body = request.get_json(force=True)
        file = body.get("file") or st.slug_file((body.get("data") or {}).get("engagement", {}).get("client", ""))
        try:
            with lock:
                errors = st.save_engagement(app.config["ROOT"], file, body.get("data") or {},
                                            overwrite=bool(body.get("overwrite")))
        except ValueError as exc:
            errors = [str(exc)]
        if errors:
            return jsonify(ok=False, errors=errors), 400
        return jsonify(ok=True, file=file)

    @app.post("/api/engagement-files/<file>/delete")
    def api_eng_delete(file):
        try:
            st.delete_engagement(app.config["ROOT"], file)
        except FileNotFoundError:
            abort(404)
        except ValueError as exc:
            abort(400, str(exc))
        return jsonify(ok=True)

    # ------------------------------------------------------------ runs
    @app.post("/api/run")
    def api_run():
        body = request.get_json(force=True)
        cfg = body.get("config", "")
        if cfg not in configs():
            abort(400, "unknown config")
        jid = uuid.uuid4().hex[:8]
        logdir = app.config["OUTPUT"] / "_jobs"
        logdir.mkdir(parents=True, exist_ok=True)
        log_path = logdir / f"{jid}.log"
        cmd = [sys.executable, "-m", "sphinx_osint", "run", "-c", str(app.config["ROOT"] / "engagements" / cfg),
               "-e", str(app.config["ROOT"] / ".env"), "-y"]
        if body.get("active"):
            cmd.append("--active")
        if body.get("resume"):
            cmd.append("--resume")
        fh = open(log_path, "w", encoding="utf-8")  # noqa: SIM115 - closed by watcher
        env = {**os.environ, "PYTHONUNBUFFERED": "1", "PYTHONIOENCODING": "utf-8"}
        proc = subprocess.Popen(cmd, cwd=app.config["ROOT"], stdout=fh, stderr=subprocess.STDOUT, env=env)
        job = {"id": jid, "config": cfg, "active": bool(body.get("active")), "status": "running",
               "started": time.time(), "log": log_path, "proc": proc, "outdir": None}
        jobs[jid] = job

        def watch():
            rc = proc.wait()
            fh.close()
            job["status"] = "done" if rc == 0 else f"failed ({rc})"
            m = re.search(r"Output:\s+(.+)", log_path.read_text(encoding="utf-8", errors="replace"))
            if m:
                job["outdir"] = Path(m.group(1).strip()).name

        threading.Thread(target=watch, daemon=True).start()
        return jsonify(ok=True, id=jid)

    @app.get("/api/jobs/<jid>")
    def api_job(jid):
        job = jobs.get(jid) or abort(404)
        text = job["log"].read_text(encoding="utf-8", errors="replace") if job["log"].is_file() else ""
        return jsonify(status=job["status"], log=text[-20000:], outdir=job["outdir"])

    @app.post("/api/jobs/<jid>/stop")
    def api_job_stop(jid):
        job = jobs.get(jid) or abort(404)
        if job["status"] == "running":
            job["proc"].terminate()
        return jsonify(ok=True)

    return app


def serve(root: Path, output: Path, host: str = "127.0.0.1", port: int = 8473) -> None:
    app = create_app(root, output)
    if host not in ("127.0.0.1", "localhost", "::1"):
        print(f"WARNING: binding to {host} exposes client data to your network.")
        app.config["EXTRA_HOSTS"] = [host]
    print(f"Sphinx UI: http://127.0.0.1:{port}/  (Ctrl+C to stop)")
    app.run(host=host, port=port, debug=False, threaded=True)


# re-export for tests
__all__ = ["create_app", "serve", "apply_finding_edits"]
