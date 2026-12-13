"""Runs collectors in order, records status, checkpoints after each step."""

from __future__ import annotations

import logging
import re
import time
from datetime import date
from pathlib import Path

from . import findings, reporting
from .review import apply_review, load_review
from .collectors import PIPELINE
from .collectors.base import Context, Skip
from .config import Config
from .http import Evidence, make_session
from .models import CollectorRun, Dataset, now_iso
from .scope import Scope

log = logging.getLogger("sphinx")


def output_dir(cfg: Config, base: Path) -> Path:
    slug = re.sub(r"[^a-zA-Z0-9]+", "_", cfg.engagement.client).strip("_").lower() or "engagement"
    return base / f"{slug}_{date.today().isoformat()}"


def new_dataset(cfg: Config) -> Dataset:
    return Dataset(
        engagement={
            "name": cfg.engagement.name, "client": cfg.engagement.client,
            "reference": cfg.engagement.reference, "authorisation": cfg.engagement.authorisation,
        },
        scope={
            "domains": cfg.domains, "netblocks": cfg.netblocks, "org_names": cfg.org_names,
            "exclude": cfg.exclude, "email_domains": cfg.email_domains,
        },
    )


def run(cfg: Config, outdir: Path, active: bool, only: set[str] | None = None, skip: set[str] | None = None,
        resume: bool = False) -> Dataset:
    outdir.mkdir(parents=True, exist_ok=True)
    checkpoint = outdir / "sphinx.json"
    if resume and checkpoint.is_file():
        ds = Dataset.load(checkpoint)
        log.info("resuming from %s", checkpoint)
    else:
        ds = new_dataset(cfg)

    done_ok = {r.name for r in ds.runs if r.status == "ok"} if resume else set()
    ctx = Context(cfg=cfg, scope=Scope.from_config(cfg), ds=ds, session=make_session(cfg.options.http_timeout),
                  evidence=Evidence(outdir / "raw"), active=active)

    for cls in PIPELINE:
        c = cls(ctx)
        if only and c.name not in only:
            continue
        if skip and c.name in skip:
            ds.runs.append(CollectorRun(c.name, "skipped", "skipped by --skip"))
            continue
        if c.name in done_ok and c.name != "ip_attribution":
            log.info("[%s] already completed - skipping (resume)", c.name)
            continue
        ok, why = c.available()
        if not ok:
            log.info("[%s] skipped: %s", c.name, why)
            ds.runs.append(CollectorRun(c.name, "skipped", why))
            continue
        log.info("[%s] running ...", c.name)
        t0, started = time.monotonic(), now_iso()
        try:
            n = c.collect()
            dt = time.monotonic() - t0
            detail = "; ".join([f"{dt:.0f}s"] + c.notes)
            ds.runs.append(CollectorRun(c.name, "ok", detail[:500], n or 0, started))
            log.info("[%s] done: %s item(s) in %.0fs", c.name, n, dt)
        except Skip as exc:
            log.info("[%s] skipped: %s", c.name, exc)
            ds.runs.append(CollectorRun(c.name, "skipped", str(exc)[:300], 0, started))
        except Exception as exc:  # noqa: BLE001 - one source failing must not stop the run
            log.error("[%s] failed: %s", c.name, exc)
            detail = "; ".join([str(exc)] + c.notes)
            ds.runs.append(CollectorRun(c.name, "error", detail[:500], 0, started))
        ds.save(checkpoint)

    ds.findings = findings.generate(ds)
    ds.save(checkpoint)
    reviewed = apply_review(ds, load_review(outdir))
    reporting.write_selected(reviewed, outdir)
    return reviewed


def rebuild(dataset_path: Path, formats=reporting.DEFAULT_FORMATS, outdir: Path | None = None) -> Dataset:
    """Regenerate findings + exports from saved data + review.json (offline)."""
    dataset_path = Path(dataset_path)
    ds = Dataset.load(dataset_path)
    ds.findings = findings.generate(ds)
    ds.save(dataset_path)
    reviewed = apply_review(ds, load_review(dataset_path.parent))
    reporting.write_selected(reviewed, outdir or dataset_path.parent, formats)
    return reviewed
