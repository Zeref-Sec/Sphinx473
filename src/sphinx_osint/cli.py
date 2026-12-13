"""Command-line interface."""

from __future__ import annotations

import argparse
import csv
import logging
import sys
from pathlib import Path

from . import __version__, pipeline
from .collectors import ALL, PIPELINE
from .collectors.base import Context
from .collectors.dorks import manual_links
from .collectors.people import import_file
from .config import load_config
from .http import Evidence, make_session
from .models import Dataset
from .scope import Scope

BANNER = r"""
  ___ ___ _  _ ___ _  ___  __
 / __| _ \ || |_ _| \| \ \/ /   passive-first OSINT
 \__ \  _/ __ || || .` |>  <    v{v}
 |___/_| |_||_|___|_|\_/_/\_\
"""


def _csv_set(v: str | None) -> set[str] | None:
    return {x.strip() for x in v.split(",") if x.strip()} if v else None


def cmd_run(a) -> int:
    cfg = load_config(a.config, a.env)
    active = a.active or cfg.options.active
    out = Path(a.output) if a.output else pipeline.output_dir(cfg, Path("output"))
    print(BANNER.format(v=__version__), flush=True)
    print(f"Client:  {cfg.engagement.client}\nScope:   {', '.join(cfg.domains)}\nMode:    "
          f"{'PASSIVE + ACTIVE' if active else 'PASSIVE'}\nOutput:  {out}\n", flush=True)
    if active and not a.yes:
        ans = input("Active checks send traffic to client systems. Confirm they are authorised [y/N]: ")
        if ans.strip().lower() != "y":
            print("Aborted.")
            return 1
    ds = pipeline.run(cfg, out, active=active, only=_csv_set(a.only), skip=_csv_set(a.skip), resume=a.resume)
    _print_summary(ds, out)
    return 0


def cmd_report(a) -> int:
    from .reporting import DEFAULT_FORMATS

    formats = sorted(_csv_set(a.formats)) if a.formats else DEFAULT_FORMATS
    out = Path(a.output) if a.output else None
    ds = pipeline.rebuild(Path(a.dataset), formats, out)
    _print_summary(ds, out or Path(a.dataset).parent)
    return 0


def cmd_import(a) -> int:
    path = Path(a.dataset)
    ds = Dataset.load(path)
    scope = Scope(ds.scope["domains"], ds.scope.get("netblocks"), ds.scope.get("org_names"),
                  ds.scope.get("exclude"), ds.scope.get("email_domains"))
    n = import_file(ds, Path(a.file), scope, getattr(a, "format", "auto"))
    ds.save(path)
    print(f"Imported {n} record(s). Rebuilding exports ...")
    pipeline.rebuild(path)
    return 0


def cmd_web(a) -> int:
    from .web.app import serve

    serve(Path(a.root), Path(a.output), a.host, a.port)
    return 0


def cmd_dorks(a) -> int:
    cfg = load_config(a.config, a.env)
    rows = manual_links(cfg.domains)
    out = Path(a.output)
    out.parent.mkdir(parents=True, exist_ok=True)
    with open(out, "w", newline="", encoding="utf-8-sig") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)
    print(f"Wrote {len(rows)} dorks to {out}")
    return 0


def cmd_check(a) -> int:
    cfg = load_config(a.config, a.env)
    ctx = Context(cfg=cfg, scope=Scope.from_config(cfg), ds=pipeline.new_dataset(cfg), session=make_session(),
                  evidence=Evidence(Path(".")), active=a.active or cfg.options.active)
    print(f"Scope: {', '.join(cfg.domains)}  |  org names: {', '.join(cfg.org_names) or '(none)'}\n")
    seen = set()
    for cls in PIPELINE:
        if cls.name in seen:
            continue
        seen.add(cls.name)
        ok, why = cls(ctx).available()
        print(f"  [{'READY' if ok else 'skip '}] {cls.name:<16} {cls.phase:<9} {why}")
    if not cfg.org_names:
        print("\nWARNING: scope.org_names is empty - IP ownership can't be matched to the client.")
    return 0


def _print_summary(ds: Dataset, out: Path) -> None:
    from collections import Counter

    from .reporting import stats

    print("\n=== Summary ===")
    for k, v in stats(ds).items():
        print(f"  {k:<30} {v}")
    sev = Counter(f.severity for f in ds.findings)
    print("  Findings: " + ", ".join(f"{s}={sev.get(s, 0)}" for s in ("critical", "high", "medium", "low", "info")))
    errs = [r for r in ds.runs if r.status == "error"]
    if errs:
        print("\n  Collector errors (re-run with --resume to retry):")
        for r in errs:
            print(f"    - {r.name}: {r.detail}")
    print(f"\nOutputs in {out}:\n  sphinx_report.xlsx  report.md  findings/  csv/  raw/  sphinx.json")


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="sphinx", description="Passive-first OSINT / external exposure collection")
    p.add_argument("-v", "--verbose", action="store_true")
    p.add_argument("--version", action="version", version=__version__)
    sub = p.add_subparsers(dest="cmd", required=True)

    r = sub.add_parser("run", help="run collection for an engagement")
    r.add_argument("-c", "--config", required=True, help="engagement YAML")
    r.add_argument("-e", "--env", default=".env", help="env file with API keys")
    r.add_argument("-o", "--output", help="output directory (default output/<client>_<date>)")
    r.add_argument("--active", action="store_true", help="enable active checks (HTTP probe, AXFR)")
    r.add_argument("-y", "--yes", action="store_true", help="don't prompt for active-check confirmation")
    r.add_argument("--only", help=f"comma list of collectors: {','.join(ALL)}")
    r.add_argument("--skip", help="comma list of collectors to skip")
    r.add_argument("--resume", action="store_true", help="continue a previous run in the same output dir")
    r.set_defaults(fn=cmd_run)

    rp = sub.add_parser("report", help="rebuild findings + exports from sphinx.json + review.json (offline)")
    rp.add_argument("dataset")
    rp.add_argument("--formats", help="comma list: xlsx,markdown,canopy_csv,canopy_json,finding_md,csv,json")
    rp.add_argument("-o", "--output", help="write exports here instead of next to the dataset")
    rp.set_defaults(fn=cmd_report)

    im = sub.add_parser("import", help="merge theHarvester JSON, CrossLinked, CSV, or `shodan download` output")
    im.add_argument("dataset")
    im.add_argument("file")
    im.add_argument("--format", choices=["auto", "csv", "harvester", "lines", "shodan"], default="auto",
                    help="csv: name,email,position,... or CrossLinked names.csv; harvester: theHarvester JSON; "
                         "lines: one email or full name per line; shodan: .json.gz from `shodan download`")
    im.set_defaults(fn=cmd_import)
    ip = sub.add_parser("import-people", help="alias of 'import' for CSV files")
    ip.add_argument("dataset")
    ip.add_argument("file")
    ip.set_defaults(fn=cmd_import, format="csv")

    wb = sub.add_parser("web", help="start the local review UI")
    wb.add_argument("--root", default=".", help="project folder (engagements/, .env)")
    wb.add_argument("--output", default="output", help="results folder")
    wb.add_argument("--host", default="127.0.0.1")
    wb.add_argument("--port", type=int, default=8473)
    wb.set_defaults(fn=cmd_web)

    dk = sub.add_parser("dorks", help="write the manual dork checklist only")
    dk.add_argument("-c", "--config", required=True)
    dk.add_argument("-e", "--env", default=".env")
    dk.add_argument("-o", "--output", default="output/dork_checklist.csv")
    dk.set_defaults(fn=cmd_dorks)

    ck = sub.add_parser("check", help="show which collectors are ready (API keys, mode)")
    ck.add_argument("-c", "--config", required=True)
    ck.add_argument("-e", "--env", default=".env")
    ck.add_argument("--active", action="store_true")
    ck.set_defaults(fn=cmd_check)

    a = p.parse_args(argv)
    logging.basicConfig(level=logging.DEBUG if a.verbose else logging.INFO,
                        format="%(asctime)s %(levelname)-7s %(message)s", datefmt="%H:%M:%S")
    logging.getLogger("urllib3").setLevel(logging.WARNING)
    try:
        return a.fn(a)
    except KeyboardInterrupt:
        print("\nInterrupted - progress is checkpointed; re-run with --resume.")
        return 130


if __name__ == "__main__":
    sys.exit(main())
