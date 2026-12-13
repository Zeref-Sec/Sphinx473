"""Collector base class and shared run context."""

from __future__ import annotations

import logging
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass

import requests

from ..config import Config
from ..http import Evidence
from ..models import Dataset
from ..scope import Scope

log = logging.getLogger("sphinx")


class Skip(Exception):
    """Raise from collect() when a source can't run (plan limits, nothing to
    do). Recorded as 'skipped' with the message, not as an error."""


@dataclass
class Context:
    cfg: Config
    scope: Scope
    ds: Dataset
    session: requests.Session
    evidence: Evidence
    active: bool = False


class Collector:
    """Subclass and implement `collect()`; return number of items added."""

    name: str = "base"
    phase: str = "enum"  # domain | enum | resolve | enrich | services | people | dorks | active
    requires: tuple[str, ...] = ()  # API key names that must all be set
    active: bool = False  # touches client infrastructure directly

    def __init__(self, ctx: Context):
        self.ctx = ctx
        self.cfg = ctx.cfg
        self.scope = ctx.scope
        self.ds = ctx.ds
        self.http = ctx.session
        self.notes: list[str] = []

    def note(self, msg: str) -> None:
        """Partial problems worth showing in the run table (e.g. 2 of 9 queries failed)."""
        log.warning("[%s] %s", self.name, msg)
        self.notes.append(msg)

    def available(self) -> tuple[bool, str]:
        missing = [k for k in self.requires if not self.cfg.key(k)]
        if missing:
            return False, f"missing {', '.join(missing)}"
        if self.active and not self.ctx.active:
            return False, "active check (enable with --active)"
        return True, ""

    def collect(self) -> int:  # pragma: no cover - abstract
        raise NotImplementedError

    # helpers -------------------------------------------------------------
    def save(self, label: str, payload, params: dict | None = None):
        self.ctx.evidence.save(self.name, label, payload, params)

    def add_host(self, name: str, source: str | None = None) -> bool:
        """Add a hostname if (and only if) it is in scope."""
        from ..scope import normalise_host

        h = normalise_host(name)
        if not h or not self.scope.host_in_scope(h):
            return False
        new = h not in self.ds.subdomains
        self.ds.add_subdomain(h, self.scope.root_for(h), source or self.name)
        return new

    def parallel(self, fn, items, threads: int | None = None):
        """Run fn over items concurrently, yielding (item, result). Errors are logged, not raised."""
        threads = threads or self.cfg.options.threads
        with ThreadPoolExecutor(max_workers=threads) as pool:
            futs = {pool.submit(fn, it): it for it in items}
            for fut in as_completed(futs):
                it = futs[fut]
                try:
                    yield it, fut.result()
                except Exception as exc:  # noqa: BLE001
                    log.debug("%s: %s failed: %s", self.name, it, exc)
                    yield it, None
