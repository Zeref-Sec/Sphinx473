"""Shared HTTP session with retries, plus raw-response evidence archiving."""

from __future__ import annotations

import hashlib
import json
import logging
import re
import threading
from pathlib import Path

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

from . import __version__

log = logging.getLogger("sphinx")

USER_AGENT = f"sphinx-osint/{__version__}"


def make_session(timeout: int = 15) -> requests.Session:
    s = requests.Session()
    retry = Retry(
        total=4,
        backoff_factor=1.5,
        status_forcelist=(429, 500, 502, 503, 504),
        allowed_methods=frozenset(["GET", "POST"]),
        respect_retry_after_header=True,
    )
    adapter = HTTPAdapter(max_retries=retry, pool_maxsize=50)
    s.mount("https://", adapter)
    s.mount("http://", adapter)
    s.headers["User-Agent"] = USER_AGENT
    s.request = _with_timeout(s.request, timeout)  # type: ignore[method-assign]
    return s


def _with_timeout(fn, timeout):
    def wrapper(method, url, **kw):
        kw.setdefault("timeout", timeout)
        return fn(method, url, **kw)

    return wrapper


_SECRET_KEYS = re.compile(r"(key|token|secret|password|auth)", re.I)


class Evidence:
    """Saves raw API responses under output/<eng>/raw/<collector>/ for
    reproducibility. Secrets in request params are masked; DeHashed bodies are
    redacted by the collector before saving."""

    def __init__(self, root: Path):
        self.root = root
        self._lock = threading.Lock()

    def save(self, collector: str, label: str, payload, params: dict | None = None) -> Path:
        d = self.root / collector
        d.mkdir(parents=True, exist_ok=True)
        slug = re.sub(r"[^a-zA-Z0-9_.-]+", "_", label)[:80]
        digest = hashlib.sha1(json.dumps(params or {}, sort_keys=True, default=str).encode()).hexdigest()[:8]
        path = d / f"{slug}_{digest}.json"
        safe_params = {k: ("***" if _SECRET_KEYS.search(k) else v) for k, v in (params or {}).items()}
        body = {"params": safe_params, "response": payload}
        with self._lock:
            path.write_text(json.dumps(body, indent=2, default=str), encoding="utf-8")
        return path
