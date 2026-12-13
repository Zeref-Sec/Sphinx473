"""HTTP(S) probe of resolving subdomains. ACTIVE - sends one GET per
scheme per host to the client's infrastructure."""

from __future__ import annotations

import re
import warnings

from .base import Collector

_TITLE = re.compile(r"<title[^>]*>(.*?)</title>", re.I | re.S)


class HttpProbe(Collector):
    name = "http_probe"
    phase = "active"
    active = True

    def collect(self) -> int:
        hosts = [h for h, sd in self.ds.subdomains.items() if sd.resolves and not sd.wildcard]

        def probe(host):
            out = {}
            for scheme in ("https", "http"):
                try:
                    with warnings.catch_warnings():
                        warnings.simplefilter("ignore")
                        r = self.http.get(f"{scheme}://{host}/", timeout=10, verify=False, allow_redirects=True, stream=True)
                        body = r.raw.read(65536, decode_content=True).decode(r.encoding or "utf-8", "replace")
                        r.close()
                except Exception as exc:  # noqa: BLE001
                    out[scheme] = {"error": type(exc).__name__}
                    continue
                m = _TITLE.search(body)
                out[scheme] = {
                    "status": r.status_code,
                    "final_url": r.url,
                    "title": " ".join(m.group(1).split())[:200] if m else None,
                    "server": r.headers.get("Server"),
                    "powered_by": r.headers.get("X-Powered-By"),
                    "hsts": "Strict-Transport-Security" in r.headers,
                }
            return out

        live = 0
        for host, result in self.parallel(probe, hosts):
            if result:
                self.ds.subdomains[host].http = result
                if any("status" in v for v in result.values()):
                    live += 1
        return live
