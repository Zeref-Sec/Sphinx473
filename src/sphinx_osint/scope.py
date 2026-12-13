"""Scope enforcement: everything collected passes through here.

Accuracy matters more than volume - a third-party host wrongly attributed to
the client is worse in a report than a missed one.
"""

from __future__ import annotations

import ipaddress
import re

_HOST_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")


def normalise_host(name: str) -> str | None:
    """Lower-case, strip wildcards/dots/ports; return None if not a hostname."""
    if not name:
        return None
    h = name.strip().lower().rstrip(".")
    if "://" in h:
        h = h.split("://", 1)[1]
    h = h.split("/", 1)[0].split(":", 1)[0]
    while h.startswith("*."):
        h = h[2:]
    h = h.lstrip(".")
    return h if _HOST_RE.match(h) else None


class Scope:
    def __init__(self, domains, netblocks=None, org_names=None, exclude=None, email_domains=None):
        self.domains = [d.lower().rstrip(".") for d in domains]
        self.networks = [ipaddress.ip_network(n, strict=False) for n in (netblocks or [])]
        self.org_names = [o.lower() for o in (org_names or [])]
        self.exclude = {e.lower() for e in (exclude or [])}
        self.email_domains = [e.lower() for e in (email_domains or domains)]

    @classmethod
    def from_config(cls, cfg) -> "Scope":
        return cls(cfg.domains, cfg.netblocks, cfg.org_names, cfg.exclude, cfg.email_domains)

    def root_for(self, host: str) -> str | None:
        for d in self.domains:
            if host == d or host.endswith("." + d):
                return d
        return None

    def host_in_scope(self, name: str) -> bool:
        h = normalise_host(name)
        if not h or h in self.exclude:
            return False
        if any(h.endswith("." + e) for e in self.exclude):
            return False
        return self.root_for(h) is not None

    def ip_in_netblocks(self, ip: str) -> bool:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return False
        return any(addr in n for n in self.networks)

    def org_matches(self, org: str | None) -> bool:
        """True if an RDAP/ASN org string looks like the client."""
        if not org or not self.org_names:
            return False
        o = org.lower()
        return any(name in o for name in self.org_names)

    def email_in_scope(self, email: str) -> bool:
        if not email or "@" not in email:
            return False
        dom = email.rsplit("@", 1)[1].strip().lower()
        return any(dom == d or dom.endswith("." + d) for d in self.email_domains)


def is_public_ip(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False
