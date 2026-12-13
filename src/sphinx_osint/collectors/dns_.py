"""DNS: root-domain records, mass resolution, wildcard detection and
dangling-CNAME (subdomain takeover) candidates.

Resolution queries public recursive resolvers, not the client's name servers.
The AXFR check queries the client's NS directly and is therefore 'active'.
"""

from __future__ import annotations

import logging
import secrets

import dns.exception
import dns.query
import dns.rdatatype
import dns.resolver
import dns.zone

from ..scope import is_public_ip
from .base import Collector

log = logging.getLogger("sphinx")

DKIM_SELECTORS = [
    "default", "selector1", "selector2", "google", "k1", "k2", "s1", "s2", "dkim", "mail",
    "mandrill", "mxvault", "smtp", "everlytickey1", "zendesk1", "pm", "sig1",
]

# CNAME suffix -> provider. A candidate is raised only when the CNAME target
# itself no longer resolves (NXDOMAIN). Always verify manually before reporting.
TAKEOVER_SUFFIXES = {
    ".s3.amazonaws.com": "AWS S3",
    ".s3-website": "AWS S3 website",
    ".elasticbeanstalk.com": "AWS Elastic Beanstalk",
    ".cloudfront.net": "AWS CloudFront",
    ".azurewebsites.net": "Azure App Service",
    ".cloudapp.net": "Azure Cloud Services",
    ".cloudapp.azure.com": "Azure VM",
    ".trafficmanager.net": "Azure Traffic Manager",
    ".blob.core.windows.net": "Azure Blob Storage",
    ".azureedge.net": "Azure CDN",
    ".azure-api.net": "Azure API Management",
    ".azurefd.net": "Azure Front Door",
    ".herokuapp.com": "Heroku",
    ".herokudns.com": "Heroku",
    ".github.io": "GitHub Pages",
    ".gitlab.io": "GitLab Pages",
    ".netlify.app": "Netlify",
    ".vercel.app": "Vercel",
    ".myshopify.com": "Shopify",
    ".wpengine.com": "WP Engine",
    ".pantheonsite.io": "Pantheon",
    ".zendesk.com": "Zendesk",
    ".ghost.io": "Ghost",
    ".surge.sh": "Surge",
    ".bitbucket.io": "Bitbucket",
    ".readme.io": "ReadMe",
    ".helpscoutdocs.com": "HelpScout",
    ".freshdesk.com": "Freshdesk",
    ".unbouncepages.com": "Unbounce",
    ".fly.dev": "Fly.io",
    ".storage.googleapis.com": "Google Cloud Storage",
}


def make_resolver(nameservers: list[str], timeout: float = 4.0) -> dns.resolver.Resolver:
    r = dns.resolver.Resolver(configure=False)
    r.nameservers = nameservers
    r.timeout = timeout
    r.lifetime = timeout * 2
    return r


def query(res, name: str, rtype: str) -> list[str]:
    try:
        ans = res.resolve(name, rtype, raise_on_no_answer=False)
    except (dns.resolver.NXDOMAIN, dns.resolver.NoNameservers, dns.exception.Timeout, dns.resolver.NoAnswer):
        return []
    out = []
    for rr in ans or []:
        if rtype == "TXT":
            out.append(b"".join(rr.strings).decode("utf-8", "replace"))
        else:
            out.append(rr.to_text().rstrip("."))
    return out


def nxdomain(res, name: str) -> bool:
    try:
        res.resolve(name, "A")
        return False
    except dns.resolver.NXDOMAIN:
        return True
    except Exception:  # noqa: BLE001 - timeouts etc. are not proof of NXDOMAIN
        return False


class DnsRecords(Collector):
    """MX/NS/TXT/SPF/DMARC/DKIM/CAA/SOA for each root domain."""

    name = "dns_records"
    phase = "domain"

    def collect(self) -> int:
        res = make_resolver(self.cfg.options.dns_resolvers)
        for root in self.cfg.domains:
            rec = {t: query(res, root, t) for t in ("A", "AAAA", "MX", "NS", "TXT", "SOA", "CAA")}
            rec["SPF"] = [t for t in rec["TXT"] if t.lower().startswith("v=spf1")]
            rec["DMARC"] = [t for t in query(res, f"_dmarc.{root}", "TXT") if t.lower().startswith("v=dmarc1")]
            dkim = {}
            for sel in DKIM_SELECTORS:
                vals = query(res, f"{sel}._domainkey.{root}", "TXT")
                if vals:
                    dkim[sel] = vals
            rec["DKIM"] = dkim
            rec["mail_provider"] = _mail_provider(rec["MX"])
            self.ds.dns[root] = rec
            self.save(root, rec)
            self.add_host(root, "dns_records")
        return len(self.cfg.domains)


def _mail_provider(mx: list[str]) -> str | None:
    joined = " ".join(mx).lower()
    for needle, name in (
        ("google.com", "Google Workspace"),
        ("googlemail.com", "Google Workspace"),
        ("outlook.com", "Microsoft 365"),
        ("pphosted.com", "Proofpoint"),
        ("mimecast", "Mimecast"),
        ("barracuda", "Barracuda"),
        ("messagelabs", "Broadcom/Symantec"),
        ("zoho", "Zoho"),
    ):
        if needle in joined:
            return name
    return None


class Resolve(Collector):
    """Resolve every discovered subdomain; flag wildcards + takeover candidates."""

    name = "resolve"
    phase = "resolve"

    def collect(self) -> int:
        res = make_resolver(self.cfg.options.dns_resolvers)

        # Wildcard detection per root: random labels that resolve => wildcard.
        wildcard_ips: dict[str, set[str]] = {}
        for root in self.cfg.domains:
            ips = set()
            for _ in range(2):
                ips.update(query(res, f"{secrets.token_hex(8)}.{root}", "A"))
            if ips:
                wildcard_ips[root] = ips
                log.info("wildcard DNS detected on %s -> %s", root, ", ".join(sorted(ips)))

        def work(host):
            a = query(res, host, "A")
            aaaa = query(res, host, "AAAA")
            cname = query(res, host, "CNAME")
            # follow CNAME chain one hop further for takeover checks
            takeover = None
            for target in cname:
                for suffix, provider in TAKEOVER_SUFFIXES.items():
                    if suffix in target.lower() and nxdomain(res, target):
                        takeover = provider
            return a, aaaa, cname, takeover

        resolved = 0
        for host, result in self.parallel(work, list(self.ds.subdomains)):
            if result is None:
                continue
            a, aaaa, cname, takeover = result
            sd = self.ds.subdomains[host]
            sd.a, sd.aaaa, sd.cname = sorted(set(a)), sorted(set(aaaa)), cname
            sd.resolves = bool(a or aaaa)
            sd.takeover_candidate = takeover
            wc = wildcard_ips.get(sd.root)
            # Host answers only with the wildcard IPs: may not really exist.
            if wc and a and set(a) <= wc:
                sd.wildcard = True
            if sd.resolves:
                resolved += 1
                for ip in sd.a + sd.aaaa:
                    if is_public_ip(ip):
                        self.ds.add_ip(ip, "dns", host)
        self.ds.dns.setdefault("_wildcards", {k: sorted(v) for k, v in wildcard_ips.items()})
        return resolved


class ZoneTransfer(Collector):
    """Attempts AXFR against each authoritative NS. ACTIVE."""

    name = "axfr"
    phase = "active"
    active = True

    def collect(self) -> int:
        res = make_resolver(self.cfg.options.dns_resolvers)
        hits = 0
        for root in self.cfg.domains:
            results = {}
            for ns in query(res, root, "NS"):
                ns_ips = query(res, ns, "A")
                if not ns_ips:
                    continue
                try:
                    z = dns.zone.from_xfr(dns.query.xfr(ns_ips[0], root, timeout=10, lifetime=20))
                    names = [root if str(n) == "@" else f"{n}.{root}" for n in z.nodes.keys()]
                    results[ns] = {"allowed": True, "records": len(names)}
                    for n in names:
                        self.add_host(n, "axfr")
                    hits += 1
                except Exception as exc:  # noqa: BLE001
                    results[ns] = {"allowed": False, "error": type(exc).__name__}
            self.ds.dns.setdefault(root, {})["AXFR"] = results
            self.save(root, results)
        return hits
