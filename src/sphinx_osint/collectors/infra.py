"""External infrastructure attribution: domain RDAP, IP RDAP, ASN, and
ownership classification (client-owned vs cloud vs CDN vs third party).
"""

from __future__ import annotations

import ipaddress
import logging
import threading
from datetime import datetime, timezone

from .base import Collector
from .dns_ import make_resolver, query

log = logging.getLogger("sphinx")

# Substring (lower-case) of ASN name / RDAP org -> (provider, kind)
PROVIDERS = [
    ("cloudflare", "Cloudflare", "cdn"),
    ("akamai", "Akamai", "cdn"),
    ("fastly", "Fastly", "cdn"),
    ("incapsula", "Imperva", "cdn"),
    ("imperva", "Imperva", "cdn"),
    ("stackpath", "StackPath", "cdn"),
    ("edgecast", "Edgio", "cdn"),
    ("zscaler", "Zscaler", "cdn"),
    ("amazon", "AWS", "cloud"),
    ("aws", "AWS", "cloud"),
    ("microsoft", "Microsoft Azure", "cloud"),
    ("google", "Google Cloud", "cloud"),
    ("oracle", "Oracle Cloud", "cloud"),
    ("digitalocean", "DigitalOcean", "cloud"),
    ("linode", "Linode/Akamai", "cloud"),
    ("ovh", "OVHcloud", "cloud"),
    ("hetzner", "Hetzner", "cloud"),
    ("alibaba", "Alibaba Cloud", "cloud"),
    ("ibm", "IBM Cloud", "cloud"),
    ("rackspace", "Rackspace", "cloud"),
    ("vultr", "Vultr", "cloud"),
    ("salesforce", "Salesforce", "saas"),
    ("shopify", "Shopify", "saas"),
    ("wpengine", "WP Engine", "saas"),
    ("github", "GitHub", "saas"),
    ("hubspot", "HubSpot", "saas"),
    ("squarespace", "Squarespace", "saas"),
    ("wix", "Wix", "saas"),
    ("zendesk", "Zendesk", "saas"),
]

CDN_CNAMES = {
    "cloudfront.net": "AWS CloudFront",
    "akamaiedge.net": "Akamai",
    "edgekey.net": "Akamai",
    "fastly.net": "Fastly",
    "azureedge.net": "Azure CDN",
    "azurefd.net": "Azure Front Door",
    "incapdns.net": "Imperva",
    "cdn.cloudflare.net": "Cloudflare",
}


def classify_provider(*names: str | None) -> tuple[str | None, str | None]:
    blob = " ".join(n for n in names if n).lower()
    for needle, provider, kind in PROVIDERS:
        if needle in blob:
            return provider, kind
    return None, None


class DomainRDAP(Collector):
    """Registrar, expiry, status and name servers of each root domain."""

    name = "domain_rdap"
    phase = "domain"

    def collect(self) -> int:
        n = 0
        for root in self.cfg.domains:
            r = self.http.get(f"https://rdap.org/domain/{root}")
            if r.status_code == 404:
                self.ds.whois[root] = {"error": "no RDAP record (ccTLD may not support RDAP)"}
                continue
            r.raise_for_status()
            data = r.json()
            self.save(root, data)
            events = {e.get("eventAction"): e.get("eventDate") for e in data.get("events", [])}
            registrar = None
            for ent in data.get("entities", []):
                if "registrar" in ent.get("roles", []):
                    registrar = _vcard_fn(ent) or ent.get("handle")
            expires = events.get("expiration")
            days_left = None
            if expires:
                try:
                    exp = datetime.fromisoformat(expires.replace("Z", "+00:00"))
                    days_left = (exp - datetime.now(timezone.utc)).days
                except ValueError:
                    pass
            self.ds.whois[root] = {
                "registrar": registrar,
                "created": events.get("registration"),
                "updated": events.get("last changed"),
                "expires": expires,
                "days_to_expiry": days_left,
                "status": data.get("status", []),
                "nameservers": [ns.get("ldhName", "").lower() for ns in data.get("nameservers", [])],
                "dnssec": (data.get("secureDNS") or {}).get("delegationSigned"),
            }
            n += 1
        return n


def _vcard_fn(entity) -> str | None:
    try:
        for item in entity["vcardArray"][1]:
            if item[0] in ("fn", "org"):
                return item[3]
    except (KeyError, IndexError, TypeError):
        pass
    return None


class IPAttribution(Collector):
    """ASN (Team Cymru DNS) + RDAP netblock owner for every discovered IP,
    then decide ownership. Netblock results are cached so each range is
    looked up once."""

    name = "ip_attribution"
    phase = "enrich"

    def collect(self) -> int:
        res = make_resolver(self.cfg.options.dns_resolvers)
        cache: list[tuple[ipaddress._BaseNetwork, dict]] = []
        lock = threading.Lock()
        cname_cdn = self._cdn_by_cname()

        def rdap(ip: str) -> dict:
            addr = ipaddress.ip_address(ip)
            with lock:
                for net, info in cache:
                    if addr.version == net.version and addr in net:
                        return info
            r = self.http.get(f"https://rdap.org/ip/{ip}")
            r.raise_for_status()
            d = r.json()
            org = None
            for ent in d.get("entities", []):
                org = org or _vcard_fn(ent)
                for sub in ent.get("entities", []):
                    org = org or _vcard_fn(sub)
            cidrs = [f"{c.get('v4prefix') or c.get('v6prefix')}/{c['length']}" for c in d.get("cidr0_cidrs", [])]
            info = {
                "netblock": cidrs[0] if cidrs else f"{d.get('startAddress')} - {d.get('endAddress')}",
                "net_name": d.get("name"),
                "org": org or d.get("name"),
                "country": d.get("country"),
            }
            with lock:
                for c in cidrs:
                    try:
                        cache.append((ipaddress.ip_network(c, strict=False), info))
                    except ValueError:
                        pass
            return info

        def asn(ip: str) -> tuple[str | None, str | None]:
            addr = ipaddress.ip_address(ip)
            if addr.version == 4:
                q = ".".join(reversed(ip.split("."))) + ".origin.asn.cymru.com"
            else:
                nibbles = addr.exploded.replace(":", "")
                q = ".".join(reversed(nibbles)) + ".origin6.asn.cymru.com"
            txt = query(res, q, "TXT")
            if not txt:
                return None, None
            num = txt[0].split("|")[0].strip().split()[0]
            name_txt = query(res, f"AS{num}.asn.cymru.com", "TXT")
            name = name_txt[0].split("|")[-1].strip() if name_txt else None
            return f"AS{num}", name

        def work(ip):
            a = asn(ip)
            try:
                info = rdap(ip)
            except Exception as exc:  # noqa: BLE001
                log.debug("rdap %s: %s", ip, exc)
                info = {}
            return a, info

        # Only IPs not yet attributed (lets the pipeline re-run this after
        # Shodan search adds new IPs).
        todo = [ip for ip, a in self.ds.ips.items() if a.asn is None and a.rdap_org is None]
        for ip, result in self.parallel(work, todo, threads=8):
            if not result:
                continue
            (asn_num, asn_name), info = result
            asset = self.ds.ips[ip]
            asset.asn, asset.asn_name = asn_num, asn_name
            asset.netblock = info.get("netblock")
            asset.rdap_org = info.get("org")
            asset.country = info.get("country")
            self._classify(asset, cname_cdn)
        return len(todo)

    def _cdn_by_cname(self) -> dict[str, str]:
        out = {}
        for sd in self.ds.subdomains.values():
            for c in sd.cname:
                for suffix, provider in CDN_CNAMES.items():
                    if c.lower().endswith(suffix):
                        for ip in sd.a + sd.aaaa:
                            out[ip] = provider
        return out

    def _classify(self, asset, cname_cdn):
        if self.scope.ip_in_netblocks(asset.ip) or self.scope.org_matches(asset.rdap_org) or self.scope.org_matches(
            asset.asn_name
        ):
            asset.ownership = "client"
            return
        if asset.ip in cname_cdn:
            asset.ownership, asset.provider = "cdn", cname_cdn[asset.ip]
            return
        provider, kind = classify_provider(asset.asn_name, asset.rdap_org)
        if provider:
            asset.provider = provider
            asset.ownership = kind if kind in ("cdn", "cloud") else "third_party"
        else:
            asset.ownership = "third_party"

