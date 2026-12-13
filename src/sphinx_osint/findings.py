"""Turn collected data into report findings.

Findings are written as drafts for a consultant to review. Wording flags
anything that is inferred rather than confirmed (Shodan CVEs, takeover
candidates, dork hits).
"""

from __future__ import annotations

from collections import Counter, defaultdict
from datetime import datetime, timezone

from .models import Dataset, Finding

SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

# port -> (service label, severity)
RISKY_PORTS = {
    21: ("FTP", "medium"),
    23: ("Telnet", "high"),
    69: ("TFTP", "high"),
    111: ("RPCbind", "medium"),
    135: ("MS-RPC", "high"),
    137: ("NetBIOS", "high"),
    139: ("NetBIOS/SMB", "high"),
    161: ("SNMP", "medium"),
    389: ("LDAP", "high"),
    445: ("SMB", "high"),
    512: ("rexec", "high"),
    513: ("rlogin", "high"),
    873: ("rsync", "medium"),
    1433: ("Microsoft SQL Server", "high"),
    1521: ("Oracle DB", "high"),
    2049: ("NFS", "high"),
    2375: ("Docker API (unauthenticated)", "critical"),
    2379: ("etcd", "high"),
    3306: ("MySQL", "high"),
    3389: ("RDP", "high"),
    5432: ("PostgreSQL", "high"),
    5601: ("Kibana", "medium"),
    5900: ("VNC", "high"),
    5984: ("CouchDB", "high"),
    5985: ("WinRM", "high"),
    5986: ("WinRM", "high"),
    6379: ("Redis", "high"),
    6443: ("Kubernetes API", "medium"),
    8086: ("InfluxDB", "medium"),
    9200: ("Elasticsearch", "high"),
    10250: ("Kubelet", "high"),
    11211: ("Memcached", "high"),
    27017: ("MongoDB", "high"),
}

EDGE_KEYWORDS = [
    "fortinet", "fortigate", "fortios", "globalprotect", "palo alto", "pan-os", "pulse secure", "ivanti",
    "citrix", "netscaler", "sonicwall", "cisco asa", "anyconnect", "f5 big-ip", "big-ip", "checkpoint",
    "check point", "sophos", "watchguard", "openvpn", "microsoft exchange", "outlook web", "owa", "vmware horizon",
    "vmware esxi", "moveit", "confluence", "jenkins", "gitlab", "grafana", "phpmyadmin",
]

NONPROD = ("dev", "test", "staging", "stage", "uat", "qa", "sandbox", "preprod", "pre-prod", "demo")


def _f(**kw) -> Finding:
    return Finding(id="", **kw)


def generate(ds: Dataset) -> list[Finding]:
    out: list[Finding] = []
    for rule in (
        _exposed_services, _shodan_cves, _edge_devices, _takeovers, _email_security, _domain_registration,
        _breaches, _dorks, _archived_files, _code_leaks, _doc_metadata, _staff_exposure, _nonprod, _tls, _axfr,
        _surface_summary,
    ):
        out.extend(rule(ds))
    out.sort(key=lambda f: (SEV_ORDER.get(f.severity, 9), f.category, f.title))
    for i, f in enumerate(out, 1):
        f.id = f"SPX-{i:03d}"
    return out


def _host_label(ds: Dataset, ip: str) -> str:
    a = ds.ips.get(ip)
    names = sorted(a.hostnames)[:3] if a else []
    return f"{ip} ({', '.join(names)})" if names else ip


def _exposed_services(ds: Dataset):
    by_label: dict[tuple[str, str], list[str]] = defaultdict(list)
    for s in ds.services:
        a = ds.ips.get(s.ip)
        if a and a.ownership == "cdn":
            continue
        if s.port in RISKY_PORTS:
            label, sev = RISKY_PORTS[s.port]
            by_label[(label, sev)].append(f"{_host_label(ds, s.ip)}:{s.port}/{s.transport}"
                                          + (f" - {s.product} {s.version or ''}".rstrip() if s.product else "")
                                          + (f" (seen {s.timestamp[:10]})" if s.timestamp else ""))
    for (label, sev), affected in by_label.items():
        affected = sorted(set(affected))
        yield _f(
            title=f"{label} exposed to the internet",
            severity=sev,
            category="External Infrastructure",
            description=(f"{len(affected)} service(s) running {label} were reachable from the internet according to "
                         "Shodan crawl data. Services of this type are typically intended for internal or "
                         "administrative use only."),
            impact=(f"Internet-exposed {label} increases the risk of brute-force attacks, exploitation of known "
                    "vulnerabilities and unauthorised access. These services are commonly targeted by ransomware "
                    "operators and automated scanning."),
            recommendation=(f"Confirm whether {label} needs to be internet-accessible. If not, restrict access with "
                            "firewall rules or move it behind a VPN/zero-trust gateway. If it must stay exposed, "
                            "enforce strong authentication (MFA where supported), restrict source IPs and keep it "
                            "fully patched."),
            affected=affected,
            evidence=["Source: Shodan host data (passive). Timestamps show when Shodan last saw the service; "
                      "re-validate before reporting as current."],
        )


def _shodan_cves(ds: Dataset):
    by_ip: dict[str, set[str]] = defaultdict(set)
    for a in ds.ips.values():
        if a.ownership != "cdn":
            by_ip[a.ip].update(a.vulns)
    for s in ds.services:
        by_ip[s.ip].update(s.vulns)
    by_ip = {k: v for k, v in by_ip.items() if v and ds.ips.get(k, None) is not None and ds.ips[k].ownership != "cdn"}
    if not by_ip:
        return
    total = set().union(*by_ip.values())
    yield _f(
        title="Hosts with potential known vulnerabilities (version-based)",
        severity="high" if len(total) >= 5 else "medium",
        category="External Infrastructure",
        description=(f"Shodan associates {len(total)} CVE(s) with {len(by_ip)} internet-facing host(s) based on "
                     "software versions advertised in service banners. These are inferred from version strings and "
                     "have not been confirmed by exploitation or authenticated checks."),
        impact="If confirmed, publicly known vulnerabilities can be exploited using freely available tooling.",
        recommendation=("Validate each host's software version, apply vendor patches, and prioritise CVEs listed in "
                        "the CISA Known Exploited Vulnerabilities catalogue. Consider an authenticated "
                        "vulnerability scan to confirm."),
        affected=[f"{_host_label(ds, ip)}: {', '.join(sorted(c)[:15])}{' ...' if len(c) > 15 else ''}"
                  for ip, c in sorted(by_ip.items())],
        evidence=["Source: Shodan 'vulns' field (version-inferred)."],
        references=["https://www.cisa.gov/known-exploited-vulnerabilities-catalog"],
    )


def _edge_devices(ds: Dataset):
    hits = set()
    for s in ds.services:
        a = ds.ips.get(s.ip)
        if a and a.ownership == "cdn":
            continue
        blob = " ".join(x for x in (s.product, s.title, s.ssl_subject, (s.banner or "")[:200]) if x).lower()
        for kw in EDGE_KEYWORDS:
            if kw in blob:
                hits.add(f"{_host_label(ds, s.ip)}:{s.port} - {s.product or s.title or kw}")
                break
    for sd in ds.subdomains.values():
        for v in sd.http.values():
            title = (v.get("title") or "").lower()
            if any(kw in title for kw in EDGE_KEYWORDS):
                hits.add(f"{sd.host} - {v.get('title')}")
    if hits:
        yield _f(
            title="Internet-facing remote access gateways and administrative applications",
            severity="medium",
            category="External Infrastructure",
            description=(f"{len(hits)} internet-facing VPN gateway, firewall, mail, or administrative "
                         "application interface(s) were identified."),
            impact=("Edge devices and admin applications are prime initial-access targets; vulnerabilities in "
                    "these products are routinely exploited at scale soon after disclosure."),
            recommendation=("Keep an accurate inventory of these systems, subscribe to vendor advisories, patch "
                            "urgently, enforce MFA, and restrict admin interfaces to trusted networks."),
            affected=sorted(hits),
            evidence=["Identified from service banners, HTTP titles and TLS certificate names."],
        )


def _takeovers(ds: Dataset):
    cands = [f"{sd.host} -> {', '.join(sd.cname)} ({sd.takeover_candidate})"
             for sd in ds.subdomains.values() if sd.takeover_candidate]
    if cands:
        yield _f(
            title="Potential subdomain takeover (dangling DNS records)",
            severity="high",
            category="DNS",
            description=("The following subdomains have CNAME records pointing to third-party services where the "
                         "target hostname no longer resolves. This pattern often indicates a deprovisioned "
                         "resource whose DNS record was not removed."),
            impact=("An attacker who registers the abandoned resource could serve content from the client's "
                    "subdomain, enabling phishing, cookie theft and reputational damage."),
            recommendation=("Remove DNS records for decommissioned services, or reclaim the resource. Add DNS "
                            "clean-up to the service decommissioning process."),
            affected=sorted(cands),
            evidence=["CNAME target returned NXDOMAIN. Verify manually before reporting (provider-specific)."],
            references=["https://github.com/EdOverflow/can-i-take-over-xyz"],
        )


def _email_security(ds: Dataset):
    for root, rec in ds.dns.items():
        if root.startswith("_") or not isinstance(rec, dict) or "SPF" not in rec:
            continue
        has_mx = bool(rec.get("MX")) and rec.get("MX") != ["0 ."]
        spf = rec.get("SPF", [])
        dmarc = rec.get("DMARC", [])
        if not spf:
            yield _f(title=f"No SPF record on {root}", severity="medium" if has_mx else "low", category="Email Security",
                     description=f"{root} does not publish an SPF record.",
                     impact="Without SPF, receiving mail servers cannot verify authorised senders, making spoofing of the domain easier.",
                     recommendation=f"Publish an SPF record listing authorised senders and ending in '-all' (or 'v=spf1 -all' if {root} sends no mail).",
                     affected=[root], evidence=[f"TXT records: {rec.get('TXT')}"])
        elif len(spf) > 1:
            yield _f(title=f"Multiple SPF records on {root}", severity="medium", category="Email Security",
                     description="More than one SPF record is published, which causes SPF evaluation to fail (permerror).",
                     impact="SPF protection is effectively disabled.", recommendation="Merge into a single SPF record.",
                     affected=[root], evidence=spf)
        else:
            s = spf[0].lower()
            if "+all" in s or "?all" in s:
                yield _f(title=f"Permissive SPF policy on {root}", severity="high" if "+all" in s else "medium",
                         category="Email Security",
                         description=f"The SPF record for {root} ends in a permissive qualifier: {spf[0]}",
                         impact="Any server on the internet may be treated as an authorised sender.",
                         recommendation="Change the 'all' mechanism to '-all' (or '~all' while monitoring).",
                         affected=[root], evidence=spf)
        if not dmarc:
            yield _f(title=f"No DMARC record on {root}", severity="medium" if has_mx else "low", category="Email Security",
                     description=f"No DMARC policy is published at _dmarc.{root}.",
                     impact="Spoofed emails purporting to come from the domain are less likely to be rejected, and the client receives no reporting on abuse.",
                     recommendation="Publish a DMARC record (start with p=none and rua reporting, then move to p=quarantine/reject).",
                     affected=[root])
        else:
            d = dmarc[0].lower().replace(" ", "")
            if "p=none" in d:
                yield _f(title=f"DMARC policy not enforced on {root}", severity="low", category="Email Security",
                         description=f"DMARC is published but set to monitor only: {dmarc[0]}",
                         impact="Spoofed email is not quarantined or rejected by receivers honouring DMARC.",
                         recommendation="After reviewing aggregate reports, move to p=quarantine and then p=reject.",
                         affected=[root], evidence=dmarc)


def _domain_registration(ds: Dataset):
    for root, w in ds.whois.items():
        days = w.get("days_to_expiry")
        if days is not None and days < 60:
            yield _f(title=f"Domain {root} expires soon", severity="medium" if days < 30 else "low",
                     category="Domain", description=f"{root} expires on {w.get('expires')} ({days} days).",
                     impact="Lapsed registration can cause outage and allow third parties to register the domain.",
                     recommendation="Renew the domain and enable auto-renewal.", affected=[root])
        status = " ".join(w.get("status", [])).lower()
        if w.get("status") and "transfer prohibited" not in status:
            yield _f(title=f"Registrar transfer lock not set on {root}", severity="low", category="Domain",
                     description=f"RDAP status for {root} does not include a transfer-prohibited lock: {w.get('status')}",
                     impact="Increases the risk of unauthorised domain transfer (domain hijacking).",
                     recommendation="Enable clientTransferProhibited (registrar lock) and consider registry lock.",
                     affected=[root])


def _breaches(ds: Dataset):
    if not ds.breaches:
        return
    emails = {b.email for b in ds.breaches if b.email}
    dbs = Counter(b.database_name or "Unknown" for b in ds.breaches)
    with_pw = {b.email for b in ds.breaches if b.has_password}
    with_hash = {b.email for b in ds.breaches if b.has_hash}
    sev = "high" if with_pw else "medium"
    yield _f(
        title="Corporate email addresses present in third-party data breaches",
        severity=sev,
        category="Credential Exposure",
        description=(f"{len(emails)} unique corporate email address(es) appear in {len(dbs)} breach/combolist "
                     f"source(s). {len(with_pw)} account(s) have an associated plaintext password and "
                     f"{len(with_hash)} have a password hash in breach data. Credentials themselves were not "
                     "retrieved or retained for this assessment."),
        impact=("Breached credentials enable credential stuffing and password spraying against VPN, email and SSO. "
                "Users often reuse or lightly modify passwords."),
        recommendation=("Enforce MFA on all external services, check affected users have changed passwords since "
                        "the breach date, block known-breached passwords (e.g. Entra ID Password Protection), and "
                        "brief staff on not using work emails for personal services."),
        affected=[f"{db}: {n} record(s)" for db, n in dbs.most_common()],
        evidence=["Source: DeHashed (metadata only). Account-level list in breached_accounts.csv."],
    )


DORK_SEVERITY = {
    "Keys and certificates": "critical", "Configuration files": "high", "Backups and database dumps": "high",
    "Log files": "high", "Source control exposure": "high", "Confidential documents": "high",
    "Public cloud storage": "high", "Shared documents": "high", "Directory listings": "medium",
    "Documents": "medium", "API documentation": "medium", "Remote access / VPN": "medium",
    "Paste sites": "medium", "Code repositories": "medium", "Project boards": "medium",
    "Error and debug pages": "low", "Non-production environments": "low",
}
SKIP_DORK_FINDING = {"Login and admin portals", "Subdomains indexed"}


def _dorks(ds: Dataset):
    by_cat: dict[str, list] = defaultdict(list)
    for h in ds.dorks:
        by_cat[h.category].append(h)
    for cat, hits in by_cat.items():
        if cat in SKIP_DORK_FINDING:
            continue
        sev = DORK_SEVERITY.get(cat, "low")
        # Search hits are unreviewed; cap at medium until a consultant confirms content.
        draft_sev = "medium" if SEV_ORDER[sev] < SEV_ORDER["medium"] else sev
        yield _f(
            title=f"Publicly indexed content: {cat}",
            severity=draft_sev,
            category="Information Disclosure",
            description=(f"Search engine queries returned {len(hits)} indexed result(s) in the '{cat}' category. "
                         f"Suggested severity if content is confirmed sensitive: {sev.upper()}. "
                         "REVIEW EACH URL and adjust severity before reporting."),
            impact=("Publicly indexed files can disclose credentials, personal data, internal hostnames, "
                    "software versions and usernames useful for social engineering and further attacks."),
            recommendation=("Review the listed URLs, remove sensitive files from public locations, restrict access, "
                            "and request removal from search engine caches (Google Search Console removals). "
                            "Strip document metadata before publication."),
            affected=sorted({h.url for h in hits})[:100],
            evidence=[f"Dork: {hits[0].dork}", f"Provider: {hits[0].provider}"],
        )


def _archived_files(ds: Dataset):
    risky = [u for u in ds.urls if any(u.lower().split("?")[0].endswith(e) for e in (
        ".sql", ".bak", ".env", ".config", ".conf", ".ini", ".log", ".key", ".pem", ".zip", ".tar", ".gz", ".7z",
        ".backup", ".old", ".pfx", ".p12", ".ps1", ".sh", ".yml", ".yaml"))]
    if risky:
        yield _f(
            title="Potentially sensitive files in web archive history",
            severity="low",
            category="Information Disclosure",
            description=(f"The Internet Archive holds {len(risky)} historical URL(s) on in-scope hosts with "
                         "file extensions associated with configuration, backups, keys or logs."),
            impact=("Archived copies may remain retrievable even if removed from the live site, and indicate "
                    "file paths that may still exist."),
            recommendation=("Check whether these paths are still live, rotate any secrets they contained, and "
                            "request removal from the Internet Archive if sensitive."),
            affected=risky[:100],
            evidence=["Source: Wayback Machine CDX API."],
        )


def _code_leaks(ds: Dataset):
    if not ds.code:
        return
    scored = [c for c in ds.code if c.confidence != "unscored"]
    strong = [c for c in ds.code if c.confidence in ("high", "medium")]
    if not strong:
        return  # only noise (mentions / unmatched tokens) - listed in the data table, no finding
    high = [c for c in strong if c.confidence == "high"]
    creds = [c for c in strong if c.category == "credential"]
    repos = sorted({c.repo for c in strong})
    client_repos = sorted({c.repo for c in strong if c.client_repo})

    def line(c):
        sig = c.signals[0] if c.signals else {}
        where = f"L{sig['line']}: {sig['preview']}" if sig.get("preview") else "; ".join(c.reasons)
        return f"[{c.confidence.upper()} {c.score}] {c.url} - {where}"

    yield _f(
        title="Credentials or secrets referencing the client in public source code",
        severity="high" if high and creds else "medium",
        category="Information Disclosure",
        description=(f"GitHub code search and context analysis identified {len(strong)} file(s) across {len(repos)} "
                     f"public repositories where the client's domain appears together with a probable secret "
                     f"({len(high)} high confidence). Each file was checked for the exact domain, real secret "
                     "formats (cloud keys, tokens, private keys, URLs with embedded credentials, non-placeholder "
                     "password assignments) and their proximity; "
                     f"{len(scored) - len(strong)} further search hits were assessed as noise and are listed in the "
                     "code leaks table only."
                     + (f" {len(client_repos)} repository(ies) belong to the client's own GitHub organisation."
                        if client_repos else "")),
        impact=("Valid credentials or keys in public code can give direct, unauthenticated access to email, "
                "databases, cloud accounts or internal services, and are actively harvested by automated scanners."),
        recommendation=("Treat every listed secret as compromised: rotate it, then remove it from the repository "
                        "history (not just the latest commit). Ask third-party repository owners or GitHub to take "
                        "content down. Enable secret scanning and push protection on the client's own GitHub org."),
        affected=[line(c) for c in strong][:100],
        evidence=["Source: GitHub code search API + file content analysis. Secret values are redacted; "
                  "validity was not tested."],
        references=["https://docs.github.com/en/code-security/secret-scanning"],
    )


def _doc_metadata(ds: Dataset):
    if not ds.documents:
        return
    people, users, tools = set(), set(), set()
    for d in ds.documents:
        for who in (d.author, d.last_modified_by):
            if not who:
                continue
            (people if " " in who.strip() else users).add(who.strip())
        for t in (d.creator_tool, d.producer):
            if t:
                tools.add(t)
    if not (people or users):
        return
    yield _f(
        title="Document metadata discloses staff names, usernames and software",
        severity="low",
        category="Information Disclosure",
        description=(f"Metadata in {len(ds.documents)} public document(s) revealed {len(people)} personal name(s), "
                     f"{len(users)} probable username(s) and {len(tools)} software product/version string(s)."),
        impact=("Usernames reveal the internal account naming convention (useful for password spraying), names "
                "support targeted phishing, and software versions help attackers craft malicious documents."),
        recommendation=("Strip metadata from documents before publishing (e.g. Office 'Inspect Document', "
                        "exiftool, or a DLP/publishing pipeline step) and remove outdated documents."),
        affected=sorted(users)[:50] + sorted(people)[:50],
        evidence=[f"Software: {', '.join(sorted(tools)[:15])}"] + [d.url for d in ds.documents[:20]],
    )


def _staff_exposure(ds: Dataset):
    named = [p for p in ds.people.values() if p.name]
    if len(named) < 5:
        return
    roles = [p for p in named if p.position and any(k in p.position.lower() for k in (
        "finance", "account", "payroll", "hr", "human resources", "it ", "helpdesk", "help desk", "admin",
        "director", "chief", "cfo", "ceo", "cto", "ciso", "executive", "assistant"))]
    pattern = "; ".join(sorted(set(ds.email_pattern.values())))
    yield _f(
        title="Staff identities and email format publicly discoverable",
        severity="info",
        category="Social Engineering",
        description=(f"{len(named)} named staff members were identified from public sources"
                     + (f", including {len(roles)} in roles commonly targeted by phishing/BEC (finance, HR, IT, executives)" if roles else "")
                     + (f". The email address format is predictable ({pattern})." if pattern else ".")),
        impact=("Attackers can build accurate target lists for phishing, business email compromise and password "
                "spraying without any interaction with the organisation."),
        recommendation=("Run regular phishing awareness training (prioritising high-risk roles), enforce MFA, "
                        "monitor for impersonation domains, and review what staff publish about internal roles/systems."),
        affected=[f"{p.name} - {p.position}" for p in roles[:40]],
        evidence=["Sources: " + ", ".join(sorted({s for p in named for s in p.sources}))],
    )


def _nonprod(ds: Dataset):
    hosts = sorted(
        sd.host for sd in ds.subdomains.values()
        if sd.resolves and not sd.wildcard and any(
            tok in NONPROD for tok in sd.host.replace(".", "-").split("-"))
    )
    if hosts:
        yield _f(
            title="Non-production environments resolvable from the internet",
            severity="low",
            category="External Infrastructure",
            description=f"{len(hosts)} hostname(s) indicating development, test or staging environments resolve publicly.",
            impact="Non-production systems are often less hardened, run debug features, and may hold copies of live data.",
            recommendation="Restrict non-production environments to internal networks or behind authentication/VPN.",
            affected=hosts,
        )


def _tls(ds: Dataset):
    now = datetime.now(timezone.utc)
    expired = set()
    for s in ds.services:
        if not s.ssl_expires:
            continue
        try:
            exp = datetime.strptime(s.ssl_expires, "%Y%m%d%H%M%SZ").replace(tzinfo=timezone.utc)
        except ValueError:
            continue
        if exp < now:
            expired.add(f"{_host_label(ds, s.ip)}:{s.port} (CN={s.ssl_subject}, expired {exp.date()})")
    if expired:
        yield _f(title="Expired TLS certificates on internet-facing services", severity="low", category="External Infrastructure",
                 description=f"{len(expired)} service(s) presented an expired TLS certificate when last crawled by Shodan.",
                 impact="Users are trained to click through warnings, and expired certificates suggest unmaintained systems.",
                 recommendation="Renew certificates, automate renewal, and decommission unmaintained services.",
                 affected=sorted(expired))


def _axfr(ds: Dataset):
    for root, rec in ds.dns.items():
        if isinstance(rec, dict):
            open_ns = [ns for ns, r in (rec.get("AXFR") or {}).items() if r.get("allowed")]
            if open_ns:
                yield _f(title=f"DNS zone transfer permitted for {root}", severity="high", category="DNS",
                         description=f"Name server(s) {', '.join(open_ns)} allowed a full zone transfer (AXFR) of {root}.",
                         impact="Discloses every record in the zone, including internal hostnames.",
                         recommendation="Restrict AXFR to authorised secondary name servers only.", affected=open_ns)


def _surface_summary(ds: Dataset):
    resolving = [s for s in ds.subdomains.values() if s.resolves]
    own = Counter(a.ownership for a in ds.ips.values())
    yield _f(
        title="External attack surface overview",
        severity="info",
        category="Attack Surface",
        description=(f"{len(ds.subdomains)} subdomains discovered ({len(resolving)} resolving), "
                     f"{len(ds.ips)} unique public IP addresses ({own.get('client', 0)} client-owned ranges, "
                     f"{own.get('cloud', 0)} cloud, {own.get('cdn', 0)} CDN, {own.get('third_party', 0)} third-party), "
                     f"{len(ds.services)} exposed services, {len(ds.people)} identified staff/email identities."),
        impact="Every internet-facing asset must be inventoried, owned and maintained; unknown assets are often unpatched.",
        recommendation=("Use the attached asset inventory to confirm ownership of every asset, decommission unused "
                        "ones, and keep an attack-surface inventory under continuous review."),
        affected=[],
    )
