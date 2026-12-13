"""Exports: CSV tables, an XLSX workbook, a Markdown report, and findings in
a flat import-friendly format (CSV/JSON + one Markdown file per finding) for
pasting or importing into Canopy.
"""

from __future__ import annotations

import csv
import json
from collections import Counter, defaultdict
from pathlib import Path

from openpyxl import Workbook
from openpyxl.styles import Alignment, Font, PatternFill
from openpyxl.utils import get_column_letter

from .collectors.dorks import manual_links
from .models import Dataset

SEV_FILL = {"critical": "7B1FA2", "high": "C62828", "medium": "EF6C00", "low": "F9A825", "info": "1565C0"}


# ---------------------------------------------------------------- tables
def tables(ds: Dataset) -> dict[str, tuple[list[str], list[list]]]:
    t: dict[str, tuple[list[str], list[list]]] = {}

    t["findings"] = (
        ["ID", "Severity", "Title", "Category", "Affected count", "Affected", "Description", "Impact", "Recommendation",
         "Evidence", "References"],
        [[f.id, f.severity.title(), f.title, f.category, len(f.affected), "\n".join(f.affected), f.description,
          f.impact, f.recommendation, "\n".join(f.evidence), "\n".join(f.references)] for f in ds.findings],
    )

    t["subdomains"] = (
        ["Host", "Root", "Resolves", "A", "AAAA", "CNAME", "Wildcard", "Takeover candidate", "Ownership",
         "Provider", "HTTP status", "HTTP title", "Sources"],
        [],
    )
    for sd in sorted(ds.subdomains.values(), key=lambda s: (s.root, s.host)):
        owners = {ds.ips[i].ownership for i in sd.a + sd.aaaa if i in ds.ips}
        providers = {ds.ips[i].provider for i in sd.a + sd.aaaa if i in ds.ips and ds.ips[i].provider}
        http = sd.http.get("https") if "status" in sd.http.get("https", {}) else sd.http.get("http", {})
        t["subdomains"][1].append([
            sd.host, sd.root, {True: "yes", False: "no", None: "unchecked"}[sd.resolves], ", ".join(sd.a),
            ", ".join(sd.aaaa), ", ".join(sd.cname), "yes" if sd.wildcard else "", sd.takeover_candidate or "",
            ", ".join(sorted(owners)), ", ".join(sorted(providers)), (http or {}).get("status", ""),
            (http or {}).get("title", "") or "", ", ".join(sorted(sd.sources)),
        ])

    t["ip_addresses"] = (
        ["IP", "Ownership", "Provider", "ASN", "ASN name", "Netblock", "RDAP org", "Country", "Hostnames",
         "Open ports", "CVEs (Shodan)", "Shodan last update", "Sources"],
        [[a.ip, a.ownership, a.provider or "", a.asn or "", a.asn_name or "", a.netblock or "", a.rdap_org or "",
          a.country or "", ", ".join(sorted(a.hostnames)), ", ".join(map(str, a.ports)), len(a.vulns),
          a.shodan_last_update or "", ", ".join(sorted(a.sources))]
         for a in sorted(ds.ips.values(), key=lambda a: (a.ownership, a.ip))],
    )

    t["services"] = (
        ["IP", "Port", "Transport", "Module", "Product", "Version", "Hostnames", "HTTP title", "TLS CN",
         "TLS expires", "CVEs", "Last seen", "Source"],
        [[s.ip, s.port, s.transport, s.module or "", s.product or "", s.version or "", ", ".join(s.hostnames),
          s.title or "", s.ssl_subject or "", s.ssl_expires or "", ", ".join(s.vulns), s.timestamp or "", s.source]
         for s in sorted(ds.services, key=lambda s: (s.ip, s.port))],
    )

    dns_rows = []
    for root, rec in ds.dns.items():
        if root.startswith("_") or not isinstance(rec, dict):
            continue
        for rtype in ("A", "AAAA", "MX", "NS", "TXT", "SOA", "CAA", "SPF", "DMARC"):
            for v in rec.get(rtype, []) or []:
                dns_rows.append([root, rtype, v])
        for sel, vals in (rec.get("DKIM") or {}).items():
            for v in vals:
                dns_rows.append([root, f"DKIM ({sel})", v[:300]])
        if rec.get("mail_provider"):
            dns_rows.append([root, "Mail provider", rec["mail_provider"]])
    t["dns"] = (["Domain", "Type", "Value"], dns_rows)

    t["domains"] = (
        ["Domain", "Registrar", "Created", "Expires", "Days to expiry", "Status", "Name servers", "DNSSEC"],
        [[d, w.get("registrar", ""), w.get("created", ""), w.get("expires", ""), w.get("days_to_expiry", ""),
          ", ".join(w.get("status", [])), ", ".join(w.get("nameservers", [])), w.get("dnssec", "")]
         for d, w in ds.whois.items()],
    )

    t["people"] = (
        ["Name", "Email", "Email status", "Verification", "Last seen", "Position", "Department", "LinkedIn",
         "Other profiles", "Hunter confidence", "Breach records", "Sources"],
        [[p.name or "", p.email or "", ("inferred from pattern" if p.email_inferred else "observed") if p.email else "",
          (p.verification or "") + (" (stale)" if p.stale else ""), p.last_seen or "",
          p.position or "", p.department or "", p.linkedin or "", ", ".join(p.profiles),
          p.confidence if p.confidence is not None else "", p.in_breaches, ", ".join(sorted(p.sources))]
         for p in sorted(ds.people.values(), key=lambda p: ((p.name or "~").lower(), p.email or ""))],
    )
    t["documents"] = (
        ["URL", "Author", "Last modified by", "Creator tool", "Producer", "Company", "Created", "Modified", "Title"],
        [[d.url, d.author or "", d.last_modified_by or "", d.creator_tool or "", d.producer or "", d.company or "",
          d.created or "", d.modified or "", d.title or ""] for d in ds.documents],
    )

    by_db: dict[str, list] = defaultdict(list)
    for b in ds.breaches:
        by_db[b.database_name or "Unknown"].append(b)
    t["breach_sources"] = (
        ["Breach / source", "Records", "Unique emails", "With plaintext password", "With hash", "With phone",
         "With address"],
        sorted([[db, len(rs), len({r.email for r in rs}), sum(r.has_password for r in rs),
                 sum(r.has_hash for r in rs), sum(r.has_phone for r in rs), sum(r.has_address for r in rs)]
                for db, rs in by_db.items()], key=lambda r: -r[1]),
    )

    by_email: dict[str, list] = defaultdict(list)
    for b in ds.breaches:
        by_email[b.email].append(b)
    t["breached_accounts"] = (
        ["Email", "Breach count", "Breaches", "Any plaintext password", "Any hash", "Usernames"],
        sorted([[e, len(rs), "; ".join(sorted({r.database_name or "Unknown" for r in rs})),
                 "yes" if any(r.has_password for r in rs) else "no", "yes" if any(r.has_hash for r in rs) else "no",
                 ", ".join(sorted({r.username for r in rs if r.username}))]
                for e, rs in by_email.items()], key=lambda r: -r[1]),
    )

    t["dork_results"] = (
        ["Category", "URL", "Title", "Snippet", "Host", "Dork", "Provider"],
        [[h.category, h.url, h.title or "", h.snippet or "", h.host or "", h.dork, h.provider or ""] for h in ds.dorks],
    )
    t["dork_checklist"] = (
        ["Domain", "Category", "Dork", "Google link", "Bing link", "What to look for", "Reviewed (Y/N)", "Notes"],
        [[r["domain"], r["category"], r["dork"], r["google"], r["bing"], r["description"], "", ""]
         for r in manual_links(ds.scope.get("domains", []))],
    )
    t["code_leaks"] = (
        ["Confidence", "Score", "Category", "Repository", "Path", "URL", "Why", "Redacted preview", "Client repo",
         "Query"],
        [[c.confidence, c.score, c.category, c.repo, c.path, c.url, "; ".join(c.reasons),
          (f"L{c.signals[0]['line']}: {c.signals[0]['preview']}" if c.signals else ""),
          "yes" if c.client_repo else "", c.query] for c in sorted(ds.code, key=lambda c: -c.score)],
    )
    t["archived_urls"] = (["URL"], [[u] for u in ds.urls])
    t["collector_runs"] = (
        ["Collector", "Status", "Items", "Detail", "Started"],
        [[r.name, r.status, r.count, r.detail, r.started] for r in ds.runs],
    )
    return t


# ---------------------------------------------------------------- writers
def write_csvs(ds: Dataset, outdir: Path) -> None:
    d = outdir / "csv"
    d.mkdir(parents=True, exist_ok=True)
    for name, (head, rows) in tables(ds).items():
        with open(d / f"{name}.csv", "w", newline="", encoding="utf-8-sig") as fh:
            w = csv.writer(fh)
            w.writerow(head)
            w.writerows(rows)


def write_xlsx(ds: Dataset, path: Path) -> None:
    wb = Workbook()
    ws = wb.active
    ws.title = "Summary"
    _summary_sheet(ws, ds)
    for name, (head, rows) in tables(ds).items():
        sh = wb.create_sheet(name[:31])
        sh.append(head)
        for c in sh[1]:
            c.font = Font(bold=True, color="FFFFFF")
            c.fill = PatternFill("solid", fgColor="263238")
        for row in rows:
            sh.append([_cell(v) for v in row])
        sh.freeze_panes = "A2"
        if rows:
            sh.auto_filter.ref = f"A1:{get_column_letter(len(head))}{len(rows) + 1}"
        for i, h in enumerate(head, 1):
            width = max([len(str(h))] + [min(len(str(r[i - 1])), 60) for r in rows[:500]]) + 2
            sh.column_dimensions[get_column_letter(i)].width = min(width, 70)
        if name == "findings":
            for r in range(2, len(rows) + 2):
                sev = str(sh.cell(r, 2).value).lower()
                if sev in SEV_FILL:
                    sh.cell(r, 2).fill = PatternFill("solid", fgColor=SEV_FILL[sev])
                    sh.cell(r, 2).font = Font(bold=True, color="FFFFFF")
                for col in range(1, len(head) + 1):
                    sh.cell(r, col).alignment = Alignment(wrap_text=True, vertical="top")
    wb.save(path)


def _cell(v):
    if isinstance(v, str) and len(v) > 32000:
        return v[:32000] + " ...[truncated]"
    return v


def _summary_sheet(ws, ds: Dataset) -> None:
    e = ds.engagement
    rows = [
        ["Engagement", e.get("name")], ["Client", e.get("client")], ["Reference", e.get("reference")],
        ["Authorisation", e.get("authorisation")], ["Generated (UTC)", ds.generated],
        ["Scope domains", ", ".join(ds.scope.get("domains", []))], [],
    ]
    for k, v in stats(ds).items():
        rows.append([k, v])
    rows.append([])
    rows.append(["Findings by severity"])
    sev = Counter(f.severity for f in ds.findings)
    for s in ("critical", "high", "medium", "low", "info"):
        rows.append([s.title(), sev.get(s, 0)])
    for r in rows:
        ws.append(r)
    ws.column_dimensions["A"].width = 32
    ws.column_dimensions["B"].width = 80
    for row in ws.iter_rows(min_col=1, max_col=1):
        row[0].font = Font(bold=True)


def stats(ds: Dataset) -> dict:
    own = Counter(a.ownership for a in ds.ips.values())
    return {
        "Subdomains discovered": len(ds.subdomains),
        "Subdomains resolving": sum(1 for s in ds.subdomains.values() if s.resolves),
        "Unique public IPs": len(ds.ips),
        "  client-owned ranges": own.get("client", 0),
        "  cloud hosted": own.get("cloud", 0),
        "  CDN": own.get("cdn", 0),
        "  third-party hosted": own.get("third_party", 0),
        "Exposed services (Shodan)": len(ds.services),
        "Hosts with Shodan CVEs": sum(1 for a in ds.ips.values() if a.vulns),
        "Staff / email identities": len(ds.people),
        "Breached corporate emails": len({b.email for b in ds.breaches}),
        "Breach sources": len({b.database_name for b in ds.breaches}),
        "Dork results": len(ds.dorks),
        "Code search hits": len(ds.code),
        "Archived interesting URLs": len(ds.urls),
    }


def write_findings_export(ds: Dataset, outdir: Path, parts=("csv", "json", "md")) -> None:
    """Flat findings for Canopy: CSV + JSON + one Markdown file each.
    Column names are generic; map them in Canopy's import or copy/paste
    the Markdown files into the finding editor."""
    d = outdir / "findings"
    d.mkdir(parents=True, exist_ok=True)
    cols = ["id", "title", "severity", "category", "description", "impact", "recommendation",
            "affected_assets", "evidence", "references"]
    rows = [{
        "id": f.id, "title": f.title, "severity": f.severity.title(), "category": f.category,
        "description": f.description, "impact": f.impact, "recommendation": f.recommendation,
        "affected_assets": "\n".join(f.affected), "evidence": "\n".join(f.evidence),
        "references": "\n".join(f.references),
    } for f in ds.findings]
    if "csv" in parts:
        with open(d / "findings_canopy.csv", "w", newline="", encoding="utf-8-sig") as fh:
            w = csv.DictWriter(fh, fieldnames=cols)
            w.writeheader()
            w.writerows(rows)
    if "json" in parts:
        (d / "findings_canopy.json").write_text(json.dumps(rows, indent=2), encoding="utf-8")
    for f in (ds.findings if "md" in parts else []):
        safe = "".join(ch if ch.isalnum() or ch in "-_ " else "_" for ch in f.title)[:70].strip().replace(" ", "_")
        md = [f"# {f.id} - {f.title}", "", f"**Severity:** {f.severity.title()}  ", f"**Category:** {f.category}", "",
              "## Description", f.description, "", "## Impact", f.impact, "", "## Recommendation", f.recommendation, ""]
        if f.affected:
            md += ["## Affected assets", *[f"- {a}" for a in f.affected], ""]
        if f.evidence:
            md += ["## Evidence", *[f"- {e}" for e in f.evidence], ""]
        if f.references:
            md += ["## References", *[f"- {r}" for r in f.references], ""]
        (d / f"{f.id}_{safe}.md").write_text("\n".join(md), encoding="utf-8")


def write_markdown(ds: Dataset, path: Path) -> None:
    e = ds.engagement
    sev = Counter(f.severity for f in ds.findings)
    L = [
        f"# {e.get('name')}", "",
        f"**Client:** {e.get('client')}  ", f"**Reference:** {e.get('reference')}  ",
        f"**Generated:** {ds.generated} UTC  ", f"**Authorisation:** {e.get('authorisation')}", "",
        "## Scope", "", *[f"- {d}" for d in ds.scope.get("domains", [])], "",
        "## Summary", "",
        "| Metric | Value |", "|---|---|", *[f"| {k.strip()} | {v} |" for k, v in stats(ds).items()], "",
        "| Severity | Findings |", "|---|---|",
        *[f"| {s.title()} | {sev.get(s, 0)} |" for s in ("critical", "high", "medium", "low", "info")], "",
        "## Methodology", "",
        "Data was gathered from passive, third-party sources (certificate transparency, passive DNS, "
        "internet scan data, breach metadata, search engines and public code). "
        + ("Limited active checks (HTTP probing / zone transfer) were also performed. " if any(
            r.name in ("http_probe", "axfr") and r.status == "ok" for r in ds.runs) else
           "No traffic was sent to client systems other than standard DNS lookups via public resolvers. ")
        + "Shodan data reflects the last crawl time shown and should be re-validated.", "",
        "| Source | Status | Items | Notes |", "|---|---|---|---|",
        *[f"| {r.name} | {r.status} | {r.count} | {r.detail} |" for r in ds.runs], "",
        "## Findings", "",
    ]
    for f in ds.findings:
        L += [f"### {f.id} - {f.title} ({f.severity.title()})", "", f.description, "",
              f"**Impact:** {f.impact}", "", f"**Recommendation:** {f.recommendation}", ""]
        if f.affected:
            L.append("**Affected:**")
            L += [f"- {a}" for a in f.affected[:25]]
            if len(f.affected) > 25:
                L.append(f"- ... and {len(f.affected) - 25} more (see findings CSV)")
            L.append("")
    L += ["## Internet-facing hosts", "", "| Host | IPs | Ownership | Provider |", "|---|---|---|---|"]
    for sd in sorted((s for s in ds.subdomains.values() if s.resolves and not s.wildcard), key=lambda s: s.host):
        ips = sd.a + sd.aaaa
        L.append(f"| {sd.host} | {', '.join(ips[:3])} | "
                 f"{', '.join(sorted({ds.ips[i].ownership for i in ips if i in ds.ips}))} | "
                 f"{', '.join(sorted({ds.ips[i].provider for i in ips if i in ds.ips and ds.ips[i].provider}))} |")
    path.write_text("\n".join(L) + "\n", encoding="utf-8")


# Selectable output formats: key -> (label, description)
FORMATS = {
    "xlsx": ("Excel workbook", "sphinx_report.xlsx - summary + one filterable sheet per table"),
    "markdown": ("Markdown report", "report.md - narrative draft with findings and host inventory"),
    "canopy_csv": ("Findings CSV (Canopy)", "findings/findings_canopy.csv - one row per finding"),
    "canopy_json": ("Findings JSON (Canopy)", "findings/findings_canopy.json"),
    "finding_md": ("Finding Markdown files", "findings/SPX-NNN_*.md - paste into Canopy's finding editor"),
    "csv": ("Data tables (CSV)", "csv/*.csv - every asset/people/breach/dork table"),
    "json": ("Reviewed dataset (JSON)", "data.json - full dataset after exclusions"),
}
DEFAULT_FORMATS = tuple(FORMATS)


def write_selected(ds: Dataset, outdir: Path, formats=DEFAULT_FORMATS) -> list[Path]:
    """Write the chosen formats. Never touches sphinx.json (the raw data)."""
    outdir = Path(outdir)
    outdir.mkdir(parents=True, exist_ok=True)
    formats = set(formats)
    unknown = formats - set(FORMATS)
    if unknown:
        raise ValueError(f"unknown format(s): {', '.join(sorted(unknown))}")
    written = []
    if "json" in formats:
        ds.save(outdir / "data.json")
        written.append(outdir / "data.json")
    if "csv" in formats:
        write_csvs(ds, outdir)
        written.append(outdir / "csv")
    if "xlsx" in formats:
        write_xlsx(ds, outdir / "sphinx_report.xlsx")
        written.append(outdir / "sphinx_report.xlsx")
    if "markdown" in formats:
        write_markdown(ds, outdir / "report.md")
        written.append(outdir / "report.md")
    parts = [p for k, p in (("canopy_csv", "csv"), ("canopy_json", "json"), ("finding_md", "md")) if k in formats]
    if parts:
        write_findings_export(ds, outdir, parts)
        written.append(outdir / "findings")
    return written
