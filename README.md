# Sphinx: passive-first OSINT for external exposure reports

Sphinx maps an organisation's public exposure (subdomains, external infrastructure, exposed services, staff identities, breach exposure and publicly indexed files). It produces report-ready outputs: an XLSX workbook, a Markdown report, CSVs, and draft findings formatted for Canopy.

Use it **only against organisations you are authorised to assess**. Record the authorisation in the engagement file. It is printed in every report.

## What it collects

| Area | Sources | Key needed |
|---|---|---|
| Domain registration | RDAP (registrar, expiry, locks, DNSSEC) | no |
| DNS / email security | MX, NS, TXT, SPF, DMARC, DKIM (common selectors), CAA | no |
| Subdomains | crt.sh, CertSpotter, HackerTarget, AlienVault OTX, Wayback Machine | no |
| | VirusTotal, SecurityTrails, Shodan DNS | yes |
| Resolution | public resolvers, wildcard detection, dangling-CNAME takeover candidates | no |
| Infrastructure | ASN (Team Cymru), RDAP netblock owner, ownership: client / cloud / CDN / third-party | no |
| Services | Shodan host data (ports, banners, TLS, version-based CVEs), Shodan search by hostname/cert/org | yes |
| People | Hunter.io (names, roles, email pattern), manual CSV import (e.g. LinkedIn research) | yes |
| Breach exposure | DeHashed, **metadata only**: passwords/hashes are removed in memory before anything is written | yes |
| Code leaks | GitHub code search (domain + secret keywords) | yes |
| Google dorks | 19 dork categories (documents, configs, backups, keys, listings, VCS, paste sites, cloud buckets, shared drives...) via Google Programmable Search, SerpAPI or Brave, plus a manual click-through checklist | yes (checklist: no) |
| Active (opt-in) | HTTP(S) probe of live hosts, AXFR zone transfer attempt | no |

### Accuracy controls

- Every hostname, email and Shodan result passes through a **scope filter**. Lookalike domains such as `acme.com.evil.net` are rejected, and `exclude` drops sold or legacy hosts.
- IPs are **attributed**, not assumed. An IP is marked `client` only when it falls in a configured netblock or its RDAP/ASN owner matches `org_names`. Cloudflare, Akamai and other CDN edges are tagged `cdn` and skipped for Shodan, because their open ports belong to the CDN.
- Shodan search results are kept only if an in-scope hostname, TLS CN/SAN or org match ties them to the client.
- Every record keeps its `sources`. Raw API responses are archived in `raw/` as evidence (API keys are masked).
- Inferred data is labelled as such: Shodan CVEs are version-based, takeovers are candidates, dork hits are unreviewed (capped at Medium until you review them).

## Setup

```powershell
git clone <this repo>; cd Sphinx
python -m venv .venv
.venv\Scripts\pip install -e ".[dev]"
copy .env.example .env          # add API keys; blank keys just disable that collector
copy engagements\example.yaml engagements\client.yaml   # edit scope
```

Both `.env` and `engagements/*.yaml` (except the example) are git-ignored, as is `output/`. Client data never gets committed.

## Usage

```powershell
.venv\Scripts\sphinx check -c engagements\client.yaml       # which collectors are ready
.venv\Scripts\sphinx run -c engagements\client.yaml         # passive run
.venv\Scripts\sphinx run -c engagements\client.yaml --active   # + HTTP probe / AXFR (asks to confirm)
.venv\Scripts\sphinx run -c engagements\client.yaml --resume   # continue after an interruption / errors
.venv\Scripts\sphinx run -c engagements\client.yaml --only crtsh,resolve,ip_attribution
.venv\Scripts\sphinx import-people output\client_2026-12-13\sphinx.json staff.csv
.venv\Scripts\sphinx report output\client_2026-12-13\sphinx.json   # rebuild exports offline after edits
.venv\Scripts\sphinx dorks -c engagements\client.yaml       # just the manual dork checklist
```

Progress is checkpointed to `sphinx.json` after each collector. One failing source never stops the run, and failures are listed at the end and in `collector_runs`.

## Outputs (`output/<client>_<date>/`)

| File | Use |
|---|---|
| `sphinx_report.xlsx` | Summary sheet + one filterable sheet per table (findings colour-coded by severity) |
| `report.md` | Narrative draft: scope, stats, methodology, findings, host inventory |
| `findings/findings_canopy.csv` / `.json` | One row per finding: title, severity, description, impact, recommendation, affected assets, evidence, references |
| `findings/SPX-NNN_*.md` | One Markdown file per finding, ready to paste into Canopy's finding editor |
| `csv/*.csv` | subdomains, ip_addresses, services, dns, domains, people, breach_sources, breached_accounts, dork_results, dork_checklist, code_leaks, archived_urls, collector_runs |
| `raw/` | Raw API responses (evidence / re-verification) |

### Getting it into Canopy

Column names in `findings_canopy.csv` are generic. Map them to your Canopy finding fields on import, or paste each `findings/SPX-*.md` into a finding. Attach the CSVs or XLSX sheets (asset inventory, breached accounts, dork results) as report appendices or evidence. If your Canopy instance has a specific import template, change `write_findings_export()` in `src/sphinx_osint/reporting.py` to match its columns.

## Notes on providers

- **Google dorking**: scraping google.com directly breaches Google's terms and triggers CAPTCHAs, so it is not supported. Set `options.dork_provider` to `google_cse`, `serpapi` or `brave`. Google has closed its Custom Search JSON API to new customers and is retiring it, so if your key doesn't work, use SerpAPI or Brave. For `google_cse`, the engine must be set to *Search the entire web*. The checklist (`dork_checklist` sheet) is always produced for manual review.
- **DeHashed**: uses the v2 API (`POST https://api.dehashed.com/v2/search`, `Dehashed-Api-Key` header). Each page uses credits, and `dehashed_max_results` caps it.
- **Shodan**: host lookups work on any paid key. Search and DNS endpoints need a membership with query credits.
- **LinkedIn**: not scraped (it breaches LinkedIn's terms). Research staff manually and load them with `import-people` (template in `templates/people_import.csv`).

## Development

```powershell
.venv\Scripts\python -m pytest -q
```

To add a source, subclass `Collector` in `src/sphinx_osint/collectors/`, set `name`, `phase` and `requires`, implement `collect()` (use `self.add_host()` so scope is enforced), and add it to `PIPELINE`. To add a finding rule, add a generator to `findings.py`.
