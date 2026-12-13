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
| People | Hunter.io (names, roles, email pattern) | yes |
| | LinkedIn profiles via search API (`site:linkedin.com/in "Company"`; LinkedIn itself is never queried) | search API key |
| | GitHub org public members + commit author emails | GitHub token |
| | UK Companies House current directors/officers | free key |
| | Document metadata (authors, usernames, software) from archived copies; live copies opt-in | no |
| | Email inference from the observed address pattern (marked *inferred*) | no |
| | Imports: theHarvester JSON, CrossLinked CSV/TXT, your own CSV | no |
| Breach exposure | DeHashed, **metadata only**: passwords/hashes are removed in memory before anything is written | yes |
| Code leaks | GitHub code search + context scoring of each file (see below) | yes |
| Google dorks | 19 dork categories (documents, configs, backups, keys, listings, VCS, paste sites, cloud buckets, shared drives...) via Google Programmable Search, SerpAPI or Brave, plus a manual click-through checklist | yes (checklist: no) |
| Active (opt-in) | HTTP(S) probe of live hosts, AXFR zone transfer attempt | no |

### Accuracy controls

- Every hostname, email and Shodan result passes through a **scope filter**. Lookalike domains such as `acme.com.evil.net` are rejected, and `exclude` drops sold or legacy hosts.
- IPs are **attributed**, not assumed. An IP is marked `client` only when it falls in a configured netblock or its RDAP/ASN owner matches `org_names`. Cloudflare, Akamai and other CDN edges are tagged `cdn` and skipped for Shodan, because their open ports belong to the CDN.
- Shodan search results are kept only if an in-scope hostname, TLS CN/SAN or org match ties them to the client.
- Every record keeps its `sources`. Raw API responses are archived in `raw/` as evidence (API keys are masked).
- People are merged across sources by email, then by normalised name. LinkedIn hits are kept only when the company is in the profile title or named as the employer in the snippet. Ex-employees can still appear, so verify before reporting.
- Inferred data is labelled as such: Shodan CVEs are version-based, takeovers are candidates, dork hits are unreviewed (capped at Medium until you review them).

## Setup

```powershell
git clone <this repo>; cd Sphinx
python -m venv .venv
.venv\Scripts\pip install -e ".[dev]"
.venv\Scripts\sphinx web        # then Settings -> API keys / New engagement
```

Everything can be set up in the web UI (**Settings**). Alternatively, edit the files by hand: copy `.env.example` to `.env` and `engagements\example.yaml` to `engagements\<client>.yaml`.

Both `.env` and `engagements/*.yaml` (except the example) are git-ignored, as is `output/`. Client data never gets committed.

## Usage

```powershell
.venv\Scripts\sphinx check -c engagements\client.yaml       # which collectors are ready
.venv\Scripts\sphinx run -c engagements\client.yaml         # passive run
.venv\Scripts\sphinx run -c engagements\client.yaml --active   # + HTTP probe / AXFR (asks to confirm)
.venv\Scripts\sphinx run -c engagements\client.yaml --resume   # continue after an interruption / errors
.venv\Scripts\sphinx run -c engagements\client.yaml --only crtsh,resolve,ip_attribution
.venv\Scripts\sphinx web                                   # review UI at http://127.0.0.1:8473
.venv\Scripts\sphinx import output\client_2026-12-13\sphinx.json harvester.json   # theHarvester / CrossLinked / CSV
.venv\Scripts\sphinx report output\client_2026-12-13\sphinx.json --formats canopy_csv,finding_md,xlsx
.venv\Scripts\sphinx dorks -c engagements\client.yaml       # just the manual dork checklist
```

Progress is checkpointed to `sphinx.json` after each collector. One failing source never stops the run, and failures are listed at the end and in `collector_runs`.

## Web UI (`sphinx web`)

A local console for setting up, running and reviewing engagements:

- **Settings > API keys**: paste keys and they're saved to `.env`. Saved values are never sent back to the browser (only the last 4 characters are shown). **Test** checks a key against the provider's free account/status endpoint without spending search credits. Keys set as real environment variables override `.env` and are labelled as such.
- **Settings > Engagements**: create, edit, duplicate or delete engagement files through a form. Domains, CIDRs, Companies House numbers, GitHub org names and option ranges are validated before saving, and an authorisation statement is required. `example.yaml` is the tracked template and is read-only, so duplicate it instead.

- **Overview**: severity counts, attack-surface stats (raw vs after review), per-source collection status.
- **Findings**: edit title, severity, description, impact and recommendation, add analyst notes, or exclude a finding. Only real changes are stored, so regenerated text isn't hidden by stale copies.
- **Data tabs** (subdomains, IPs, services, people, breaches, dorks, code, documents, archived URLs): filter, select and **exclude false positives** with a reason. Exclusions flow through to the findings automatically. For example, excluding a test account drops it from the breach finding and recalculates severity.
- **Export**: tick the formats you want (Canopy only, XLSX, Markdown, CSVs, JSON) and download a zip. Exports go to `exports/<timestamp>/` inside the engagement folder.
- **Runs**: start a run from any `engagements/*.yaml` (passive, resume or active) and watch the log.

Review decisions are saved to `review.json` next to `sphinx.json`. The raw data is never changed, so every exclusion is reversible and recorded with its reason and timestamp. The CLI `report` command uses the same review file.

The UI binds to `127.0.0.1` only. Write requests need a per-session token, and non-loopback Host headers are rejected, which blocks CSRF and DNS-rebinding attempts from other sites you have open.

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

- **GitHub code search** splits `"acme.com" password` into tokens, so raw hits are mostly noise (README text, unrelated libraries, split words). Sphinx fetches each matched file once and scores it 0-100:
  - The exact in-scope domain (or an @domain email) must appear. Lookalikes such as `acme.com.evil.net` don't count.
  - It must contain a real secret: a cloud/API token format, a private key, a URL with embedded credentials, or a password/key *assignment* whose value isn't a placeholder (`changeme`, `${VAR}`, `os.environ[...]`, `<your password>`...).
  - Score depends on distance (same or adjacent line > nearby > far), file type (config/script up; tests, docs and vendored `node_modules` down), forks (down) and whether the repo belongs to the client's org (up).
  - High (70+) and medium (40-69) hits go into the finding with **redacted** previews. Low hits stay in the code leaks table for reference. File contents and secret values are never stored.

- **Google dorking**: scraping google.com directly breaches Google's terms and triggers CAPTCHAs, so it is not supported. Set `options.dork_provider` to `google_cse`, `serpapi` or `brave`. Google has closed its Custom Search JSON API to new customers and is retiring it, so if your key doesn't work, use SerpAPI or Brave. For `google_cse`, the engine must be set to *Search the entire web*. The checklist (`dork_checklist` sheet) is always produced for manual review.
- **DeHashed**: uses the v2 API (`POST https://api.dehashed.com/v2/search`, `Dehashed-Api-Key` header). Each page uses credits, and `dehashed_max_results` caps it.
- **Shodan**: host lookups (`/shodan/host/{ip}`) work on any key and cost no credits. Search with filters (`hostname:`, `ssl:`, `org:`) and `/dns/domain` need a membership/paid plan with **query credits**. A valid free key still gets 403 on search. Sphinx checks `/api-info` first: with no credits, search and DNS are *skipped* with the reason shown, and host lookups still run. Shodan's own error messages are shown in the run table, a query that times out (503) no longer stops the other queries, and searches stop when credits run out. **Settings > API keys > Test** shows your plan and remaining credits.
- **Shodan CLI**: it uses the same API, key and plan limits, so it won't fix a plan error. It's useful for bulk exports: `shodan download acme 'ssl:"acme.com"'`, then `sphinx import <dataset> acme.json.gz`. Imported banners go through the same attribution checks.
- **Hunter.io**: free plans return at most 10 emails per domain (larger requests return `pagination_error`). Sphinx falls back to 10 automatically, and `options.hunter_max_results` caps credit use (10 results = 1 search credit). Generic mailboxes (info@, sales@) aren't counted as staff. Hunter's verification status and last-seen date are recorded, and addresses no longer on any source page are flagged as *stale*.
- **LinkedIn**: never scraped or logged into, since that breaches LinkedIn's terms. Profile titles come from search engine results via your search API, which is the same technique CrossLinked uses. Tools that need a LinkedIn login (e.g. linkedin2username) are deliberately not integrated.
- **theHarvester / CrossLinked**: run them yourself and `sphinx import` the output (`theHarvester -d acme.com -b all -f out` gives `out.json`; CrossLinked gives `names.csv` / `names.txt`). Scope is enforced on import.
- **Companies House**: free key from the Companies House developer hub. Set `scope.companies_house_numbers`.
- **Document metadata**: archived document copies come from archive.org (passive). Set `options.fetch_documents: true` to also download live documents from client hosts.

## Development

```powershell
.venv\Scripts\python -m pytest -q
```

To add a source, subclass `Collector` in `src/sphinx_osint/collectors/`, set `name`, `phase` and `requires`, implement `collect()` (use `self.add_host()` so scope is enforced), and add it to `PIPELINE`. To add a finding rule, add a generator to `findings.py`.
