# Phase 4A — Cyberattack Chronicle report

**Verification date:** 4 December 2026  
**Status:** Phase 4A completion snapshot. Implemented and verified on isolated databases; at that point the local SQLite database was not migrated or seeded. Phase 4B later activated schema v4 and the reviewed catalog; see [PHASE_4B_REPORT.md](PHASE_4B_REPORT.md) for the current state.

## Result

ThreatChronicle now has an evidence-linked incident archive alongside its existing vulnerability archive. The reviewed catalog contains four original case files: WannaCry (2017), SolarWinds (2020), Colonial Pipeline (2021), and MOVEit Transfer (2023). Public API queries expose published records only; drafts and publication operations require the existing administrator bearer token.

The React application adds a searchable, filterable incident archive and investigation pages with sourced claims, date-qualified timelines, impacts, defensive lessons, related CVEs/ATT&CK relationships where supported, browser-local save-for-later, shareable URLs, and locally generated PDF briefs. Source-advisory discovery is separate from editorial review and publication.

The curated catalog was exercised on temporary databases. The current local archive database remains schema version 3 and has no incident tables; no production migration or seeding was performed.

## Implementation changes

- Added schema version 4 with normalized incident, evidence, claim, event, relationship, revision, candidate, and provider-run tables. Existing schema migration backup/verification requirements are reused.
- Added validation and persistence for incident drafts, evidence-linked claims and timeline events, idempotent reviewed-catalog seeding, and a publication gate. Published records are immutable to public endpoints unless an administrator creates and publishes a new revision.
- Added public list, detail, coverage, timeline, evidence, and related-CVE endpoints. Queries are parameterized, paginated, input-validated, and filter to `status='published'`.
- Added token-protected admin endpoints for draft submission, publication, reviewed-catalog seeding, and advisory discovery. JSON draft bodies are limited to 250,000 bytes. Other admin POST operations remain bodyless.
- Fixed shared POST request validation so it permits a bounded JSON body only for the authorized draft route; unauthenticated draft requests now receive 401 before any draft write.
- Added a fixed-endpoint CISA advisory index provider. It validates response size, redirect destination and advisory paths, records only unreviewed candidates, and never auto-publishes.
- Added incident React routes, responsive archive/detail views, browser-local bookmarks, and a lazy-loaded PDF brief. PDF content is labelled deterministic and source-attributed, not AI-generated.
- Added backend, frontend and Playwright coverage. Browser tests seed the reviewed catalog only into isolated test databases.

## Files created or modified

New:

- `incident_archive.py`
- `incident_providers.py`
- `incident_data/phase4a-reviewed.json`
- `tests/test_phase4a.py`
- `apps/web/src/lib/incident.ts`
- `apps/web/src/lib/incident.test.ts`
- `apps/web/src/pages/IncidentArchive.tsx`
- `apps/web/src/pages/IncidentCase.tsx`
- `apps/web/src/features/incident-brief.tsx`
- `docs/PHASE_4A_REPORT.md`
- `docs/INCIDENT_DATA_MODEL.md`
- `docs/EDITORIAL_VERIFICATION.md`
- `docs/API_CONTRACTS.md`
- `docs/screenshots/phase-4a/`

Updated:

- `intelligence.py`, `server.py`
- `tests/test_phase2.py`, `tests/browser_server.py`
- `apps/web/src/services/api.ts`, `apps/web/src/services/library.ts`, `apps/web/src/main.tsx`, `apps/web/src/components/CommandPalette.tsx`, `apps/web/src/styles/site.css`, `apps/web/src/pages/Library.tsx`
- `apps/web/e2e/archive.spec.ts`
- `README.md`, `docs/DEVELOPMENT_HANDOVER.md`, `docs/FEATURE_STATUS.md`, `docs/PRODUCTION_READINESS.md`

## Data sources researched

The reviewed catalog cites the following official or primary sources:

| Case | Sources recorded in the catalog |
|---|---|
| WannaCry | [CERT-In CIAD-2017-0024](https://www.cert-in.org.in/s2cMainServlet?VLCODE=CIAD-2017-0024&pageid=PUBVLNOTES02), [UK National Audit Office investigation](https://www.nao.org.uk/reports/investigation-wannacry-cyber-attack-and-the-nhs/), [CISA TA17-132A](https://www.cisa.gov/news-events/alerts/2017/05/12/indicators-associated-wannacry-ransomware), and [NVD CVE-2017-0144](https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2017-0144). |
| SolarWinds | [MITRE ATT&CK campaign C0024](https://attack.mitre.org/campaigns/C0024/), [CISA/FBI/NSA AA20-352A](https://content.govdelivery.com/accounts/USDHSCISA/bulletins/2b1b32d), and [UK NCSC statement](https://www.ncsc.gov.uk/news/uk-and-us-call-out-russia-for-solarwinds-compromise). |
| Colonial Pipeline | [U.S. Department of Energy incident page](https://www.energy.gov/ceser/colonial-pipeline-cyber-incident) and [CISA/FBI AA21-131A](https://www.cisa.gov/news-events/cybersecurity-advisories/aa21-131a). |
| MOVEit Transfer | [CISA/FBI AA23-158A](https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-158a), [CISA bulletin](https://content.govdelivery.com/accounts/USDHSCISA/bulletins/35ecb08), and [NVD CVE-2023-34362](https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2023-34362). |

The supplied FBI Colonial Pipeline press-release URL returned HTTP 403 in this environment; the DOE and joint CISA/FBI advisory were used instead. The direct Progress MOVEit notice could not be retrieved; the CISA/FBI advisory and CISA bulletin are cited. The provider's live CISA index request also returned HTTP 403, so live discovery is **not verified**. These access failures are disclosed rather than filled with inferred facts.

## Database and storage

Schema v4 creates these incident tables: `incidents`, `incident_aliases`, `incident_evidence`, `incident_claims`, `incident_claim_evidence`, `incident_timeline_events`, `incident_event_evidence`, `incident_related_cves`, `incident_techniques`, `incident_revisions`, `incident_candidates`, and `incident_provider_runs`.

The v3-to-v4 migration and catalog seed were tested on isolated copies. In the measured temporary-copy rehearsal:

| State | SQLite file size |
|---|---:|
| Before migration | 22,429,696 bytes |
| After schema migration | 22,568,960 bytes |
| After seeding four case files | 22,679,552 bytes |

That is an observed increase of 139,264 bytes for the schema and a further 110,592 bytes for the four-case seed in that test copy. It is not a forecast or a storage quota.

The production/local archive database was inspected read-only after testing: schema v3, 5,183 CVEs, 1,811 KEV entries, 4,341 EPSS rows, file size 22,429,696 bytes, `quick_check=ok`, `integrity_check=ok`, and zero `incident_%` tables. Older records disagree: the checked-in handover had 5,135 CVEs, 1 EPSS row, and 21,229,568 bytes; a separate prior session observation recorded 3,914 EPSS rows and 22,331,392 bytes. The discrepancy's cause is unknown; no writes to the production database were performed in this phase, and no claim that its counts were unchanged from those older observations is made.

## Import and operator commands

The four reviewed records are in `incident_data/phase4a-reviewed.json`. On a deliberately selected local/staging database, after verifying the configured database path and backup directory, an administrator can seed the reviewed catalog:

```powershell
$env:TC_ADMIN_TOKEN = 'a-locally-generated-token-of-at-least-32-characters'
py -3 server.py --no-sync
```

In another PowerShell window:

```powershell
curl.exe -X POST `
  -H "Authorization: Bearer $env:TC_ADMIN_TOKEN" `
  http://127.0.0.1:8000/api/admin/incidents/seed
```

The endpoint is idempotent. Do not run this against the current archive database without an explicitly approved migration/backup procedure. `connect()` migrates an older database on use; review the migration and verified backup before starting the service against any valuable database. Draft creation, publication, and advisory discovery are also documented in [API_CONTRACTS.md](API_CONTRACTS.md).

## Verification results

| Check | Result |
|---|---|
| Python regression and Phase 4A tests | **38 passed** (`python -m unittest discover -s tests -v`) |
| Frontend unit tests | **8 passed** (`npm test`, from `apps/web`) |
| TypeScript | **Passed** (`npm run typecheck`, from `apps/web`) |
| Production build | **Passed** (`npm run build`, from `apps/web`); existing Zod annotation and large-chunk warnings remain |
| Fixture browser E2E | **5 passed** on isolated fixture data |
| Real-archive browser E2E | **7 passed** on a temporary copy, including incident detail, browser-local saving, mobile/theme checks, and PDF exports |
| Isolated schema migration | **Passed**; existing CVE row preserved, backup verified, SQLite integrity check `ok` |
| Provider tests | Parsing, URL allowlist, candidate-only persistence and failure recording passed; live CISA request returned **403**, not verified |
| Production/local archive DB | Read-only checks above passed; production schema remains v3, no incident tables |

The current production build emitted these relevant JavaScript chunks (raw / gzip):

| Chunk | Size |
|---|---:|
| Main entry | 595.23 kB / 192.86 kB |
| Lazy React-PDF runtime | 1,295.01 kB / 475.40 kB |
| ECharts core | 365.76 kB / 126.10 kB |
| ECharts renderer | 175.92 kB / 58.55 kB |

The main entry and PDF chunk still trigger Vite's 500 kB warning. Build warning thresholds were not raised. Two non-fatal Rollup messages concern Zod pure-annotation comments. The npm install warning about the esbuild postinstall hook was inspected in the Phase 3 report; npm security protections and script policy were not relaxed.

Screenshots using archive records from the isolated real-data copy:

- [Incident archive](screenshots/phase-4a/incident-archive.png)
- [MOVEit investigation, light](screenshots/phase-4a/moveit-investigation.png)
- [MOVEit investigation, dark](screenshots/phase-4a/moveit-investigation-dark.png)
- [Incident archive, mobile](screenshots/phase-4a/incident-archive-mobile.png)

## Limitations and next task

- The live database has not been migrated or seeded; the local schema is still v3. No public deployment is ready or claimed.
- Evidence retrieval is subject to upstream availability. The CISA provider currently has no verified live run in this environment.
- Discovery only creates unreviewed candidates. It is not continuous ingestion, incident verification, or automatic publishing. No public candidate-review API is implemented.
- The initial catalog has four cases, and its editorial summaries are concise, source-attributed accounts rather than exhaustive forensic reports. Uncertain dates, attribution, and consequences must remain explicitly qualified.
- Related CVEs are not always in the local CVE database. The UI distinguishes a NVD reference from whether that CVE is locally indexed.
- Organization/sector/geography details are represented as evidence-linked typed claims rather than separate organization registries. No CVSS is assigned to an incident.
- Migration increases storage and the browser PDF output remains a large asynchronous chunk.

**Recommended next task:** perform a separately approved staging-to-local rollout: copy and verify the current SQLite database, rehearse and review the v3-to-v4 migration with that exact copy, seed the reviewed catalog, validate every public page and source link, and record a new explicit database baseline. Investigate an alternate official CISA index/feed path only as a separate live-provider verification task. Do not start a full historical vulnerability backfill or public deployment as part of this follow-up.
