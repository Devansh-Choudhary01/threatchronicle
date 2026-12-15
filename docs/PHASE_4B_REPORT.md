# Phase 4B · Local incident archive activation

Verified 4 December 2026. The local Chronicle serves four source-reviewed investigations. SQLite holds 121 separate private candidates. A browser opened the four public investigations on the actual port-8000 application and downloaded its MOVEit brief.

## Database reconciliation

No process, user or machine TC_DB setting was observed in the inspection shell. The repository default resolved to D:\ThreatChronicle\data\intelligence.sqlite3. The previously running server on port 8000 returned the same CVE, KEV and EPSS counts before shutdown. The runtime configuration is the production-intended **local** archive in development mode. The project's public-production configuration requires an external absolute database path.

| Observation | Main-file bytes | Schema | CVEs | KEV | EPSS score rows |
|---|---:|---:|---:|---:|---:|
| v0.1 backup in D:\ThreatChronicle-v0.1-backup\data | 19,980,288 | 0 | 5,074 | 1,811 | 1 |
| D:\ThreatChronicle-Backups\intelligence-v2-20261204-175825.sqlite3 | 21,200,896 | 2 | 5,135 | 1,811 | 1 |
| Active archive before activation | 22,429,696 | 3 | 5,183 | 1,811 | 4,341 |
| Active archive after migration, publication and discovery | 22,720,512 | 4 | 5,183 | 1,811 | 4,341 |

Sizes refer to the main file and exclude WAL, SHM, backups and temporary browser copies. All three source files returned SQLite integrity_check ok. The v3 source attempt log records an NVD run processing 60 records and FIRST returning 4,340 scores for 5,182 checked IDs. Of those checked IDs, 842 have no stored score. One stored score has no check row. All 4,341 score rows have numeric probability and percentile within [0,1]. The checks table stores the latest check per ID. These observations explain why counting requests, checked IDs and scores gives different results. The surviving logs cannot reconstruct every historical insertion or attribute every byte of file growth to a particular run. No databases were merged.

## Migration and rollback

The identified application writer (PID 19128) was stopped. The existing Phase 4A migration was inspected and the original 38 Python tests passed. The preflight used the SQLite Backup API, schema and all-table counts, integrity checks and SHA-256 digests of ordered rows in cves, kev, epss and epss_checks. The verified backup was copied into a temporary directory and migrated through the real connect() path. A fresh check verified that the source still matched the baseline before applying that same migration to the actual database.

Both migrations preserved the pre-existing table counts and row digests. The final post-publication comparison matched the backup again. quick_check and integrity_check returned ok and foreign_key_check returned no rows. No vulnerability synchronization ran during migration.

- Pre-rehearsal backup: `data/backups/intelligence-pre-migration-v3-to-v4-20261204T171353763313Z.sqlite3`
- Automatic pre-DDL backup: `data/backups/intelligence-pre-migration-v3-to-v4-20261204T171355028582Z.sqlite3`. Its adjacent `.migration.json` records completion.
- Rollback: stop the local server and discovery worker. Preserve the v4 database and all later work. Use Python sqlite3's Backup API to copy the verified v3 backup into a **new** empty file. Compare its schema, integrity and table counts with the v3 row above. Set TC_DB to that restored file and start a compatible v3 checkout with synchronization disabled. Starting the current v4 application on the restored file will trigger migration again. Rehearsal verified restoration into a separate database. An in-place rollback was not performed.

## Publication

Before activation there were no incident tables. After editorial review, all four revised investigations met the gate. The archive contains 44 linked claims, 17 timeline events, 13 evidence records, two related CVEs, eight incident revisions and zero unpublished incident drafts. The 121 candidates remain unreviewed. The catalog used for activation was `incident_data/phase4a-reviewed.json`. Synthetic test records stayed in temporary databases.

| Case | Evidence verified and editorial decision |
|---|---|
| WannaCry | CERT-In confirms the May 2017 advisory and MS17-010 guidance. NAO distinguishes counted cancellations from an estimate. The online NAO publication and PDF versions give different trust totals, so the revised case omits that figure. Used a UK ministerial statement for qualified attribution and Microsoft’s review for the explicit CVE-2017-0144 relationship. [NAO](https://www.nao.org.uk/reports/investigation-wannacry-cyber-attack-and-the-nhs/), [UK attribution](https://www.gov.uk/government/news/foreign-office-minister-condemns-north-korean-actor-for-wannacry-attacks), [Microsoft](https://www.microsoft.com/en-us/security/blog/2017/09/06/ransomware-1h-2017-review-global-outbreaks-reinforce-the-value-of-security-hygiene/) |
| SolarWinds | MITRE supplies first/last-seen months and distinguishes affected updates from follow-on compromise. CISA’s original bulletin dates the directive and alert. NCSC supplies qualified state attribution. [MITRE](https://attack.mitre.org/campaigns/C0024/), [CISA bulletin](https://content.govdelivery.com/accounts/USDHSCISA/bulletins/2b1b32d), [NCSC](https://www.ncsc.gov.uk/news/uk-and-us-call-out-russia-for-solarwinds-compromise) |
| Colonial Pipeline | DOE documents shutdown, FBI notification, attribution and restart. The joint advisory distinguishes IT compromise from the precautionary OT disconnection. The revision uses the public May 10 statement as its disclosure milestone and treats May 9 notification as response. [DOE](https://www.energy.gov/ceser/colonial-pipeline-cyber-incident), [CISA/FBI advisory](https://www.cisa.gov/sites/default/files/publications/AA21-131A_Darkside_Ransomware.pdf) |
| MOVEit | CISA’s original bulletin attributes May 27 activity to open-source reporting, identifies CVE-2023-34362 and reports data theft. NVD dates the CVE publication. Kept those milestones and omitted the uncorroborated June 16 revision event. [CISA bulletin](https://content.govdelivery.com/accounts/USDHSCISA/bulletins/35ecb08), [NVD](https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2023-34362) |

Direct CISA HTML requests for three historical documents returned 403. Official PDFs, publisher-distributed bulletins or other directly attributable records support the revised claims. The working public links and source timestamps are stored in each case. The clone-based tests exercise Phase 4A functionality separately from this actual application acceptance.

## Live discovery

UTC on 4 December 2026. Counts are unique private candidate URLs present after the checks. Two CISA attempts failed independently. The first MSRC fetch exceeded the bounded document size. The revised reader consumed the first 100 complete entries, yielding 97 unique URLs. A second run of all four successful adapters returned zero changed-window entries and kept all 121 candidates.

| Provider | Last attempt UTC | Last success UTC | Candidates | Outcome |
|---|---|---|---:|---|
| CISA JSON | 17:16:47 | None recorded | 0 | HTTP 403 |
| CISA RSS | 17:16:48 | None recorded | 0 | HTTP 403 |
| MSRC | 17:23:13 | 17:23:14 | 97 | Success |
| Microsoft Threat Intelligence | 17:23:14 | 17:23:15 | 10 | Success |
| CERT-EU | 17:23:15 | 17:23:16 | 10 | Success |
| CERT-In | 17:23:16 | 17:23:18 | 4 | Success |

The reason for CISA’s server-side denial remains unknown. No proxy or disguised client was used. The working adapters persist successful checkpoints with their candidate writes. Title-based triage identifies leads to inspect. Approval requires a candidate source in the proposed evidence, a review note, draft validation and explicit publication. Existing revision snapshots remain available for audit. Updated case drafts use the Phase 4A behavior of temporarily withdrawing that case until republication. CLI access requires the OS account’s database access. Public routes continue to select only published rows.

## Verification

| Check | Actual result |
|---|---|
| Python baseline and expanded tests | 38 before, 44 after. Migration, evidence provenance, review, duplication, publication boundaries, retry, schedule and checkpoint tests passed on isolated storage. |
| Frontend unit tests and typecheck | 8 Vitest tests passed. Strict TypeScript passed. |
| Frontend production build | Passed with existing Zod annotation and bundle-size warnings. |
| Fixture E2E | 5 passed. |
| Real-archive-copy E2E | 7 passed, including incident search/detail, library and PDF links. |
| Actual application smoke | 4 rendered investigation pages, API evidence and timelines verified against the running local server. MOVEit PDF downloaded and rendered as two A4 pages. |
| Failed or blocked | CISA live discovery on both endpoints. Initial MSRC whole-document attempt failed; bounded window retry passed. Initial sandbox browser runs stalled in Windows process teardown. Completed reruns returned exit 0. |
| Skipped | Public hosting, hosted scheduler, system reboot persistence and multi-machine failover. No paid services or unrelated vulnerability backfill. |

There are 64 passing automated tests across Python, Vitest and the two Playwright suites. The previously reported 58 comprised 38 + 8 + 5 + 7. The application smoke and upstream reads are separate evidence.

## 5 December 2026 follow-up verification

The report above records the 4 December activation. On 5 December the repository default was independently resolved as `D:\ThreatChronicle\data\intelligence.sqlite3`; no `TC_DB` environment override or test process was present at inspection. That database is schema v4, 22,720,512 main-file bytes, with 5,183 CVEs, 1,811 KEV entries, 4,341 EPSS scores, 5,182 latest-per-CVE EPSS checks, four published incidents and 123 unreviewed candidates. All 4,341 stored score and percentile values are numeric and in `[0,1]`; 842 checked CVE IDs have no stored score and one stored score has no corresponding check row. These are coverage/check differences, not invalid scores.

The active database and both timestamped v3 migration backups passed `quick_check` and `integrity_check`. `foreign_key_check` on the active database returned no rows. SHA-256 digests of ordered `cves`, `kev`, `epss` and `epss_checks` rows matched between the live v4 database and both v3 backup files. The automatic pre-DDL backup sidecar records a completed v3-to-v4 migration. The earlier v0.1 and v2 copies independently verify as schema 0 with 5,074 CVEs and schema 2 with 5,135 CVEs; the active v3 baseline had 5,183 CVEs. Their counts, schema and file sizes describe different snapshots, not databases to merge. The separate historical 3,914-EPSS observation cannot be mapped confidently to a surviving copy. Its origin remains unresolved.

The migration was already applied to the actual database before this follow-up. No production migration, catalog reseed, vulnerability synchronization or production-record rewrite was performed on 5 December. Separately, the existing migration was rehearsed again on a fresh temporary copy of the verified v3 backup: the copy reached schema v4, all pre-existing table counts and ordered CVE/KEV/EPSS/check digests matched, incident tables were created, the automatically generated v3 backup verified, and `quick_check`, `integrity_check` and `foreign_key_check` passed. The two preserved production-side v3 backups were also rechecked read-only. The main database remained at 5,183 / 1,811 / 4,341 after the incident-only discovery.

A bounded one-shot discovery at 10:02 UTC contacted all six configured incident endpoints. CERT-In and MSRC completed successfully (four and 95 feed entries respectively); CERT-EU and Microsoft Threat Intelligence completed successfully with no changed-window entries. The persisted candidate table increased from 121 to 123 rows. Both CISA JSON and CISA RSS endpoints again returned HTTP 403, with no successful CISA retrieval recorded. No access restriction was bypassed. The exact latest attempt/success times, endpoint formats and attribution/licensing notes are in [DATA_SOURCES.md](DATA_SOURCES.md).

The original CERT-In WannaCry advisory, UK National Audit Office report, UK attribution statement, Microsoft technical post, MITRE SolarWinds campaign, CISA-distributed SolarWinds and MOVEit advisories, NCSC statement, DOE Colonial Pipeline page and NVD CVE-2023-34362 record were opened directly for this review. Their relevant dates, reported impact, attributed assessments and CVE relationship support the published summaries; no new evidence rows or editorial revisions were inserted. Existing retrieval timestamps therefore remain the timestamps recorded in the catalog.

The app was started against the actual local database with `python server.py --no-sync`. Its public coverage/list/detail/evidence/timeline endpoints and four investigation pages returned the published cases only; an unknown/unpublished slug returned 404. The built frontend also downloaded a MOVEit brief from the actual application (13,797 bytes; `%PDF-` header). The local smoke was repeated after the production build. The validation server was stopped afterward; no discovery worker or hosted scheduler was left running.

**Checks rerun on 5 December:** 44 Python tests passed, including migration safeguards, provenance, duplicates, publication boundaries, failure handling and checkpoints; 8 frontend unit tests passed; TypeScript check passed; production build passed with existing Rollup/Zod and >500 kB chunk warnings; fixture E2E passed (5); real-archive-copy E2E passed (7), including incident PDF tests; and actual-database browser/API/PDF smoke passed. The fixture server logged Windows `ConnectionAbortedError` when the browser cancelled a static asset request, but all five tests passed. No public hosting, reboot persistence, cloud scheduling, multi-machine failover, full feed coverage, security certification or live CISA integration was verified.

## PowerShell operations

Run from the repository root. Use a single discovery worker for this database. The local worker defaults to six hours and resumes scheduling from recorded attempt timestamps. It runs while this machine and process remain available. A future scheduler can call the one-shot CLI against durable storage and monitor its exit code. Each provider is attempted even when another fails. A partial failure returns exit code 1.

```powershell
Set-Location D:\ThreatChronicle
$env:TC_DB = (Resolve-Path .\data\intelligence.sqlite3).Path
npm --prefix apps/web run build
python server.py --no-sync
```

In a separate operator terminal, choose a one-shot retrieval or the local loop:

```powershell
python incident_admin.py discover
python incident_admin.py discover --provider "Microsoft Threat Intelligence"
python incident_admin.py schedule --hours 6
python incident_admin.py runs
python incident_admin.py candidates --status unreviewed --after 0
```

Use the actual candidate ID and an editor-prepared case JSON following INCIDENT_DATA_MODEL.md:

```powershell
python incident_admin.py inspect $candidateId
python incident_admin.py dismiss $candidateId --note "Evidence does not establish an incident"
python incident_admin.py draft $candidateId .\reviewed-case.json --note "Reviewed cited original disclosure"
python incident_admin.py publish $slug
python incident_admin.py update .\revised-case.json
python incident_admin.py revisions $slug
```

Dismissal and drafting are alternative decisions. Publishing is an independent operator action. Run tests with `python -m unittest discover -s tests -v`, `npm --prefix apps/web test`, `npm --prefix apps/web run typecheck` and `npm --prefix apps/web run test:e2e`. Set `$env:TC_ARCHIVE_TEST='1'` for the archive-copy suite. From apps/web, `node e2e/local-smoke.mjs` performs the explicit read-only acceptance check against port 8000 and writes the download under ignored test-results/local.

At the end of the 4 December activation, the local app and six-hour discovery process were running. The 5 December validation server was stopped after acceptance; no discovery worker, cloud scheduler or operating-system startup service is currently running. See [data sources](DATA_SOURCES.md) for endpoint limits, rights and gaps.
