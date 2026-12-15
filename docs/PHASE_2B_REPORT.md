# Phase 2B — Historical Intelligence Engine

**Completed:** 4 December 2026
**Scope:** improve the existing Python/SQLite ingestion engine, add bounded EPSS refresh and truthful coverage reporting, and validate on disposable data copies. No frontend redesign or backend migration was attempted.

## 1. Implementation changes

- Extended the existing NVD publication-date importer rather than replacing it. It imports inclusive date ranges in NVD-compliant windows, paginates at 1,000 records per request, and commits each page’s CVEs and checkpoint together.
- Import ranges can be resumed by rerunning the same start/end dates. Completed ranges are no-ops; CVEs use the existing idempotent upsert. `--max-pages` safely pauses a range for bounded runs. Attempts, progress, interruptions, and sanitized failures are persisted.
- Kept historical publication imports distinct from the ordinary recent/modified-date synchronization path.
- Added FIRST EPSS batching (up to 50 identifiers per call), limited retries with exponential backoff and `Retry-After`, and persisted checks for records with no returned score. Missing scores continue to be shown as unavailable.
- Expanded `/api/overview` with per-year CVE/CVSS/EPSS/KEV counts, historical range and run status, failed source attempts, last successful sync state, and SQLite/WAL/SHM sizes.
- Updated the React Data Transparency page to display these actual statistics and statuses.
- Protected `POST /api/sync`: it is disabled when `TC_ADMIN_TOKEN` is unset and otherwise requires `Authorization: Bearer <token>`.
- Added focused tests for pagination, recovery, idempotency, interruption, provider errors, EPSS batching and unknown scores, progress, overview metrics, and token checks.
- No production database rows were fabricated or deleted. No paid services or dependencies were added.

## 2. Files created or modified

- `intelligence.py` — additive schema-v3 migration, EPSS batching/retries/checks, attempt tracking, and overview metrics.
- `history.py` — resumable import status and `--max-pages` limit.
- `sync.py` — separate `--epss-only` and optional bounded `--limit` modes.
- `server.py` — administrative bearer-token gate for the synchronization endpoint.
- `.env.example` — documents optional `TC_ADMIN_TOKEN`.
- `apps/web/src/services/api.ts` — validates the expanded overview response.
- `apps/web/src/pages/Sources.tsx` — displays per-year coverage, import status, failure history, and storage.
- `tests/test_phase2.py` — ingestion, migration, coverage, and authorization tests.
- `apps/web/e2e/fixture.spec.ts` — narrowed an ambiguous failure-message locator exposed by the added failure history.
- `README.md` — describes historical import and EPSS refresh commands and limitations.
- `docs/DEVELOPMENT_HANDOVER.md` — updated architecture, database state, validation results, and next task.
- `docs/PHASE_2B_REPORT.md` — this report.

The existing dependency manifests were not changed.

## 3. Database schema changes

The application schema version is now **3**. The migration is additive:

- Added `status`, `attempts`, `last_error`, `last_attempt`, and `last_success` to historical `imports`.
- Added `import_runs` for per-attempt progress and outcome.
- Added `source_attempts` for synchronization outcomes and failures.
- Added `epss_checks` to record when a CVE was checked even when FIRST returned no score.
- Added indexes for import runs and recent source attempts.

The production database remained at schema version 2 during this task. The migration was exercised on a disposable full copy before any production upgrade.

## 4. Data sources and commands

- **NVD CVE API v2:** `https://services.nvd.nist.gov/rest/json/cves/2.0` for historical publication-date pages. No-cost API access is used; an NVD API key is optional and its existing request pacing remains enabled.
- **FIRST EPSS API:** `https://api.first.org/data/v1/epss` for batched scores. No-cost access; up to 50 CVE IDs per request.
- **CISA KEV:** existing official feed and free mirror behavior is unchanged.

From the repository root, an operator can run:

```powershell
# Inclusive date range; repeat the same range to resume.
py -3 history.py --start 2021-01-01 --end 2021-01-31

# Bound the run to ten API pages; rerun the same range to continue.
py -3 history.py --start 2021-01-01 --end 2021-01-31 --max-pages 10

# Check at most 100 records needing a missing/stale EPSS score.
py -3 sync.py --epss-only --limit 100

# Ordinary recent synchronization remains a separate operation.
py -3 sync.py --days 7
```

The Data Transparency API is `GET /api/overview`. Administrative recent sync uses `POST /api/sync` and requires the configured bearer token; historical imports are deliberately an explicit local CLI operation.

## 5. Actual tests and integration results

| Validation | Result |
|---|---|
| `python -m unittest discover -s tests -v` | **22 passed** |
| Python syntax check for backend and Phase 2B tests | **Passed** |
| `npm test` from `apps/web` | **5 passed** |
| `npm run build` from `apps/web` (`tsc --noEmit && vite build`) | **Passed** |
| Fixture browser suite (`TC_E2E_PORT=18891 npm run test:e2e`) | **4 passed** |
| Real-archive browser suite (`TC_E2E_PORT=18881`, `TC_ARCHIVE_TEST=1`) | **4 passed** |
| v2-to-v3 schema rehearsal on a disposable full database copy | **Passed**; `quick_check=ok`, record counts preserved |
| Bounded live NVD import on an isolated copy | **Passed**; one day, one page, 33 provider records processed |
| Bounded live FIRST EPSS request on that isolated copy | **Passed**; one CVE checked, no score returned, score remains unavailable |
| `git diff --check` | **Passed** |

The live import used **2021-12-10 through 2021-12-10** with `--max-pages 1`. On the isolated copy it increased CVEs from 5,135 to 5,167: 33 NVD records were processed, of which one was already present and 32 were new. KEV remained 1,811, EPSS remained 1, and SQLite `quick_check` remained `ok`. The following EPSS check examined one record and received no score; the system did not invent one.

The build reports existing non-fatal Zod annotation warnings and a large (~1.3 MB minified) PDF brief chunk. One initial fixture E2E run found an ambiguous text locator after duplicate failure details appeared; the test selector was made exact and the full fixture suite then passed. A browser-canceled static asset request also logged a non-fatal connection-aborted message.

## 6. Production database: before and after

All integration and migration work used temporary copies. The production database was only opened read-only for these measurements.

| Statistic | Before | After |
|---|---:|---:|
| CVE records | 5,135 | 5,135 |
| KEV records | 1,811 | 1,811 |
| EPSS scores | 1 | 1 |
| Schema version | 2 | 2 |
| SQLite `quick_check` | `ok` | `ok` |
| Main database file | 21,200,896 bytes | 21,200,896 bytes |
| WAL / SHM files | 0 / 32,768 bytes | 0 / 32,768 bytes |

Current observed coverage: 3,247 CVEs have CVSS scores; 4 indexed CVEs match the local KEV catalog. Publication dates range from 2021-12-10 through 2026-12-04.

## 7. Storage requirements

The current local installation consumes **21,233,664 bytes (~20.25 MiB)** including its main database and current shared-memory file; the WAL was 0 bytes at measurement time. Historical pages and imported CVE records grow SQLite storage, and WAL size can temporarily increase during writes. A full historical archive size was not estimated or downloaded. The UI reports current database, WAL, and SHM sizes rather than extrapolating or presenting an invented estimate.

## 8. Remaining limitations and recommended next task

- No full historical CVE backfill was run. Local coverage remains incomplete and may contain gaps.
- The production DB still needs its schema-v3 migration. **Recommended next task:** stop the application, make a verified backup, allow the v2-to-v3 startup migration, then compare counts and run `PRAGMA quick_check` before enabling any broader imports.
- After that, choose explicit date ranges based on coverage gaps and run staged, bounded imports with the existing resume mechanism. Do not start an unrestricted full archive import by default.
- Historical import remains CLI-operated; no authenticated web import control or automatic full-backfill scheduler was added.
- EPSS can legitimately have no score for a checked CVE; those results remain unavailable. Failed-attempt and import-run history is persisted without a retention policy.
- The production DB was intentionally not migrated or written in this task. The live provider test validates connectivity and a small integration path, not long-term availability or complete archive coverage.
