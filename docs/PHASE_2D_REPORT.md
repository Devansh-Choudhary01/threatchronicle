# Phase 2D — Security and Production Foundation

**Completed:** 4 December 2026  
**Status:** Implemented and verified locally. No production migration, provider synchronization, historical import, or public deployment was performed.

## Implemented changes

- Existing-database schema upgrades now take a SQLite Backup API copy before DDL. Migration proceeds only after the backup passes both integrity checks and its schema version and table row counts match the source. A failed copy or verification aborts the transaction before schema changes.
- Migration result sidecars record `prepared`, `completed`, or `failed`, with source counts and backup verification details. The migration remains the existing transactional schema mechanism; no parallel migration implementation was introduced.
- Tests inject backup-copy and verification failures and confirm that schema v2 and its existing CVE record remain intact. An injected migration failure confirms rollback, a recorded failure, and a successful retry using a separately verified backup—all on temporary test databases.
- Removed the legacy public “Sync sources” control and its event handler. Protected HTTP sync and CLI sync remain. HTTP requests without the configured bearer token are rejected before provider synchronization starts.
- Added runtime configuration checks: `TC_ENV=test` requires an isolated database under the OS temporary directory; production database and backup paths must be explicit, absolute, and outside the repository and temporary directories. The current local server refuses production mode and remains bound to loopback.
- Added a 32-character minimum for configured HTTP admin tokens, a request-line limit, and validation rejecting malformed sync request bodies. Fixed the oversized-request error path so it returns 414 without a server-side logging exception.
- Tightened the React research output schema to accept only `source-excerpt`, with regression coverage rejecting `ai-generated`. Added an E2E test confirming untrusted source descriptions render as text.
- Updated environment examples, Git ignores, README runtime guidance, and provider smoke-test setup. The provider smoke script explicitly opts out of inherited offline mode; it was not run during this phase.

## Files created and modified

- Added: `docs/PHASE_2D_REPORT.md`.
- Updated: `docs/DEVELOPMENT_HANDOVER.md`, `docs/PRODUCTION_READINESS.md`.
- Backend/configuration: `intelligence.py`, `server.py`, `.env.example`, `.gitignore`, `README.md`.
- Legacy frontend: `web/index.html`, `web/app.js`.
- React frontend: `apps/web/src/services/ai.ts`, `apps/web/src/lib/evidence.test.ts`, `apps/web/e2e/fixture.spec.ts`.
- Tests/tools: `tests/test_intelligence.py`, `tests/test_phase2.py`, `tests/browser_server.py`, `scripts/check_providers.py`.

## Findings before and after

| Finding | Before | After Phase 2D |
|---|---|---|
| Automatic schema migration without a mandatory verified backup | Existing databases could be upgraded on first connection without backup preflight. | **Resolved for future migrations.** Verified backup creation is mandatory before existing-database DDL; injected backup failures block migration. |
| Legacy public synchronization control | The default legacy page exposed a button that could not authenticate. | **Resolved.** Public control and handler removed; protected API and CLI operations remain. |
| AI output discriminator | The frontend schema permitted an unused `ai-generated` type although no inference existed. | **Resolved.** Only `source-excerpt` is valid; regression test covers rejection of `ai-generated`. Actual AI inference remains unimplemented. |
| Public production hosting | Service is local-only and no hosted deployment exists. | **Open release blocker.** The app remains loopback-only; production server mode is explicitly rejected. |
| Rate limiting | Counters are process-local. | **Open deployment limitation.** Documented for this local server; shared/distributed limiting belongs in cloud migration. |
| CI/CD and dependency security automation | No repository CI/dependency-security workflow was found. | **Still open.** No workflow or dependency-scanning service was added in this phase. |

## Production database baseline

The database was inspected read-only before and after Phase 2D. Schema v3 was already active, so the production migration was correctly not rerun. No production sync, import, or write was performed.

| Statistic | Before | After |
|---|---:|---:|
| Schema version | 3 | 3 |
| CVE records | 5,135 | 5,135 |
| KEV records | 1,811 | 1,811 |
| EPSS scores | 1 | 1 |
| Main database size | 21,229,568 bytes | 21,229,568 bytes |
| WAL sidecar | 0 bytes | 0 bytes |
| SHM sidecar | 32,768 bytes | 32,768 bytes |
| `PRAGMA quick_check` | `ok` | `ok` |
| `PRAGMA integrity_check` | `ok` | `ok` |

The database plus current sidecars occupy 21,262,336 bytes (about 20.28 MiB). Each verified migration backup will require approximately another database-sized allocation; backup retention is not automated. Production backup location is configured with `TC_BACKUP_DIR`. Phase 2C documents the existing pre-migration backup at `D:\ThreatChronicle-Backups\intelligence-v2-20261204-175825.sqlite3`; its presence was not rechecked for this phase because the database was already at v3.

## Data sources

No upstream source was contacted in Phase 2D. Existing records remain attributable to the already-configured official NVD, CISA KEV, and FIRST EPSS sources. Live availability and current feed behavior were not reverified.

## Actual verification results

| Check | Result |
|---|---|
| Python regression suite: `python -m unittest discover -s tests -v` | **28 passed**. Includes migration backup failure, migration rollback/retry, environment separation, request-size validation, unauthorized sync, provenance, missing-score, and failed-sync preservation checks. |
| Frontend unit tests: `npm test` from `apps/web` | **5 passed**. |
| TypeScript: `npm run typecheck` from `apps/web` | **Passed**. |
| Production frontend build: `npm run build` from `apps/web` | **Passed**. Non-fatal warnings remain for Zod annotation comments and the ~1.3 MB minified PDF brief chunk. |
| Fixture E2E: `TC_E2E_PORT=18891 npm run test:e2e` | **5 passed** using a temporary isolated database, including source-text rendering. |
| Real-archive E2E: `TC_E2E_PORT=18891`, `TC_ARCHIVE_TEST=1` | **4 passed**. The browser test server copied the local archive into a temporary database; the production database was not used as a write target. |
| Isolated app/API startup | **Passed.** Built SPA and `GET /api/overview` returned HTTP 200 on loopback with `TC_ENV=test`, `TC_OFFLINE=1`, and `--no-sync`. |
| Administrative authentication | **Passed.** Unauthenticated `POST /api/sync` returned HTTP 401; unit tests confirmed provider sync was not called. |
| Production database verification | **Passed read-only.** Before/after schema, record counts, file sizes, `quick_check`, and `integrity_check` matched. |
| Test-server cleanup | **Passed.** No listeners remained on E2E ports 18891 and 18892; the isolated startup server was stopped. |
| Live provider smoke test | **Not run.** No live integration is claimed. |

There were no skipped tests in the executed suites. The total is 42 automated tests across the Python, React unit, fixture E2E, and real-archive E2E suites.

## Rollback procedure

No production migration occurred in Phase 2D, so production rollback was not needed. The Phase 2C report contains the tested staged restore and same-volume replacement procedure; its rollback rehearsal used disposable database copies. Phase 2D additionally tests that an injected migration failure leaves the isolated v2 database and record intact, writes a failed result sidecar, and can be retried successfully after a verified backup.

For a future rollback, stop every application and ingestion process; preserve the current database; restore the migration backup to a staging file using SQLite's Backup API; verify schema, table counts, `quick_check`, and `integrity_check`; then perform a same-volume swap while all handles are closed. Reopen read-only and repeat verification before restarting. The current application automatically upgrades an older schema on its next connection, so remaining on an older schema requires a compatible application build. Follow the detailed, tested steps in [PHASE_2C_REPORT.md](./PHASE_2C_REPORT.md#tested-rollback-procedure).

## Remaining production blockers

- No public hosting, HTTPS termination, durable cloud storage, or scheduled hosted ingestion exists.
- The Python server is a local development server; process-local rate limits are not suitable for multiple instances.
- No automated CI/CD or dependency-security workflow exists.
- No full historical backfill was run; current coverage is partial.
- Server-side AI inference remains unavailable. Source excerpts are not AI analysis.
- Build warnings and the large PDF bundle remain.

## Recommended next task

Design and implement a free-tier-compatible deployment and CI foundation as a separately reviewed phase. Start with architecture, quota and data-persistence constraints, automated regression/security checks, and deployment verification. Do not expose the current Python server publicly or start a full historical backfill as part of that work.
