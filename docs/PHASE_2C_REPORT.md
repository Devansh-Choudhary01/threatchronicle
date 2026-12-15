# Phase 2C — Safe Database Migration

**Completed:** 4 December 2026
**Scope:** migrate the existing production SQLite database from schema v2 to v3 using the existing application migration, verify a pre-migration backup, run isolated regressions, and verify offline app/API startup. No provider synchronization or historical import was run during the migration.

## Backup verification

Verified the existing timestamped backup:

- **File:** `D:\ThreatChronicle-Backups\intelligence-v2-20261204-175825.sqlite3`
- **Timestamp:** 2026-12-04 17:58:25
- **Size:** 21,200,896 bytes
- **Schema:** version 2
- **Counts:** 5,135 CVEs, 1,811 KEV entries, 1 EPSS score
- **Integrity:** both `PRAGMA quick_check` and `PRAGMA integrity_check` returned `ok`

Its schema version and counts matched the production database immediately before migration, so no additional pre-migration backup was needed. No backup file was deleted or replaced.

## Before and after database statistics

| Statistic | Before migration | After migration |
|---|---:|---:|
| Schema version | 2 | 3 |
| CVE records | 5,135 | 5,135 |
| KEV records | 1,811 | 1,811 |
| EPSS scores | 1 | 1 |
| CVEs with CVSS | 3,247 | 3,247 |
| Indexed CVEs matching KEV | 4 | 4 |
| Main database file | 21,200,896 bytes | 21,229,568 bytes |
| `PRAGMA quick_check` | `ok` | `ok` |
| `PRAGMA integrity_check` | `ok` | `ok` |

After migration the WAL was 0 bytes and the SHM file was 32,768 bytes. The database dates remain 2021-12-10 through 2026-12-04.

## Migration result

Confirmed no production server or ingestion process was running before migration. Two leftover Playwright fixture/archive test servers were stopped, then app-related listeners and ingestion processes were rechecked as absent.

Invoked the existing migration mechanism by setting `TC_DB` to the production database and calling `intelligence.connect()` once. This runs the schema migration in `intelligence.py`; it does not start `server.py`, `sync.py`, or `history.py`, and performs no provider request. The migration completed transactionally, set `PRAGMA user_version=3`, and preserved all CVE, KEV, and EPSS records.

The resulting schema has the additional historical import status/attempt fields and the `import_runs`, `source_attempts`, and `epss_checks` tables and indexes from Phase 2B.

## Regression test results

| Check | Result |
|---|---|
| Python: `python -m unittest discover -s tests -v` | **22 passed** |
| React unit tests: `npm test` from `apps/web` | **5 passed** |
| Fixture E2E: `TC_E2E_PORT=18891 npm run test:e2e` | **4 passed** |
| Real-archive E2E: `TC_E2E_PORT=18881`, `TC_ARCHIVE_TEST=1` | **4 passed** |
| TypeScript check and production build: `npm run build` | **Passed** |
| Rollback staging/restore rehearsal | **Passed on temporary copies** |

The automated suites total **35 passing tests**. The build still emits non-fatal Zod annotation and large PDF-chunk warnings. The fixture E2E server logged one browser-canceled asset request as `ConnectionAbortedError`; all four tests passed.

## Startup and administrative authorization

Started the built React app and API against the migrated production database with `TC_OFFLINE=1` and `--no-sync`. The React root and `GET /api/overview` both returned HTTP 200; the API reported 5,135 indexed CVEs and the new coverage fields.

With a temporary process-local admin token configured, `POST /api/sync` returned HTTP 401 for both a missing and an invalid bearer token. No valid sync request was sent, and no sync thread or external provider call was triggered. The existing authorization unit test also verifies a matching configured bearer token is accepted.

Stopped the smoke-test server and verified no ThreatChronicle servers, ingestion processes, or test listeners remained running.

## Tested rollback procedure

The rollback was rehearsed on disposable copies only: the v2 backup was restored into a staged file, the staged v2 database was verified, the temporary v3 file was preserved, and a same-volume file swap restored the staged v2 database. The restored database matched the verified backup’s schema, record counts, `quick_check`, and `integrity_check`; the preserved v3 copy also remained valid. Production was not rolled back.

If a rollback is required:

1. Stop the application and all ingestion/test processes. Confirm there are no open database connections.
2. Before replacing anything, make a **new SQLite Backup API copy** of the current v3 database under a unique name in `D:\ThreatChronicle-Backups`. Verify its schema, counts, `quick_check`, and `integrity_check`.
3. Use SQLite’s `Connection.backup()` API to restore `intelligence-v2-20261204-175825.sqlite3` into a uniquely named staging database under `D:\ThreatChronicle\data` (same volume as the live database). Do not copy the main database file while it may be open.
4. Open the staged database read-only and verify schema version 2, counts of 5,135 / 1,811 / 1 for CVEs / KEV / EPSS, and both integrity checks. Abort the rollback if any check differs.
5. With all applications still stopped, checkpoint and close the live and staged databases; switch each to `journal_mode=DELETE`. Confirm there are no remaining `-wal` or `-shm` sidecars before file replacement.
6. Use same-volume `Move-Item`/`os.replace` operations on the **specific file paths only**: move the current v3 database to a unique preserved filename in `D:\ThreatChronicle-Backups`, then move the verified staged v2 file to `D:\ThreatChronicle\data\intelligence.sqlite3`. If the second move fails, restore the preserved v3 file to the production path.
7. Reopen the restored database read-only and repeat the schema, count, `quick_check`, and `integrity_check` checks. Keep the application stopped until recovery is approved.

**Important:** current application code automatically upgrades schema v2 on its next `intelligence.connect()`. To remain on v2 after restoring this backup, keep this code stopped and deploy a known schema-v2-compatible application build. Starting the current code will migrate it to v3 again.

## Remaining issues

- The local archive is not complete; no full historical backfill was run.
- CISA live-feed behavior was not checked during this task.
- Build warnings and the non-fatal E2E asset-cancellation log remain as described above.
- The production data was not otherwise synchronized or modified.

## Recommended next task

Use the Data Transparency coverage to select specific historical date ranges and run staged, bounded imports with the existing resume mechanism. Preserve routine verified backups and do not initiate an unrestricted full archive import.
