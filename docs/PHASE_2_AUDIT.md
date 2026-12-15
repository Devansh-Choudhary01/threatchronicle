# Phase 2 baseline · 4 December 2026

The working directory arrived without Git metadata. SHA-256 comparison matched all twelve application, documentation, test, ignore and database files against D:\ThreatChronicle-v0.1-backup. SQLite quick_check returned ok for both database files. Bytecode caches were excluded from the comparison. No environment or credential files appeared in the initial inventory. The original ignore file covered data, .env and Python caches only.

## Storage and ingestion

The default database is data/intelligence.sqlite3 (19,980,288 bytes at inspection). TC_DB can override the location. Four tables store CVE columns plus normalized JSON, KEV JSON, EPSS JSON plus fetch time, and source status plus a cursor. IDs and source names have primary keys. Only publication date had a secondary index. Observed counts were 5,074 CVEs, 1,811 KEV entries and one EPSS score. The earliest indexed disclosure was CVE-2021-44228. The range between the earliest and latest records has gaps.

The stdlib sync.py and an optional two-hour server thread import an initial publication window, then NVD modification windows with five minutes of overlap. Completed windows advance the source cursor. KEV replacement is transactional after count and ID checks. EPSS loads the newest 100 IDs in batches of 50 and refreshes an opened case after 24 hours. NVD pacing and sync locks were process-local. Arbitrary historical lookup existed, bulk history and page recovery did not.

## HTTP and presentation

GET /api/overview returns stats, sources, syncing and scope. GET /api/cves searches ID and description, joins enrichment and returns items, total, page and limit. GET /api/cves/{id} looks up NVD on local misses. POST /api/sync starts a background sync. The static site serves from web/. All endpoint logic resides in server.py and storage, normalization and network access in intelligence.py.

The legacy client uses DOM text nodes, native dialogs and a hand-built ASCII PDF with textual URLs. It rounds EPSS to two decimals, including 0.99999 to 100%. On mobile its primary navigation disappears. Overview polls every five seconds. List pages decode and transfer full evidence objects. Schema initialization runs for each connection. The default page encoded to 41,059 characters via Python json.dumps at inspection. Fifteen single calls on this machine gave median 16.50 ms for overview and 5.05 ms for the default list. These are local observations.

## Controls and regression baseline

Loopback binding, CVE regex, HTTP(S) URL checking, parameterized predicates, no permissive CORS, same-origin sync checks and CSP already exist. Host-based origin comparison lacked an independent Host allowlist. Limits on expensive requests, stronger query validation, bounded retries and explicit source counts were missing. Existing error details could contain upstream messages. CPE extraction discarded version bounds. Python needs only the standard library. Node 26.11.0, npm 11.20.0 and Python 3.11.9 were verified. No frontend dependencies or lockfile existed. The original eight unittest cases passed before source edits with `python -m unittest discover -s tests -v` (0.154 s).
