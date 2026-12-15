# ThreatChronicle · 0.1

## Local research archive

Open [Cyberattacks](http://127.0.0.1:8000/chronicle) for six published, source-reviewed investigations, or [Cybersecurity News](http://127.0.0.1:8000/news) for publisher-attributed headlines. Use `py -3 sync.py run --job news` for a bounded news pass and `py -3 sync.py run --job incidents` to discover private candidate leads. See the [synchronization runbook](docs/SYNCHRONIZATION.md) for job selection, status, backups and optional Windows scheduling.

A free, local-first vulnerability intelligence prototype. No user accounts or paid APIs are required; no mock production data is used. Python 3.10+ and a modern browser are required. The primary local interface is React/Vite under `apps/web`; the framework-free legacy interface remains available for recovery with `--legacy`.

Optional contextual AI research is implemented for CVE and published incident pages, but is disabled by default. It requires server-side Cloudflare Workers AI credentials and an operator-verified Workers Free account; no model inference or free-plan account check succeeded in this implementation session. When AI is disabled or unavailable, the panel returns clearly labeled deterministic summaries of stored evidence. See [AI architecture](docs/AI_ARCHITECTURE.md), [AI security](docs/AI_SECURITY.md), [evaluation](docs/AI_EVALUATION.md), and the [Phase 5A report](docs/PHASE_5A_REPORT.md).

## Run the primary React application on Windows (PowerShell)

From the repository root, build the existing React application and start the local Python API/static server:

```powershell
cd apps\web
npm ci
npm run build
cd ..\..
py -3 server.py --no-sync
```

Open http://127.0.0.1:8000. The server binds to loopback. `--no-sync` prevents background provider synchronization; to run the existing local scheduler, omit that option after reviewing the source configuration. Keep the terminal running and stop it with Ctrl+C.

An optional [free NVD key](https://nvd.nist.gov/developers/request-an-api-key) can be set in the process environment as `NVD_API_KEY`. Without a key, the app throttles NVD requests. Run `py -3 sync.py run --job nvd --initial-days 14` to use a larger initial window. Subsequent syncs resume from the saved modification checkpoint. When enabled, the server’s local loop schedules NVD every two hours, KEV every six hours and bulk EPSS daily. Use the [synchronization runbook](docs/SYNCHRONIZATION.md) to schedule the full job set independently of the server.

## React/Vite development

To use Vite hot reload, first start the API in one PowerShell window. `--legacy` selects the documented recovery interface and avoids requiring a built React bundle for the API-only process:

```powershell
py -3 server.py --legacy --no-sync
```

In another window, install the locked frontend dependencies and start Vite:

```powershell
cd apps\web
npm ci
npm run dev
```

Open http://127.0.0.1:5173. Vite proxies API requests to the local Python server using the development-only `TC_DEV_API` setting (default `http://127.0.0.1:8000`). Production assets use same-origin relative `/api` requests and contain no API host configuration. The standard frontend dependency install requires npm registry access; it does not use a paid service.

## Legacy recovery interface

The original framework-free interface is retained as a rollback option. From the repository root, run:

```powershell
py -3 server.py --legacy --no-sync
```

This serves the existing `web/` implementation at http://127.0.0.1:8000. The React app is the default local interface only after its production build exists; if that build is missing, the server exits with a build instruction rather than silently switching interfaces. `--app` remains supported as an explicit alias for the React interface.

## What is implemented

- NVD API v2 recent records, incremental updates and arbitrary historical CVE-ID lookup.
- Resumable, opt-in NVD historical imports by publication-date range. Repeat the same range to resume; `--max-pages` safely bounds an import. Historical imports remain separate from normal recent-data synchronization.
- CISA KEV official feed, FIRST EPSS daily bulk enrichment for indexed CVEs, and small on-demand FIRST EPSS lookups. EPSS dates are shown in the detail view, and missing scores remain unknown.
- SQLite persistence, pagination, keyword and severity filters, KEV join, source timestamps, and failure reporting.
- Responsive React research interface, CVSS evidence, source-recorded publication/modification/KEV dates, source references, browser-local library, and deterministic downloadable PDF generated locally. PDF text is source-attributed, not an AI summary. The legacy interface remains available with `--legacy`.
- Optional evidence-grounded research panel on CVE and published incident pages. It supports six fixed actions, validates model citations against stored evidence, keeps official structured metrics separate, caches by source revision, and falls back to visibly labeled deterministic summaries. Actual Cloudflare inference remains unverified and is opt-in only.
- Cyberattack Chronicle serves six published, evidence-linked investigations (WannaCry, SolarWinds, Colonial Pipeline, MOVEit, the PHP Git server compromise and documented CVE-2024-4577 exploitation reporting) from the local SQLite database. Public read APIs expose published records only; saved articles remain browser-local, and incident PDF briefs are generated deterministically.
- The dedicated news archive retrieves RSS/Atom metadata incrementally, deduplicates canonical URLs, tracks checkpoints and provider status, and stores headlines with attribution and original links—not full article text. Seven enabled feeds produced 215 locally stored items in the verified Phase 4C run. `python news_admin.py sync` is a portable one-shot entry point; no cloud schedule is deployed.
- Protected incident draft, publication, reviewed-catalog seed, and advisory-discovery endpoints. Discovery records unreviewed candidates only and never auto-publishes. Live CISA advisory-index access returned HTTP 403 during verification and is not claimed as working live integration.
- Local-only bind address, basic validation, escaped content rendering, CSP, and protected administrative sync. `POST /api/sync` is disabled unless `TC_ADMIN_TOKEN` is configured and then requires a bearer token. Do not expose the Python development server to the public internet.
- Schema upgrades on an existing SQLite file require an automatically created, integrity-checked backup first. Backups and migration result sidecars default to a `backups` directory beside the database; set `TC_BACKUP_DIR` to override it.
- The actual application database is schema v6 after the verified Phase 4C migration. The existing migration mechanism made and verified a v5 backup before applying the news schema. All prior tables and row digests matched the backup afterward. See the [Phase 4C report](docs/PHASE_4C_REPORT.md) for the exact backup path and rollback precautions. Never use the production database for tests.

## Runtime environments

`TC_ENV` defaults to `development`. Automated tests use `TC_ENV=test` with an explicit database under the operating-system temporary directory; the application rejects a test database outside that area. `TC_ENV=production` requires explicit absolute database and backup paths outside the repository and temporary directories. The current `server.py` intentionally refuses production mode because public hosting is not implemented. Do not make it public by changing its bind address.

An HTTP administrator token, when configured, must be at least 32 characters and is never placed in frontend configuration. The public interfaces do not provide a synchronization control; use the protected local CLI for operator-initiated synchronization.

To keep AI disabled (the default), leave `TC_AI_ENABLED=0`. Enabling it requires `TC_AI_ENABLED=1`, a supported `TC_AI_MODEL`, `TC_AI_FREE_PLAN_CONFIRMED=1`, and server-side Cloudflare account credentials. Set `TC_AI_FREE_PLAN_CONFIRMED=1` only after independently confirming the account is on Workers Free and paid billing is not enabled. The flag is not an account verification and local request counts are not neuron-usage counts. Never place tokens in React/Vite variables.

## Historical imports and EPSS refresh

Run an explicitly bounded historical import from the repository root:

```powershell
py -3 history.py --start 2021-01-01 --end 2021-01-31 --max-pages 10
```

The importer uses NVD publication dates, checkpoints each page transactionally, and can resume by rerunning the same start/end range. Omit `--max-pages` to finish the selected range. It does not run as part of recent synchronization. Batch-refresh at most 100 records of missing or stale EPSS data with:

```powershell
py -3 sync.py --epss-only --limit 100
```

Use the Data Transparency page to inspect indexed coverage, synchronization attempts, and local database storage. These imports do not make the local database a complete CVE archive.

## Tests

`py -3 -m unittest discover -s tests -v`

Tests use isolated, explicitly synthetic fixtures, never production records. Live API integration is a separate check: `py -3 sync.py` and review the real source status. If a source fails, existing records remain intact. There is no fake fallback dataset.

## Scope and limitations

This is a local milestone. The archive is at schema v6. See the [development handover](docs/DEVELOPMENT_HANDOVER.md) for the operator-reported archive baseline and the earlier migration evidence. New incident leads remain private until editorial review and explicit publication. AI remains disabled by default. Genuine inference, free-plan eligibility, public hosting and hosted scheduling remain unverified. The primary UI is React/TypeScript/Vite with the recovery UI available through `--legacy`. Archive coverage is local and incomplete. CPE strings record applicability evidence.

## Sources

- https://nvd.nist.gov/developers/vulnerabilities
- https://nvd.nist.gov/developers/start-here
- https://www.cisa.gov/known-exploited-vulnerabilities-catalog
- https://github.com/cisagov/kev-data
- https://www.first.org/epss/api
- https://developers.cloudflare.com/workers-ai/platform/pricing/
- https://developers.cloudflare.com/workers-ai/platform/limits/

This product uses data from the NVD API but is not endorsed or certified by the NVD. Review source licenses and terms before public deployment.

## Next phases

See `docs/ROADMAP.md` and [the Phase 4C report](docs/PHASE_4C_REPORT.md). Next work should address the documented source-access blockers and evaluate a zero-cost hosted schedule only after reviewing provider terms and service limits. Keep candidate review and publication human-controlled. The actual local database is already migrated and seeded; do not repeat or bypass its migration safeguards.
#   t h r e a t c h r o n i c l e  
 