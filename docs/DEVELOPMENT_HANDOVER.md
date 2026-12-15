# ThreatChronicle development handover

**Updated:** 15 December 2026  
**Current scope:** Local React/TypeScript frontend, Python/SQLite vulnerability archive, centralized synchronization manager, optional evidence-grounded research, and the Premium UI Phase 2A homepage.

## Current operator handover

The full-stack milestone added read-only entity, relationship, historical and archived-CVE APIs to the existing schema-v6 archive. Chronicle AI now supports bounded record-scoped conversation with local browser history. PDF Studio can assemble up to six records and attach separately labeled validated model analysis when configured. Windows process, user and machine environments lacked the Cloudflare credential and free-plan settings, so live inference remains unverified. No migration, production archive write, scheduler change, or public deployment was needed. See the [full-stack report](FULL_STACK_COMPLETION.md) and [integration matrix](FRONTEND_BACKEND_INTEGRATION.md).

The premium frontend milestone extends the existing briefing and editorial archives with a richer Explorer, workspaces for Chronicle AI, Threat DNA, Time Machine and PDF Intelligence Studio, and a searchable Saved Research library. It adds four exact SPA deep links to the existing Python static handler. The workspaces reuse the existing API contracts and browser storage. The [implementation report](PREMIUM_FRONTEND.md) tracks verification and screenshots, and the [integration matrix](FRONTEND_BACKEND_INTEGRATION.md) records the missing backend contracts. Public deployment and synchronization are outside the frontend milestone.

The synchronization-manager handover received an operator-verified schema-v6 archive baseline of 64,810 CVEs, 1,826 KEV entries, 14,433 EPSS records, 390 news entries, six investigations and 231 incident candidates. The operator reported all twelve 2025 historical import jobs complete, SQLite quick check passed, zero foreign-key violations, and successful refreshes for all seven enabled news providers. The CISA advisory index and CISA RSS still returned HTTP 403. The manager implementation used isolated fixtures and did not recheck those production counts or run the feeds.

The earlier Phase 4C verification checked `data\intelligence.sqlite3` at schema v6 and 23,158,784 bytes, with 5,183 CVEs, 1,811 KEV entries, 4,341 valid EPSS scores, six published investigations, 123 unreviewed candidates and 215 news items. All pre-existing table row counts and ordered row digests matched the v5 backup. SQLite quick and integrity checks passed, with zero foreign-key violations.

The Phase 5A report's v4 database observation was superseded by an existing, completed v4-to-v5 migration recorded at 11:21 UTC on 5 December. Phase 4C then migrated the actual v5 file to v6. The verified pre-migration backup is `data\backups\intelligence-pre-migration-v5-to-v6-20261205T131019649400Z.sqlite3`; details and rollback precautions are in [the Phase 4C report](PHASE_4C_REPORT.md). No databases were merged. The separate historical 3,914-EPSS observation remains unmapped.

The one-shot news run on 5 December succeeded against seven enabled RSS/Atom providers and stored 215 unique metadata records. CISA remains blocked by HTTP 403, CERT-In has no verified supported feed, and Cisco Talos is disabled pending rights clarification. The public archive exposes six published cases only; the two new PHP investigations were source-reviewed and seeded through the local editorial command. No Cloudflare credentials or account free-plan verification were available; live AI inference remains blocked and AI stays disabled by default.

## Current architecture

- **Backend:** Python 3.10+ standard-library HTTP server in `server.py`; SQLite access, schema migrations, vulnerability data, source synchronization, and coverage metrics in `intelligence.py`. Incident persistence and publication rules are in `incident_archive.py`; bounded CISA advisory discovery is in `incident_providers.py`; optional evidence-grounded research and the Cloudflare adapter are in `ai_engine.py`.
- **Frontend:** React 19, TypeScript, Vite 7, Tailwind CSS v4, TanStack Query/Table, React Router, Motion, ECharts, cmdk, Radix primitives, and browser-side React-PDF. ECharts and PDF functionality use asynchronous chunks. The React app is the default local interface; the legacy static UI remains available with `--legacy`.
- **Data:** NVD CVE records, CISA KEV data, FIRST EPSS, and an incident catalog derived from cited primary/official sources. Coverage is local and incomplete. Missing fields are not fabricated.
- **Local persistence:** SQLite is the backend store. Library bookmarks/history and saved incidents remain browser-local; no accounts or cloud synchronization are implemented.
- **Runtime boundary:** Local server binds to loopback; public deployment is not supported. Provider sync is an optional local process operation. HTTP administrative routes require `TC_ADMIN_TOKEN`; the local operator CLI is protected by OS permissions on `TC_DB`.
- **Migration:** `intelligence.py` targets schema v6. The actual v5-to-v6 migration was backed up, verified, rehearsed on an isolated copy, and applied to the default local database with provider synchronization disabled. Future migrations still require a stopped-writer preflight and verified backup.

## Centralized synchronization manager Phase 1

Use `py -3 sync.py status`, `py -3 sync.py run --job JOB`, and `py -3 sync.py due` for local operation. The manager shares archive ownership with the current backend and existing operator commands. Its job journal lives beside the SQLite file, and provider status and historical checkpoints remain in the existing schema. Daily EPSS uses the official gzip CSV and stores the supplied date, scores and percentiles for indexed CVEs. Backups are verified before retention runs. See the [synchronization runbook](SYNCHRONIZATION.md) for schedules, recovery, retention and exact Windows Task Scheduler commands.

No scheduler registration, production import, provider synchronization or migration was performed during implementation. The server should be restarted from the current code before activating the optional OS schedule so every writer participates in the same synchronization lock.

Verification on 15 December 2026 used temporary SQLite archives and mocked provider responses. The 11 manager tests and the complete 78-test Python suite passed. The Windows Python action ran the offline health and verified backup jobs, wrote JSON Lines and skipped both jobs on an immediate second due check. The sandbox denied access to the Task Scheduler configuration API, so task registration and trigger execution remain unverified. Live provider access remains outside this verification.

## Premium UI Phase 1 — 14 December 2026

Phase 1 redesigned only the shared visual foundations, masthead navigation and motion system; page-specific layouts were intentionally not redesigned. The Figma reference could not be accessed in this environment, so the supplied token, typography, navigation and component specification was used. The current interface therefore implements those specifications, not a verified match to the Figma file.

- Tokens in `apps/web/src/styles/site.css` now expose the specified dark palette (background `#101418`, surface `#161E22`, accent `#53D6BE`, primary text `#F5F4EF`, secondary text `#B2BEC2`, border `#36434A`, critical `#F87171`) with a preserved, contrast-adjusted light theme. Base interface text is 16px and article copy is 18px.
- New reusable components in `apps/web/src/components/ui.tsx`: `PageContainer`, `SectionHeading`, `EditorialCard`, `SeverityBadge`, `SourceStatus`, `CategoryCard`, `LoadingSkeleton`, `EmptyState`, `ErrorState`. Existing `Loading`, `Failure`, `Heading`, `Badge` and `Freshness` exports remain as compatibility aliases; pages that already used them keep working and several now use the new names directly.
- `apps/web/src/components/ResponsiveNavigation.tsx` owns the masthead: retained links and routes, global search trigger, Ctrl+K/Cmd+K palette, theme switch, and the compact menu at 1280px with `aria-expanded`, `aria-controls`, Escape-to-close and focus return.
- `apps/web/src/lib/motion.ts` provides reduced-motion-aware presets for fade-in, staggered entrances, hover lift, navigation indicators, expandable panels and skeleton transitions. `apps/web/src/lib/presentation.ts` centralises severity and source-freshness labels and is covered by unit tests.
- Component adoption pass (same date): `ArticleCard` replaces the bespoke news card markup, `VulnerabilityCard` replaces the inline vulnerability markup on the homepage and Explorer list view, `Button` gained reduced-motion-aware press feedback, the masthead gained accessible Radix tooltips and a labelled secondary-destination menu, and the homepage introduction gained the free Aceternity Spotlight effect plus a pointer-driven card glow. `apps/web/src/components/Tooltip.tsx`, `DropdownMenu.tsx` and `Spotlight.tsx` hold those primitives. Radix primitives are MIT-licensed; only the free Aceternity component was adapted and no Pro asset, paid service or metered API was added.
- Additional component pass (same date): the homepage category cards use an Aceternity-inspired Bento grid, the `/categories` cards use a Magic UI-inspired blur fade, reading mode uses a Magic UI-style `useScroll` progress bar with the existing ARIA contract, the homepage heading uses a Motion Primitives-inspired per-word reveal, loading and synchronization labels use a Magic UI-style shimmer, and `LoadingSkeleton` now renders a shadcn/ui `Skeleton` primitive. All effects reuse `useReducedMotion` and the existing tokens, and no runtime dependency was added.
- Theme handling no longer flashes the wrong palette: `apps/web/index.html` applies the stored or system theme before first paint and `main.tsx` updates `meta[name="theme-color"]`. The masthead keeps four icon controls inside 320px viewports, hiding only the wordmark.
- No Python module, database schema, API contract, ingestion path, AI behaviour or production data was changed. The production SQLite file was not opened for this task; browser checks used the existing isolated archive copy.

Phase 1 verification (14 December 2026, executed in `apps\web`): TypeScript check passed; 16 unit tests passed (14 baseline plus 2 for motion presets); production build passed with the pre-existing Zod annotation and large-chunk warnings; fixture browser suite 9 passed, including coverage for the secondary menu, tooltip, vulnerability cards, reduced motion, 320px/360px overflow, the Bento category grid, the accessible heading reveal and the blur fade. The real-archive browser suite was not re-run after the additional component pass; its last recorded result was 8 passed, and it writes screenshots under `docs/screenshots/phase-4c`. No assistive-technology audit, visual-regression suite or Figma comparison was performed.

## Premium UI Phase 2A — 14 December 2026

The homepage now follows the [Figma desktop proposal](https://www.figma.com/design/fmEAnWcScfX1KhVPFWAGCx?node-id=11-8) with a freshness strip, compact briefing heading, a typographic featured case, a 60/40 editorial split, and an archive snapshot. The desktop frame was retrieved directly. The implementation uses the existing application masthead, includes form search and section jump links, adds the CISA KEV total to the three reference metrics, and gives the supporting investigations and news headlines room in their respective columns. The mobile stack and category grid follow the written brief.

The lead is the first item in the public incident endpoint’s occurrence order. Its age label uses the documented occurrence range, and its evidence and bookmarks use the published detail API and the existing browser library. News indicates when headlines were last retrieved and preserves publisher dates and links. The CVE watch uses the existing critical-or-KEV filter. Category counts and the four snapshot metrics come from the archive APIs. The Python service, storage schema, and synchronization configuration were outside the change.

The first-paint theme script now loads from the same-origin `/theme.js` asset. The existing server Content Security Policy allows that asset and previously blocked the inline bootstrap.

Playwright screenshots use the same browser settings and viewport dimensions before and after, with the archive copied into temporary SQLite storage and provider sync disabled. [Desktop before](screenshots/premium-ui-2a/before-desktop.png) and [desktop after](screenshots/premium-ui-2a/after-desktop.png) use a 1440 × 1000 viewport. [Mobile before](screenshots/premium-ui-2a/before-mobile.png) and [mobile after](screenshots/premium-ui-2a/after-mobile.png) use a 390 × 844 viewport.

Phase 2A verification in `apps/web`: TypeScript and Vite build passed, and Vitest passed 16 tests. Playwright passed 10 fixture tests and 9 real-archive tests. The real-archive check covered all six requested widths in both themes, API-backed metrics, the publisher popup URL, case and category links, bookmarks, and zero page or console errors in the homepage flow. The fixture suite covered loading, failed requests, retry and reduced motion. The publisher popup test intercepted the destination locally. No live provider or deployment checks ran. The build retains the Zod annotation and large-bundle warnings. The isolated Python test servers required manual shutdown on Windows after the Playwright checks finished.

## Phase 4A: Cyberattack Chronicle

Implemented incident cases:

- WannaCry (2017)
- SolarWinds compromise (2020)
- Colonial Pipeline (2021)
- MOVEit Transfer (2023)

The reviewed case catalog is `incident_data/phase4a-reviewed.json`. Incident schema, evidence-linked claims and timeline events, revision snapshots, related CVEs/ATT&CK relationships, protected admin endpoints, React pages, browser-local save, and deterministic incident PDF briefs have been implemented. Public APIs expose published records only. Admin seed/publication operations require bearer authorization. The CISA provider creates unreviewed candidates only and does not publish incidents.

At the close of Phase 4A the database was v3. Phase 4B completed its migration and activation. The CISA advisory index still returns 403.

See [PHASE_4A_REPORT.md](PHASE_4A_REPORT.md), [INCIDENT_DATA_MODEL.md](INCIDENT_DATA_MODEL.md), [EDITORIAL_VERIFICATION.md](EDITORIAL_VERIFICATION.md), and [API_CONTRACTS.md](API_CONTRACTS.md).

## Phase 4B verified checks (historical)

The following results are the separate Phase 4B record, not Phase 5A validation:

| Check | Result |
|---|---|
| Python backend regression, migration and Phase 4B tests | **44 passed** (`python -m unittest discover -s tests -v`) |
| Frontend unit tests | **8 passed** (`npm test`, run from `apps/web`) |
| TypeScript check | **Passed** (`npm run typecheck`, run from `apps/web`) |
| Production build | **Passed** (`npm run build`, run from `apps/web`) |
| Fixture E2E | **5 passed** on isolated fixture database |
| Real-archive E2E | **7 passed** on temporary database copy, including incident views, save, theme/mobile checks, and PDF exports |
| v3-to-v4 migration rehearsal | **Passed** on isolated copy; existing CVE preserved, verified backup and integrity check passed |
| Current database read-only check | Schema v4; 5,183 CVEs, 1,811 KEV entries, 4,341 valid EPSS scores, 4 published incidents, 123 unreviewed candidates; `quick_check` and `integrity_check` `ok`; 22,720,512 bytes |
| Preserved migration backups | Both schema-v3 backups passed integrity checks and their ordered CVE/KEV/EPSS/check digests match the active database |
| Live incident discovery, 5 Dec | CERT-In and MSRC succeeded; CERT-EU and Microsoft Threat Intelligence succeeded with no changed entries; CISA JSON and RSS returned 403 |
| Actual-application browser/PDF check | Four published cases rendered; unknown slug returned 404; actual MOVEit PDF downloaded |

Build warnings remain for Zod pure-annotation comments and large JavaScript chunks (entry approximately 595 kB, PDF approximately 1,295 kB, ECharts runtime chunks approximately 366 kB and 176 kB). The browser E2E suite uses isolated test databases; the live-source request is not represented as a passing integration. Actual screenshots are in [screenshots/phase-4a](screenshots/phase-4a/).

## Production/local database caveat

The surviving independent copies explain some historical count and size differences: the v0.1 copy is schema 0 with 5,074 CVEs and one EPSS row; the v2 copy is schema 2 with 5,135 CVEs and one EPSS row; the schema-v3 backup has 5,183 CVEs and 4,341 EPSS rows. The v4-to-v5 migration backup records 5,182 latest-check timestamps; the v5 snapshot has 5,183 because `CVE-2021-44228` was checked and fetched at 11:44:46 UTC on 5 December. At the Phase 4C baseline, all 4,341 EPSS payloads had valid numeric score and percentile values and a check row. Another 842 check rows had no score. The stored score dates spanned 3–4 December. `epss_checks` stores the latest check per CVE. The separate 3,914-EPSS / 22,331,392-byte historical observation cannot be mapped to a surviving file; its origin remains unresolved. No databases were merged.

Do not delete or overwrite `data/intelligence.sqlite3`. The Phase 4B v3-to-v4 and Phase 5A v4-to-v5 migrations are historical and must not be rerun; the actual v5-to-v6 migration completed during Phase 4C. For rollback, stop all writers, preserve and verify a fresh v6 backup, then restore the verified v5 pre-migration backup only if rolling back to v5-compatible application code. The current v6 code will automatically reapply the migration on connection. The Phase 4C report documents the backup paths, content re-seeding considerations and integrity checks. The application is intentionally not a public production service.

## Earlier completed work and current limitations

- Vulnerability search, NVD normalization, recent sync, resumable historical import, KEV, batched EPSS enrichment, source transparency, analytics, local library, and PDF exports are retained. Historical imports remain opt-in; no full backfill was run.
- React command palette searches genuine backend CVE records. Charts use API-derived records. No mock production telemetry or hardcoded archive totals were added.
- React/legacy feature parity is not exhaustively audited. Keep the legacy recovery path.
- Genuine AI integration code now exists, but live model inference, account-plan eligibility, hosted ingestion, cloud library, public deployment, full incident candidate-review UI, and automatic incident publication remain unverified or unimplemented.
- Live integration status is source-specific. The 5 December incident-adapter results are recorded in [DATA_SOURCES.md](DATA_SOURCES.md). This does not claim live NVD/FIRST verification.
- The npm/esbuild install-hook warning and earlier dependency audit are documented in [PHASE_3_REPORT.md](PHASE_3_REPORT.md); this phase did not reinstall packages or change npm script policy.

## Phase 5A implementation verification

The Phase 5A code was tested without opening or modifying the actual application database. The test migration used an isolated v4 database containing CVE, KEV, and EPSS rows; its migration backup and SQLite integrity checks passed.

| Check | Result |
|---|---|
| Python regression suite | **57 passed** (`python -m unittest discover -s tests -v`) |
| Focused AI backend suite | **13 passed**; includes provider response/error parsing, citation rejection, prompt-injection framing, cache invalidation, concurrency deduplication, quota fallback, missing credentials, published-only retrieval with timeline provenance, HTTP API and isolated v4-to-v5 migration |
| Frontend unit tests | **8 passed** (`npm test`, from `apps/web`) |
| TypeScript check | **Passed** (`npm run typecheck`, from `apps/web`) |
| Production build | **Passed**, with the pre-existing Zod annotation and large-chunk warnings |
| Fixture Playwright E2E | **6 passed**, including CVE and published-incident deterministic fallback/citation checks |
| Real-archive browser E2E | **Not run**; automated tests were restricted to isolated test data, and the actual archive was not opened or copied for this task |
| Live Cloudflare inference and account-plan verification | **Blocked**; credentials and confirmed Workers Free status were unavailable |
| Actual database migration / actual-app launch | **Not run**; last recorded app database state remains the Phase 4B v4 snapshot |

No live provider request, public deployment, security certification, or account-level neuron measurement is claimed. See [PHASE_5A_REPORT.md](PHASE_5A_REPORT.md) for all limitations and startup steps.

The database and application status in this Phase 5A table is historical. Phase 4C subsequently found the actual database at schema v5, migrated it to v6 after backup/rehearsal, seeded two reviewed investigations, synchronized news feeds, and started the actual local application for route checks. See [PHASE_4C_REPORT.md](PHASE_4C_REPORT.md). Live model inference remains blocked.

## Exact local commands

Build/start the primary React app (PowerShell, repository root):

```powershell
cd apps\web
npm ci
npm run build
cd ..\..
py -3 server.py --app --no-sync
```

Run Python tests:

```powershell
py -3 -m unittest discover -s tests -v
```

Run frontend validation from `apps\web`:

```powershell
npm run typecheck
npm test
npm run build
```

Recovery interface:

```powershell
py -3 server.py --legacy --no-sync
```

The six reviewed incidents are published. Operator review, correction and publication commands are in [the Phase 4B activation report](PHASE_4B_REPORT.md); Phase 4C adds the verified migration and news source record. Run `py -3 news_admin.py sources` to inspect the feed register and `py -3 news_admin.py sync` for one bounded metadata-only news pass. The separate incident discovery command is `py -3 incident_admin.py discover`; it creates private candidates and never publishes incidents.

AI is off unless explicitly enabled. Before testing the real provider, verify the Cloudflare account remains on Workers Free and paid billing is not enabled. Then set `TC_AI_ENABLED=1`, `TC_AI_FREE_PLAN_CONFIRMED=1`, `TC_AI_PROVIDER=cloudflare`, a supported `TC_AI_MODEL`, `CLOUDFLARE_ACCOUNT_ID`, and `CLOUDFLARE_API_TOKEN` in the server process environment. Build and start with `python server.py --no-sync`; this avoids unrelated synchronization. The confirmation variable is only an operator assertion, not an account billing check. See [AI architecture](AI_ARCHITECTURE.md), [AI security](AI_SECURITY.md), and [AI evaluation](AI_EVALUATION.md).

## Recommended next task

Continue source-reviewing the editorial research backlog, investigate CISA/CERT-In access only through officially supported channels, and monitor feed failure state. Any future hosted schedule needs a separately reviewed zero-cost architecture, durable storage, source-terms review, shared rate limits, secret management, observability and deployment verification. No cloud scheduler or public deployment is operational; do not expose this loopback server by changing its bind address.

A separate frontend follow-up (Premium UI Phase 2) can apply the Phase 1 `PageContainer`, `SectionHeading`, `EditorialCard`, `ArticleCard`, `VulnerabilityCard`, `SeverityBadge`, `SourceStatus`, `CategoryCard`, state components and motion presets to the remaining page layouts without changing data contracts. Home, News and the Explorer list view already use the shared cards; the case, incident, saved-article and methodology pages still use their existing page-specific layouts. Phase-specific visual verification and a Figma comparison remain outstanding because the Figma file could not be opened in this environment.
