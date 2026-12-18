# ThreatChronicle Production Readiness Audit

## Public-access follow-up — 18 December 2026

The server now has a production mode for running behind an HTTPS tunnel or same-machine proxy; it still binds only to loopback. Production mode answers only `TC_PUBLIC_HOSTS`, counts rate limits per visitor (from `TC_TRUSTED_PROXY_HEADER`, trusted only from a loopback peer) under whole-server ceilings, accepts AI posts only from the `https://` public origin, sends HSTS, removes `/api/sync` and `/api/admin/*`, and leaves syncs to a `sync.py due` timer. CI (tests, build, `npm audit`, gitleaks) and Dependabot files were added. See [DEPLOYMENT.md](DEPLOYMENT.md).

**Verified:** 120 Python tests on Python 3.14 (8 new in `tests/test_public_access.py`), 28 frontend unit tests, and the production build. **Not verified:** any real host, domain, tunnel, Cloudflare rule, systemd unit or CI run; nothing has been deployed or pushed. Readiness remains **not ready for public production** until a host is chosen and the deployment check in DEPLOYMENT.md passes.

## Phase 4C follow-up — 5 December 2026

The actual local database is now schema v6 at `data\intelligence.sqlite3`. The v5-to-v6 migration was backed up and verified, rehearsed on an isolated copy, then applied through the existing migration mechanism with provider synchronization disabled. All pre-existing table counts and row digests match the verified v5 backup; post-migration SQLite integrity checks passed. The two reviewed PHP investigations were published, leaving six published cases and 123 unreviewed candidates. A bounded one-shot news run stored 215 metadata-only headlines from seven enabled providers; five MSRC entries were deduplicated. Actual-app home/news/incident routes returned successfully. See [Phase 4C results](PHASE_4C_REPORT.md) for exact evidence and rollback instructions.

CISA news retrieval remains blocked by HTTP 403; CERT-In has no verified supported RSS/Atom feed; Cisco Talos is disabled pending rights clarification. No hosted schedule or public deployment is operational. E2E screenshots and browser checks use an isolated copy of the actual populated database; they do not write test records to the production-intended file.

## Phase 5A AI status — 5 December 2026

The optional evidence-grounded research code uses a server-side Cloudflare Workers AI adapter, published-record evidence retrieval, citation validation, source-revision caching, local request accounting and deterministic fallbacks. AI remains disabled by default. No Cloudflare credentials or verified free-plan status were available, so live inference, account permissions, model quality and account-level Neuron usage remain untested. No paid billing was enabled.

The AI cache/usage tables were schema v5; Phase 4C subsequently upgraded the actual local database from v5 to v6. AI-specific controls include fixed task identifiers, published-only incident context, untrusted-source framing, no model tools, a model allowlist, output/citation validation, safe text rendering, local request budgets, timeouts and deterministic fallback. These controls do not establish semantic factual accuracy or account billing state. See [AI architecture](AI_ARCHITECTURE.md), [AI security](AI_SECURITY.md), [AI evaluation](AI_EVALUATION.md), and [Phase 5A results](PHASE_5A_REPORT.md).

**Readiness remains: not ready for public production.** The server is loopback-only, rate limits are process-local, hosted scheduling/storage and public deployment are absent, and genuine inference is unverified. Keep the optional provider disabled until an operator independently verifies Cloudflare Workers Free eligibility and billing settings. Do not expose the development server by changing its bind address.

## Phase 4B local release assessment

The local migration and archive activation completed on 4 December 2026. On 5 December the actual schema-v4 database and both v3 backups were rechecked: 5,183 CVEs, 1,811 KEV entries, 4,341 valid EPSS scores, four published investigations, 123 private candidates, matching ordered digests and passing SQLite integrity checks. The actual local application rendered the four cases and produced a PDF; isolated regression and browser suites passed. CERT-In/MSRC succeeded, CERT-EU/Microsoft Threat Intelligence were reachable with no changed entries, and both CISA endpoints again returned 403. Limit administrative access to trusted OS accounts with database write permission. Public hosting, distributed scheduling, shared limits and deployment verification remain open. The earlier assessments below are historical. [Phase 4B verification](PHASE_4B_REPORT.md)

**Audit date:** 4 December 2026  
**Phase 2D follow-up:** 4 December 2026

**Conclusion:** **Not ready for public production deployment.** Phase 2D resolved several actionable local security and migration gaps, but the application remains intentionally loopback-only and lacks hosted operations.

## Scope and method

The initial audit was a read-only review of the README, roadmap, handover and Phase 2 reports; Python server, ingestion/database code and migration; legacy and React frontend paths; frontend package scripts; and test isolation. Searches covered runtime host configuration, dashboard metrics, AI labels/providers, visible synchronization controls, test fixtures, common credential patterns, and deployment workflow/container files.

The Phase 2D follow-up implemented and tested migration backup enforcement, legacy sync-control removal, runtime environment guards, and additional security regressions. Phase 3 made React the primary local UI while retaining the legacy recovery route. At the end of Phase 4A, the local archive database was schema v3 with no incident tables; Phase 4B subsequently applied schema v4 and activated the reviewed catalog after backup and rehearsal. The 5 December follow-up rechecked the actual database and preserved v3 backups. No public deployment occurred. The credential search remains a limited source-file pattern scan, not a scan of ignored files, Git history, or a full secret-scanning product.

## Current architecture and evidence

- Python standard-library HTTP server, SQLite persistence, and NVD/CISA/FIRST integrations. The application stores local CVE, KEV, and EPSS data; the roadmap describes cloud execution as future work. See [server.py](../server.py), [intelligence.py](../intelligence.py), and [ROADMAP.md](ROADMAP.md).
- The server intentionally binds to loopback. Routine synchronization is a background thread in the local server process; the README explicitly says this is not a public launch and not to expose the Python server to the internet. See [server.py](../server.py#L151) and [README.md](../README.md#L38).
- The React/Vite interface is the default local path; the legacy static interface remains available with `--legacy`. The Vite localhost proxy and bind are development settings, while production-built assets use relative `/api` requests. See [server.py](../server.py), [vite.config.ts](../apps/web/vite.config.ts), and [api.ts](../apps/web/src/services/api.ts).
- SQLite schema migration is transactional, and `connect()` invokes it automatically when the database version is behind. For existing databases, the migration now requires a SQLite Backup API copy verified against schema version, table counts, `quick_check`, and `integrity_check` before DDL. Result sidecars record migration state. See [intelligence.py](../intelligence.py#L27).

## Open findings

### P0 — Release blocker: no public production deployment

**Affected:** [server.py](../server.py#L92), [server.py](../server.py#L168), [README.md](../README.md#L64), [vite.config.ts](../apps/web/vite.config.ts#L5).

**Evidence:** The HTTP listener binds to `127.0.0.1`; API access also requires a loopback client and a localhost/loopback Host value. The local scheduler runs in that server process and sleeps for two hours between syncs. The README calls this milestone a non-public launch and states that sync stops when the laptop is off. No deployment workflow, container, or hosted-ingestion configuration was found. Vite's loopback configuration is development-only; it is not evidence of a production URL.

**Impact:** Remote users cannot access this application independently of the developer's machine. Simply changing the bind address would not create a safe public service; the loopback request checks, local scheduler, SQLite persistence, and operational model would also need a deliberate deployment design.

**Remediation:** Design and verify a zero-cost-compatible public architecture before launch: HTTPS, durable storage, external scheduled ingestion, environment-based secret handling, public-read controls, administrative authorization, shared rate limits, logging/monitoring, and quota safeguards. Verify the selected service's current free limits and keep a documented fallback. Do not activate a paid or metered service.

### P2 — Medium: request limits and access controls are process-local

**Affected:** [server.py](../server.py#L21), [server.py](../server.py#L62), [server.py](../server.py#L92).

**Evidence:** Rate-limit counters are in-memory deques on the handler class, and request access is restricted to loopback. Administrative sync uses one environment-provided bearer token. These controls are suited to the current single-process local server, not a horizontally scaled public service.

**Impact:** Counters would not be shared across processes or instances, and the current loopback gate intentionally rejects remote users. A public deployment cannot rely on these controls as its only ingress protection or abuse defense.

**Remediation:** Preserve the local safeguards. For any public design, use ingress-level/shared rate limiting, secure administrative identity and secret rotation, audit events, and a scheduled operator workflow rather than exposing an unrestricted public sync endpoint.

### P2 — Medium: no repository CI/CD or automated dependency-security workflow found

**Affected:** Repository configuration; [apps/web/package.json](../apps/web/package.json).

**Evidence:** No `.github/workflows`, Dockerfile, or Compose deployment file was found in the repository search. The frontend defines build, type-check, unit-test, E2E, and preview scripts, but no lint or dependency-audit script. This audit did not run an npm or Python dependency vulnerability scan.

**Impact:** Regression checks and dependency security checks are not shown to run automatically before changes or deployment. This is a readiness gap, not evidence that a dependency is vulnerable.

**Remediation:** Add a free CI workflow that runs the existing Python, TypeScript, unit, browser, and build checks; add dependency security checks and publish clear pass/fail results. Keep deployment credentials out of CI logs and workflows unless a verified deployment is explicitly authorized.

## Findings resolved in Phase 2D

### P1 — High: existing-database migration had no enforced backup preflight — **Resolved**

**Affected:** [intelligence.py](../intelligence.py).

**Evidence:** Existing-database migrations now create a SQLite Backup API copy, verify schema version and all table counts plus both SQLite integrity checks, and abort on backup or verification failure. Migration sidecars record prepared/completed/failed status. Tests inject backup-copy, verification, and migration failures on isolated databases and confirm unchanged v2 records plus a successful retry.

**Residual limitation:** This verifies application behavior on temporary databases. The production database was already schema v3, so Phase 2D did not rerun or rehearse a migration against production. The Phase 2C report documents the separately rehearsed production migration rollback procedure.

### P2 — Medium: legacy public “Sync sources” control — **Resolved**

**Affected:** [web/index.html](../web/index.html), [web/app.js](../web/app.js), [server.py](../server.py).

**Evidence:** The button and handler were removed; a regression test confirms the public page and script contain no sync control or API call. HTTP requests without valid bearer authorization return 401 before the synchronization function is invoked. A startup smoke test also confirmed an unauthenticated request is rejected.

### P3 — Low: AI output schema allowed an unimplemented AI variant — **Resolved**

**Affected:** [ai.ts](../apps/web/src/services/ai.ts), [evidence.test.ts](../apps/web/src/lib/evidence.test.ts).

**Evidence:** The schema now accepts only `source-excerpt`; the unit test rejects `ai-generated`. No model inference was added or claimed.

## Areas with positive evidence / no violation confirmed

- **Metrics:** React overview cards and trend charts consume the API response; backend overview statistics and coverage are queried from SQLite. No hardcoded production dashboard counts were found in the inspected paths. See [Home.tsx](../apps/web/src/pages/Home.tsx#L15) and [intelligence.py](../intelligence.py#L388).
- **Test data:** Synthetic CVE identifiers are explicitly marked test-only. Unit tests use temporary databases, and browser tests build fixture records in a temporary database; the real-archive browser test copies the archive into a temporary database. No fixture-to-production path was found in the inspected tests. See [test_intelligence.py](../tests/test_intelligence.py#L1) and [browser_server.py](../tests/browser_server.py#L19).
- **AI disclosure (historical audit point):** At that time, the README stated AI was not implemented and PDF content was disclosed as deterministic source excerpts. Phase 5A has since added an optional AI research panel; live inference remains unverified and is explicitly disclosed in the current README and Phase 5A documents.
- **Sources and missing data:** The ingestion engine points to NVD, CISA, and FIRST endpoints, and UI code displays unavailable values rather than inventing CVSS/EPSS scores. The project documentation warns that local coverage is incomplete.
- **Database writes:** CVE records use idempotent upserts; KEV replacement is performed inside a SQLite transaction after feed validation. The schema migration itself is transactional. These protections do not remove the need for verified backups.
- **Runtime separation:** Tests require an explicit temporary database path; production storage paths must be explicit, absolute, and outside the repository and temporary directories. The current Python server rejects production mode. This does not constitute a public deployment.
- **Secrets and local URLs:** The limited credential-pattern scan found no matches in searchable repository files. `.env.example` contains blank variable assignments, and `.gitignore` excludes environment and common credential files. No production URL/configuration was found to assess; loopback URLs occur in local run instructions and Vite development configuration. This is not a Git-history or ignored-file secret audit.
- **Project claims:** The README and roadmap identify public hosting, cloud scheduling, AI, and full historical coverage as incomplete. No claim that these capabilities are already deployed was found in those documents.

## Phase 2D verification results

[PHASE_2D_REPORT.md](PHASE_2D_REPORT.md) records the Phase 2D test evidence at that time: 28 Python tests, 5 frontend unit tests, 5 fixture E2E tests, and 4 real-archive E2E tests passed; TypeScript checking and the production build passed with existing non-fatal warnings. An isolated test/offline server returned HTTP 200 for the SPA and overview endpoint and HTTP 401 for unauthenticated sync. The production database was checked read-only before and after; its then-current schema v3 counts (5,135 / 1,811 / 1) and file sizes matched. The test suites did not verify a public deployment, live upstream availability, a comprehensive security audit, or current dependency vulnerability status.

## Phase 3 frontend follow-up — 4 December 2026

Phase 3 changed the local React presentation, not the backend trust boundary or deployment model. The default local UI is React; the legacy UI remains available with `--legacy`. The Python service remains loopback-only, administrative synchronization remains protected, and no credentials or synchronization controls were added to frontend code. Phase 3 is not a public launch or a comprehensive security audit.

The React UI now uses Motion, ECharts, cmdk, Radix Dialog/Slot, clsx, tailwind-merge, and class-variance-authority. ECharts data comes from `/api/overview`; command search comes from `/api/cves`, is debounced, only enabled for an open palette with a two-character query, and uses abortable TanStack Query fetches. Browser tests verified that the real Log4Shell result navigates to its case page, a severity bar opens the working Explorer filter, and PDF export remains functional. No production database write or live provider sync occurred.

**Phase 3 verification at that time:** 28 Python tests, 6 frontend unit tests, 5 fixture E2E tests, and 5 real-archive E2E tests passed; TypeScript checking and the production build passed. E2E tests used isolated fixtures or a temporary copy of the real archive. A final read-only database check then returned schema v3, 5,135 CVEs, 1,811 KEV entries, 1 EPSS score, `quick_check=ok`, and `integrity_check=ok`, matching that phase's baseline. No live NVD, CISA, or FIRST call was claimed.

Vite's actual build still warns about the 592.38 kB entry and 1,299.81 kB lazy PDF chunk; neither warning is hidden by a raised threshold. The ECharts runtime was split into two async chunks (365.76 kB and 175.92 kB). Two non-fatal Rollup warnings concern pure annotations in Zod. See [PHASE_3_REPORT.md](PHASE_3_REPORT.md) for measurements and test details, [DESIGN_SYSTEM.md](DESIGN_SYSTEM.md) for visual/accessibility rules, and [FEATURE_STATUS.md](FEATURE_STATUS.md) for capability scope. Genuine-archive browser screenshots are under [screenshots/phase-3](screenshots/phase-3/).

**Residual findings remain:** no public hosting or HTTPS, durable cloud storage, hosted ingestion, shared rate limiting, CI/CD, automated dependency security, or production monitoring. Current dependency installation reported zero vulnerabilities in the earlier manual install; no fresh audit was run in Phase 3. The `esbuild@0.28.2` install hook was inspected but not approved or re-executed; npm script policy was not modified. The browser test server can log a benign `ConnectionAbortedError` when Playwright cancels a static asset request; the affected tests passed.

## Phase 4A incident archive follow-up — 4 December 2026

The local application now includes the Cyberattack Chronicle archive, four curated evidence-linked case files, published-only public API routes, and token-protected admin draft/publish/seed/discovery operations. Schema v4 migration and catalog seed were exercised on isolated database copies. A bounded CISA advisory index provider records unreviewed candidates only and does not publish incidents.

**Historical Phase 4A baseline:** schema v3, 5,183 CVEs, 1,811 KEV entries and 4,341 EPSS rows. Phase 4B subsequently reconciled this snapshot and verified the actual v4 migration.

**Verification:** 38 Python tests passed; 8 frontend unit tests passed; TypeScript check and production build passed; fixture E2E passed (5) and real-archive E2E passed (7). The migration rehearsal preserved an existing CVE and verified its backup on an isolated database. Live CISA advisory-index access returned HTTP 403, so provider live availability is unverified. The supplied FBI press-release and original Progress MOVEit notice were inaccessible; alternate official evidence is documented.

**Remaining release blockers:** the current server is still loopback-only; no public hosting, durable cloud database, hosted ingestion, shared rate limiting, CI/CD, production monitoring, or comprehensive security certification is available. The incident candidate-review UI is absent; advisory discovery does not establish an incident and must not auto-publish. Review [PHASE_4A_REPORT.md](PHASE_4A_REPORT.md), [INCIDENT_DATA_MODEL.md](INCIDENT_DATA_MODEL.md), [EDITORIAL_VERIFICATION.md](EDITORIAL_VERIFICATION.md), and [API_CONTRACTS.md](API_CONTRACTS.md) for implementation and limitations.

## Recommended next task

Implement a zero-cost-compatible CI and deployment foundation as a separately reviewed phase. Before public deployment, provide HTTPS, hosted scheduled ingestion, durable storage, secret rotation, shared ingress controls, automated dependency checks, and explicit security/accessibility/live-source/public-deployment verification. Do not make the current development server public or start a full historical backfill as part of that work.
