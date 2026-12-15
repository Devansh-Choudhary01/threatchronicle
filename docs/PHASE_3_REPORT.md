# Phase 3 — Frontend enhancement report

**Updated:** 4 December 2026  
**Status:** React frontend enhancements implemented and verified locally; no public deployment.

## Outcome

The existing React/Vite application now has a custom editorial design system and uses Motion, ECharts, cmdk, Radix Dialog/Slot, clsx, tailwind-merge, and class-variance-authority in working UI components. Existing data, Explorer, case files, source transparency, browser-local library, and PDF workflows remain intact. React remains the primary local interface; the legacy UI remains available with `--legacy`.

No backend migration, production database write, live provider synchronization, unrestricted historical import, paid service, or fabricated production data was introduced.

## Implementation

- **Motion:** route and palette transitions, responsive navigation, loading state, expandable evidence, and reading progress. Reduced-motion preferences disable or shorten effects.
- **ECharts:** publication trends, severity distribution, and annual local coverage use validated API data. Charts have textual descriptions; annual coverage also has an exact-count table. Clicking a severity bar opens the matching Explorer filter. ECharts and zrender are separate asynchronously loaded build chunks.
- **cmdk and Radix:** Ctrl+K / Cmd+K command palette, accessible dialog and named input, real archive search, implemented-page navigation, and close behavior. Search is debounced by 220ms, requires an open palette and at least two trimmed characters, sends a maximum of seven results (the API accepts up to 100), and passes TanStack Query's abort signal into `fetch`. The global cache policy deduplicates and caches requests.
- **Component utilities:** `cn` composes clsx and tailwind-merge; button variants use CVA and Radix Slot. Tailwind CSS v4 supplies selective utilities; the custom CSS remains responsible for theme tokens, editorial layout, and specialized components.
- **Charts and mobile:** annual chart data is ordered chronologically, trend labels are compact, and the mobile navigation no longer forces desktop display styles over the responsive CSS.
- **Regression coverage:** E2E checks now verify live archive search for `CVE-2021-44228`, request count after palette close/navigation, ECharts rendering and severity-bar navigation, mobile width, PDF exports, and screenshot readiness.

### Dependency use and installation-script review

| Package | Version | License | Actual use |
|---|---:|---|---|
| `motion` | 15.0.0 | MIT | Route, dialog, loading, disclosure, navigation, and reading-progress motion |
| `echarts` | 6.1.0 | Apache-2.0 | API-backed charts |
| `cmdk` | 1.1.1 | MIT | Search command list and keyboard navigation |
| `@radix-ui/react-dialog` | 1.3.1 | MIT | Accessible palette dialog |
| `@radix-ui/react-slot` | Installed | MIT | Button composition |
| `clsx` | 2.1.1 | MIT | Conditional class composition |
| `tailwind-merge` | 3.7.3 | MIT | Utility conflict resolution |
| `class-variance-authority` | 0.7.1 | Apache-2.0 | Typed button variants |
| Tailwind CSS | 4.x | MIT | Selective utility styling and Vite integration |

The requested libraries are integrated; none of those additions is a stack-only dependency. No package was reinstalled for this continuation. The earlier manual installation was reported as zero known vulnerabilities; a fresh dependency audit was not run here.

The npm warning concerned `esbuild@0.28.2`'s upstream `postinstall: node install.js`. Inspection showed the script selects the current platform's optional binary and checks its version; its fallback installs/downloads the corresponding package from the npm registry and verifies the binary SHA-256 against the package metadata. `npm config get ignore-scripts` returned `false`. No script approval, blanket allow-list, or security-policy change was made; the hook was inspected, not manually re-executed.

### Files created and modified for Phase 3

Created:

- `apps/web/src/components/CommandPalette.tsx`
- `apps/web/src/components/AnalyticsCharts.tsx`
- `apps/web/src/lib/utils.ts`
- `docs/DESIGN_SYSTEM.md`
- `docs/FEATURE_STATUS.md`
- `docs/PHASE_3_REPORT.md`
- `docs/screenshots/phase-3/` verification images

Updated across the Phase 3 work:

- `apps/web/package.json`, `apps/web/package-lock.json`, `apps/web/vite.config.ts`, `apps/web/index.html`
- `apps/web/src/main.tsx`, `apps/web/src/styles/site.css`, `apps/web/src/services/api.ts`
- `apps/web/src/components/ui.tsx`, `Trend.tsx`, `SeverityDistribution.tsx`, `AnnualCoverageChart.tsx`
- `apps/web/src/pages/Home.tsx`, `Sources.tsx`, `Case.tsx`
- `apps/web/src/lib/utils.test.ts`
- `apps/web/e2e/archive.spec.ts`, `apps/web/e2e/fixture.spec.ts`
- `README.md`, `docs/DEVELOPMENT_HANDOVER.md`, `docs/PRODUCTION_READINESS.md`

## Bundle measurements

Sizes are the actual Vite production output from `apps/web` (`npm run build`), raw and gzip:

| Asset | Previous measurement | Current measurement |
|---|---:|---:|
| Entry JavaScript | 592.44 kB / 192.00 kB gzip | 592.38 kB / 191.97 kB gzip |
| ECharts runtime | 545.72 kB / 186.05 kB gzip in one chunk | `echarts-core` 365.76 kB / 126.10 kB gzip; `echarts-renderer` 175.92 kB / 58.55 kB gzip; chart adapter 5.89 kB / 2.35 kB gzip |
| PDF brief | 1,299.81 kB / 477.32 kB gzip | 1,299.81 kB / 477.32 kB gzip |
| Main CSS | — | 38.34 kB / 8.87 kB gzip |

PDF generation is dynamically imported and the real-archive browser test confirms the PDF chunk is not requested on the homepage. ECharts remains route/component-lazy and is split by runtime; its output chunks are each below Vite's 500 kB warning threshold. The entry and PDF chunks still produce the Vite large-chunk warning; the warning threshold was not raised. Zod also produces two non-fatal Rollup pure-annotation warnings.

The entry chunk remains relatively large at 592.38 kB raw. No claim is made that this is an optimal performance budget; further work should evaluate splitting global dependencies without adding requests that hurt first interaction.

## Database and data-source verification

The production database was only opened read-only for a final check. No Phase 3 test or UI operation wrote to it. Tests used isolated fixture databases or a temporary copy of the real archive.

| Measurement | Before Phase 3 baseline | After verification |
|---|---:|---:|
| SQLite schema (`user_version`) | 3 | 3 |
| CVE records | 5,135 | 5,135 |
| KEV records | 1,811 | 1,811 |
| EPSS scores | 1 | 1 |
| Main database size | 21,229,568 bytes | 21,229,568 bytes |
| WAL / SHM sidecars | 0 / 32,768 bytes | 0 / 32,768 bytes |
| `quick_check` / `integrity_check` | `ok` / `ok` | `ok` / `ok` |

The before values are the recorded Phase 2D read-only baseline; after values were read-only queried after the Phase 3 browser and regression tests. The UI continues to disclose that EPSS coverage is sparse and archive coverage is local, incomplete, and not a global total.

## Actual verification results

| Check | Result |
|---|---|
| `python -m unittest discover -s tests -v` | **28 passed**. Uses isolated test storage; covers authorization and data-integrity safeguards. |
| `npm run typecheck` from `apps/web` | **Passed**. |
| `npm test` from `apps/web` | **6 passed**. |
| `npm run build` from `apps/web` | **Passed**. Non-fatal Zod annotation and large entry/PDF chunk warnings remain. |
| Fixture E2E (`npm run test:e2e`) | **5 passed** against the test server's isolated synthetic fixture database. |
| Real-archive E2E (`$env:TC_ARCHIVE_TEST='1'; npm run test:e2e`) | **5 passed**, including interactive chart filtering, actual CVE search, mobile checks, and all three PDF formats. The harness uses a temporary archive copy. |
| Production SQLite check | **Passed read-only**; schema, counts, file size, `quick_check`, and `integrity_check` match the recorded baseline. |
| Live NVD/CISA/FIRST synchronization | **Not run in Phase 3**. No live-provider verification is claimed. |
| Public deployment or cloud validation | **Not run**. |

During successful E2E runs the local static server logged `ConnectionAbortedError` when the browser canceled in-flight static asset requests during navigation. The browser tests themselves passed; this remains test-server log noise, not evidence of a provider or database failure.

## Screenshots

The Playwright archive server copied the local real archive to an isolated temporary database. These screenshots use genuine archive records and are stored under [`docs/screenshots/phase-3/`](screenshots/phase-3/):

- [Desktop homepage, light theme](screenshots/phase-3/homepage-light.png)
- [Vulnerability Explorer](screenshots/phase-3/vulnerability-explorer.png)
- [Log4Shell investigation](screenshots/phase-3/log4shell-investigation.png)
- [Command palette with real CVE result](screenshots/phase-3/command-palette.png)
- [Annual coverage analytics](screenshots/phase-3/analytics.png)
- [Data Transparency](screenshots/phase-3/data-transparency.png)
- [PDF configuration](screenshots/phase-3/pdf-configuration.png)
- [Mobile homepage](screenshots/phase-3/mobile-homepage.png)

## Remaining limitations and next work

- The local archive is incomplete; the current database has only one EPSS score. Missing scores remain unavailable.
- A complete feature-by-feature parity audit against the legacy UI has not been completed. The legacy recovery path remains documented and available.
- The library is browser-local, and synchronization, AI inference, incident history, threat maps, full historical backfill, and public deployment are not implemented.
- The Python service remains loopback-only; process-local rate limiting is not appropriate for distributed hosting. CI/CD, dependency-security automation, hosted ingestion, durable cloud storage, and production monitoring remain blockers.
- The primary entry and PDF chunks remain above Vite's warning threshold, and the Zod annotation warnings remain visible.

Recommended next task: design and implement the separately reviewed zero-cost CI/deployment foundation identified by the production-readiness report. Do not expose the current development server or start a full historical backfill as part of that work.

## Local commands

From the repository root in PowerShell:

```powershell
cd apps\web
npm ci
npm run typecheck
npm test
npm run build
npm run test:e2e
$env:TC_ARCHIVE_TEST = '1'
npm run test:e2e
```

The archive E2E command uses the temporary archive-copy harness; it does not write to the production database. For the normal local application, see the React startup instructions in [README.md](../README.md).
