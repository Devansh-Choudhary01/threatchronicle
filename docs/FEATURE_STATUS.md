# ThreatChronicle feature status

**Updated:** 5 December 2026  
**Scope:** Locally verified React application and Python/SQLite backend. This is not a public-production certification.

## Implemented and verified

| Feature | Status | Notes |
|---|---|---|
| Vulnerability overview and analytics | Working | API-derived local archive counts, trends, severity and coverage; charts include textual alternatives. |
| Vulnerability Explorer | Working | Backend search, filters, URL state, sorting, pagination, loading/error/empty states. |
| CVE investigation and PDF | Working | Source description, available CVSS/EPSS/KEV fields, references, save/share actions and deterministic PDF report. Missing scores remain unavailable. |
| Contextual AI research panel | Implemented; live inference blocked | Six fixed actions for CVE and published incident pages; citation validation, source-revision cache, usage budget, and visibly labeled deterministic fallback. Cloudflare credentials/free-plan eligibility were unavailable, so no genuine inference was run. |
| Command palette | Working | Ctrl+K/Cmd+K, real debounced API results, keyboard navigation and implemented-page destinations. |
| Data Transparency | Working | Source attempts, local coverage, import status, score coverage and storage metrics from API responses. |
| Cyberattack Chronicle archive | Active in the local application | Search, category/year filters, coverage, responsive case cards and published-only API reads. Six investigations are published. |
| Incident investigations | Six published and browser-verified | The original four cases plus the PHP Git server compromise and documented CVE-2024-4577 exploitation reporting; evidence-linked timelines, impact/response, lessons and source references. |
| Cybersecurity News archive | Working locally | 215 metadata-only RSS/Atom items stored from seven enabled providers; search, publisher/category filters, pagination, canonical deduplication, checkpoints, freshness and original-source links. News headlines do not establish an incident. |
| Incident save/share/PDF | Working | Browser-local save-for-later, shareable URLs, lazy browser PDF brief with deterministic/source-attributed labeling. |
| Incident administration | Working locally | Token-protected HTTP administration and OS-local queue inspection, review, dismissal, revision and publication CLI. |
| Candidate discovery | Four working adapters | CERT-In, MSRC, Microsoft Threat Intelligence and CERT-EU. CISA JSON and RSS both returned 403. |
| Legacy recovery route | Available | Start with `py -3 server.py --legacy --no-sync`; retain until parity review is complete. |
| Responsive shell and themes | Working | Primary navigation changes to the compact menu through 1280px; mobile/tablet navigation, themes, focus-visible styling, skip link and reduced-motion support. |

## Data and environment constraints

- The latest actual database is schema v6: 5,183 CVEs, 1,811 KEV entries, 4,341 valid EPSS scores, 5,183 latest-check timestamps, six published investigations, 123 unreviewed candidates and 215 news items. Its verified v5-to-v6 migration preserved every pre-existing table row and passed SQLite integrity and foreign-key checks.
- All 4,341 stored EPSS rows have numeric scores and percentiles in the [0, 1] range; 842 latest-check rows have no corresponding score. `epss_checks` stores one latest check timestamp per CVE, not a time series. A 5,182-to-5,183 check-row difference is explained by the later EPSS lookup of CVE-2021-44228 at 11:44 UTC on 5 December 2026.
- The database holds six published investigations and 123 unreviewed discovery leads; no draft/candidate is exposed in the public archive. [Phase 4C migration, content and source evidence](PHASE_4C_REPORT.md)
- Seven news providers succeeded in the bounded 5 December sync. CISA remains blocked after HTTP 403, CERT-In has no verified supported RSS/Atom feed, and Cisco Talos is disabled pending rights clarification. No numeric publisher rate limits were verified.
- Latest incident discovery: CERT-In and MSRC succeeded; CERT-EU and Microsoft Threat Intelligence succeeded with no changed-window entries; both CISA endpoints returned HTTP 403. Detailed per-provider retrieval and licensing records are in [DATA_SOURCES.md](DATA_SOURCES.md).
- The incident archive shows source coverage from its local published records only; it does not claim global incident completeness.
- Related CVEs may not exist in the local CVE database. The UI distinguishes the NVD reference from local indexing.
- The library uses browser storage only. It has no accounts, remote persistence or cross-device synchronization.
- No CVSS is assigned to an incident. AI inference is not enabled or verified in the current environment; deterministic summaries are explicitly labeled and never described as AI output.
- E2E checks use desktop, 1176px compact-navigation, and mobile viewport configurations; they are not physical-device, cross-browser, assistive-technology, or comprehensive accessibility certifications.

## Not implemented or not verified

- Public candidate review workflow or automatic incident publication.
- Hosted incident/news scheduling, exhaustive historical feed coverage and live CISA news retrieval remain unavailable.
- Live AI inference, account-level free-tier verification, hosted ingestion, cloud library synchronization or public production deployment.
- Complete React/legacy feature parity.
- Full global CVE history, unrestricted backfill or complete incident coverage.

No navigation exposes fake AI, threat-map, account, or other placeholder functionality. See [PHASE_4C_REPORT.md](PHASE_4C_REPORT.md), [PHASE_4A_REPORT.md](PHASE_4A_REPORT.md), [PHASE_3_REPORT.md](PHASE_3_REPORT.md), and [PRODUCTION_READINESS.md](PRODUCTION_READINESS.md) for evidence and outstanding release blockers.
