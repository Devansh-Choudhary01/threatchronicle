# Full-stack integration milestone

## Implementation checklist

- [x] A. Inspect the existing implementation, archived performance and integration backlog.
- [x] B. Implement bounded, cited conversation and inspect inference prerequisites.
- [x] C. Connect archived relationships, historical ranges and confirmed milestones.
- [x] D. Assemble multi-record dossiers from archived evidence.
- [x] E. Reconcile analytics and search semantics and measure query plans.
- [x] F. Refine the affected layouts and artwork.
- [x] G. Record final isolated verification.
- [x] H. Update API contracts, engineering guidance and handover.

## Delivered contracts

| Surface | Implemented behavior |
| --- | --- |
| Chronicle AI | `POST /api/ai/conversation` uses a public archive record, one question, and up to three recent turns. Existing fixed-task research stays separate. Free-plan gating, process throttling, daily usage reservation, a total provider deadline, redirect blocking, and evidence ID validation protect requests. Browser history keeps up to eight turns per record and eight records, and can be cleared. The server stores usage metadata and keeps private prompts and answers out of its cache and logs. |
| Threat DNA | `GET /api/entities` searches archived CVE IDs, published case titles and indexed vendor/product names. `GET /api/relationships` supports paged pivots by edge type. Published case links cite the actual claim evidence. Product and vendor edges cite the NVD record that contains the indexed configuration. NVD reference links preserve their original URL and the source record that listed it. |
| Time Machine | `GET /api/history` provides inclusive UTC publication or modification date bounds, annual scores/counts in the selected range, a bounded page, and archive date extent. `GET /api/history/milestones` returns confirmed published-case events backed by verified source records. The incident listing adds inclusive precision-aware occurrence overlap and the reviewed reverse CVE filter. |
| PDF Intelligence Studio | The browser combines up to six archived CVEs or published investigations, configures sections and preserves native CVSS/EPSS scales and original URLs. A deterministic dossier exports independently of inference. When requested and configured, validated model responses are attached as separately labeled per-record sections. |
| Explorer and news | CVE year filtering ends on 31 December. Category counts stream existing facets once and retain the original matching predicates. News supports inclusive publisher publication dates alongside existing attribution, publisher filtering and paging. |
| Saved Research and publication | Existing local bookmarks and editorial publication boundaries remain in force. The new work did not publish any candidate, add archived content or refresh a blocked provider. |

See [the API contracts](API_CONTRACTS.md) and [the integration matrix](FRONTEND_BACKEND_INTEGRATION.md).

## Inference and deployment

The configured adapter targets the fixed Cloudflare Workers AI REST host and defaults to the allowlisted Gemma model. Windows process, user and machine environments contained none of the enable flag, account ID, API token or free-plan confirmation. I made no live inference request. Provider tests supplied controlled responses to exercise citation membership, prompting and usage accounting. Actual provider access, output quality and account quota remain unverified. Cloudflare documents a Workers Free allocation of 10,000 Neurons per day. The application’s request budget is a separate local control. The deterministic source-summary endpoint remains the cost-free path. [Cloudflare Workers AI pricing](https://developers.cloudflare.com/workers-ai/platform/pricing/)

The owner’s browser stores conversation history locally. A sent question, recent turns and selected public evidence are transmitted to the configured provider. A browser abort stops waiting and cannot guarantee cancellation of work already dispatched upstream. Shared conversations, account synchronization and hosted usage enforcement require authenticated storage, an account-level boundary and a retention policy.

Citation validation checks identifiers against the supplied evidence registry. It does not independently establish that every generated statement is entailed by the cited source.

## Database and measured performance

All SQL measurements used an isolated schema-v6 SQLite backup copy. The copy was made through the SQLite Backup API from a read-only connection. The milestone required no schema change or new index, so no production migration or migration backup was performed. The scheduled synchronization task and production archive were not changed.

| Query | Median of three local samples after the change |
| --- | ---: |
| Archive overview | 299.3 ms |
| Compact vulnerability page | 124.8 ms |
| 2025 publication page and annual buckets | 217.6 ms |
| 2025 modification page and annual buckets | 65.3 ms |
| MOVEit claim-linked graph edges | 16.3 ms |
| Vendor-prefix entity search | 22.8 ms |
| Archive category aggregation | 4,018.4 ms |

The earlier category aggregate median was 15,082.6 ms. All category totals from the new calculation matched the SQL filter predicates on the same snapshot. EXPLAIN showed use of the publication, modification, vendor and published-case indexes. Publication ordering by CVE ID within equal timestamps still uses a temporary sort. The reverse lookup uses the published-case and case/CVE indexes. No dependency change was needed.

In sampled local Chromium runs the shared browser chunk transferred 610,831 bytes in 13–27 ms. The 1,295,007-byte PDF renderer was absent on initial Home and Studio loads and transferred in 11–2,523 ms after export. The spread reflects local test-run conditions. These are resource timings, not deployment or user-device benchmarks. Vite still flags both chunks. The existing Zod annotation warnings remain.

## PDF verification

A copied-archive Playwright test assembled a Log4j CVE and the published MOVEit investigation in one dossier. It checked the PDF signature, multiple page objects, both chapter titles and an exact UTC generation timestamp decoded from the PDF text streams, and link annotations containing NVD and CISA URLs. It also verified that a near-100% EPSS value was not labeled 100%. Explicit report pagination fixed a renderer error encountered on the longer dossier. Single-record CVE and incident exports were also exercised. The browser model integration only adds an analysis section after the existing endpoint returns validated AI-generated output. Live model addenda remain unverified.

## Targeted visual refinements

Shared type, navigation, and themes were retained. Research introductions use type and rules, freeing space previously occupied by repeated masthead artwork. Investigation cover families use three new original SVGs. News moves feed coverage behind the editorial list, Explorer collapses its overview on narrow screens, Time Machine leads with the timeline, and Threat DNA uses a larger graph and separate relationship evidence. The mobile severity chart uses a narrower grid and collision suppression on its numeric ticks. Changes were reviewed against previously captured local screenshots. [Asset provenance](GRAPHICAL_ASSET_PROVENANCE.md)

The captures use a 1440 × 1000 dark viewport and a 390 × 844 light viewport. Only changed screens were recaptured.

| Surface | Desktop | Mobile |
| --- | --- | --- |
| Vulnerability Explorer | [Desktop](screenshots/full-stack/explorer-1440-dark.png) | [Mobile](screenshots/full-stack/explorer-390-light.png) · [Severity chart](screenshots/full-stack/explorer-severity-390-light.png) |
| Vulnerability detail | [Desktop](screenshots/full-stack/vulnerability-1440-dark.png) | [Mobile](screenshots/full-stack/vulnerability-390-light.png) |
| Investigation archive | [Desktop](screenshots/full-stack/investigations-1440-dark.png) | [Mobile](screenshots/full-stack/investigations-390-light.png) |
| Investigation detail | [Desktop](screenshots/full-stack/investigation-1440-dark.png) | [Mobile](screenshots/full-stack/investigation-390-light.png) |
| News | [Desktop](screenshots/full-stack/news-1440-dark.png) | [Mobile](screenshots/full-stack/news-390-light.png) |
| Chronicle AI | [Desktop](screenshots/full-stack/chronicle-ai-1440-dark.png) | [Mobile](screenshots/full-stack/chronicle-ai-390-light.png) |
| Threat DNA | [Desktop](screenshots/full-stack/threat-dna-1440-dark.png) | [Mobile](screenshots/full-stack/threat-dna-390-light.png) |
| Time Machine | [Desktop](screenshots/full-stack/time-machine-1440-dark.png) | [Mobile](screenshots/full-stack/time-machine-390-light.png) |
| PDF Intelligence Studio | [Desktop](screenshots/full-stack/studio-1440-dark.png) | [Mobile](screenshots/full-stack/studio-390-light.png) |
| Saved Research | [Desktop](screenshots/full-stack/saved-research-1440-dark.png) | [Mobile](screenshots/full-stack/saved-research-390-light.png) |

## Verification results

| Check | Result |
| --- | --- |
| Python regression suite | 87 passed on isolated databases |
| Frontend type check and production build | Passed, including the final build |
| Frontend unit suite | 16 passed |
| Chromium fixture suite | 10 passed |
| Chromium copied-archive suite | 12 passed. The final focused dossier and archive-contract test passed again after the UTC timestamp and EPSS refinements. |
| Responsive matrix | 14 routes in dark and light at 320, 390, 768, 1024, 1280 and 1440px. Verified 21 updated PNG files. |
| Live inference, fresh provider ingestion and hosted deployment | Outside successful verification. The copied archive ran with synchronization and live inference disabled. |
