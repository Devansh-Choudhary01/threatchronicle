# Frontend integration matrix

All implemented requests use the same-origin API. Freshness comes from the recorded upstream success, retrieval time, or published case revision.

| Feature | Implemented endpoint or store | Required data and validation | Remaining work |
| --- | --- | --- | --- |
| Briefing and Explorer | `GET /api/overview`, `GET /api/categories`, `GET /api/cves` | Archive-wide severity, recent publication trend, annual indexed/CVSS/EPSS/KEV counts, distinct global catalog versus indexed KEV metrics, freshness and bounded records | P2. Category aggregate latency and finer historical aggregation |
| CVE detail | `GET /api/cves/{id}`, `GET /api/archive/cves/{id}`, `GET /api/incidents?cve={id}` | Archived details, optional existing NVD lookup on detail, reviewed published cases with citations, graph pivot for the direct claim | P2. Larger indexing strategy if the case archive makes reverse lookup costly |
| Investigations | `GET /api/incidents`, detail and coverage | Published cases, separate disclosure and occurrence fields, inclusive overlap bounds, preserved precision and cited relationships | P2. Additional cases require evidence review and publication |
| News | `GET /api/news`, `GET /api/news/coverage` | Metadata-only attribution, safe canonical links, inclusive publication bounds, separate retrieval times | P2. Shared relevance search beyond the existing paged source searches |
| Chronicle AI | `GET /api/ai/status`, `POST /api/ai/research`, `POST /api/ai/conversation`, browser-local history | Bounded evidence and turn context, validated citation IDs, explicit unavailable state, process throttling and persistent daily usage accounting | P1. Verify configured Cloudflare Free account, credential permissions, quota and real inference. Authenticated cross-device history requires a hosted identity and storage model. |
| Threat DNA | `GET /api/entities`, `GET /api/relationships` | Bounded typed entity search/pivot, indexed NVD product/vendor facets and cited published-case links, explicit relationship provenance | P2. Reverse reference index or other entity types require evidence and measured demand. No attribution or exploitation edges are inferred. |
| Time Machine | `GET /api/history`, `GET /api/history/milestones`, incident list and coverage | Inclusive UTC publication/modification ranges, precision-aware occurrence overlap, annual buckets, confirmed events with verified evidence | P2. Coverage continuity and completeness beyond observed archive extent |
| PDF Intelligence Studio | Archived CVE and published incident details, fixed-task research endpoint, browser PDF renderer | Up to six records, selected sections, per-record facts and charts, timestamped exports and validated AI analysis when available | P2. Shared templates/storage and verified live analysis |
| Saved Research | IndexedDB for CVEs, incidents, news and history | Existing browser snapshots and exports, unchanged store schema | P2. Named shared collections and account synchronization need identity, authorization, retention and deletion rules. |

The issue-by-issue evidence is in [the full-stack report](FULL_STACK_COMPLETION.md). See [API contracts](API_CONTRACTS.md) for request limits and provenance. Public hosting and distributed resource limits remain a deployment dependency.
