# Incident API contracts

All routes are served by the existing same-origin Python HTTP API. JSON errors use the existing `{"error":"..."}` shape. Public endpoints return published cases only. Queries are parameterized; invalid filters or identifiers return 400, and unknown or unpublished cases return 404.

## Public endpoints

### `GET /api/incidents`

Paginated incident listing.

| Query | Type | Constraints |
|---|---|---|
| `q` | string | Optional; searches title, editorial summary, category and aliases. |
| `category` | string | Optional exact category match. |
| `year` | string | Optional four-digit occurrence-start year. |
| `after`, `before` | date | Optional inclusive YYYY-MM-DD overlap bounds. Undated cases are omitted when either bound is set. |
| `cve` | string | Exact CVE ID. Requires a published case with a confirmed or reported claim linked to non-disputed evidence. |
| `page` | integer | 1–10,000; defaults to 1. |
| `limit` | integer | 1–50; defaults to 12. |

Response: `{"items":[...],"total":N,"page":N,"limit":N}`. Each list item includes its canonical slug, title, category, date fields and precision, disclosure date, editorial summary, review state, publication timestamp/revision, and related-CVE count.

For overlap tests, a year or month covers its calendar span. The response preserves the original precision and never supplies a derived day as the occurrence date. The separate year filter still selects the stored occurrence-start year.

### `GET /api/threat-map`

Threat Map snapshot. No query parameters. Returns `sources` (each external source with status, last attempt, last success, refresh interval and terms), `archive_sources` (KEV and EPSS last success), `vulnerabilities` (CVEs added to CISA KEV in the last 90 days, top 10 ranked by EPSS, with totals), `malware` and `labels` (each with `source` and a plain-language `basis`), and `countries` (ISO 3166-1 alpha-2 code, name, counts of case files, ATT&CK campaigns, reported groups, FIRST teams, and whether a team's FIRST listing names a national role). Outside production a request also starts one background refresh of any due source; it never waits for it.

### `GET /api/threat-map/countries/{ISO2}`

Country dossier for an upper-case ISO alpha-2 code: published case files whose geography claims name the country (with summary, attribution and response claims and their evidence), ATT&CK campaigns whose description names it as a target, MISP/CFR groups listing it as a suspected victim, and FIRST member teams. Unknown or malformed codes return 404. Missing values are `null` or empty and are shown as not documented.

## Archive research endpoints

- `GET /api/archive/cves/{id}` returns the existing CVE detail shape from the local archive only. A missing row returns 404.
- `GET /api/entities?kind=cve|incident|vendor|product&q=...&page=1&limit=12` returns typed nodes with labels, IDs, optional archive routes and `has_more`. CVEs, vendors and products use prefix search. Published investigation titles use substring matching. Entity pages stop at 100 and limit at 30.
- `GET /api/relationships?kind=...&id=...&type=...&page=1&limit=10` returns the root, typed edges, target nodes, source citation IDs/URLs and optional reviewed claim/status. Edge types are `documented_case_link`, `affected_product`, `listed_vendor` and `nvd_reference`. Product IDs encode the NVD vendor/product pair as JSON. The case link requires a published case and confirmed or reported claim with directly linked non-disputed evidence. NVD product and vendor edges reflect stored configurations; references reflect links listed in the NVD record. Neither kind infers exploitation or attribution. Edge pages stop at 100 and limit at 20. Reference targets open their source and have no reverse expansion.
- `GET /api/history?kind=publication|modification&start=...&end=...&page=1&limit=12` uses inclusive UTC days, with optional bounds. It returns dated record summaries, annual counts within the selected range, and earliest/latest dates for that axis in the archive. Modification entries show the current stored modification timestamp, not a complete revision history. Score and KEV counts describe current snapshots for those selected records.
- `GET /api/history/milestones?start=...&end=...&page=1&limit=12` returns confirmed timeline events in published cases only, with up to eight linked verified sources per event. The same inclusive overlap rules apply. History limits stop at 30 rows and 200 pages.
- `GET /api/news` supports inclusive `start` and `end` on the publisher's publication date, in combination with its existing filters. Undated records are excluded from a date-bounded selection.

### `POST /api/ai/conversation`

Accepts JSON up to 8 KiB with exactly `record_type`, `record_id`, `question` and `prior_turns`. Questions are limited to 500 characters. Up to three previous turns may be sent, with each excerpted answer limited to 600 characters. The server retrieves current stored evidence for an archived CVE or published investigation. Previous turns are untrusted conversational context and are never sources of citations. Successful responses use the existing research shape with `task=conversation` and `classification=ai-generated`. Neither questions nor answers are stored in a server cache or database. The daily usage ledger stores provider, model, task and timing metadata without message bodies.

Returns 400 for invalid input, 404 for an unavailable record, 429 for throttling or quotas, and 503 for disabled inference, unavailable providers or unvalidated responses. The established fixed-task endpoint remains available for explicitly labeled source-based fallback. The client can cancel waiting; a provider request already sent may still complete within its deadline.

### `POST /api/ai/quick`

Same body and limits as `/api/ai/conversation`. Returns at once, without calling any model, a cited answer that quotes the parts of the stored record most related to the question (`classification=deterministic`, `fallback_reason=instant`). The research page shows it immediately and then adds the validated AI explanation from `/api/ai/conversation` when one is configured. Returns 400 for invalid input and 404 for an unavailable record.

With a local Ollama model, the server loads the model at start, asks Ollama to keep it in memory for 30 minutes, sends a compact evidence registry (patch and advisory references first, at most eight references), and caps output length. Answers are validated against exactly the evidence the model received.

### `GET /api/incidents/coverage`

Response: `{"published":N,"by_year":[{"year":"YYYY","incidents":N}],"categories":[{"category":"...","incidents":N}],"earliest":string|null,"latest":string|null}`. Counts are local published archive coverage, not global incident totals.

### `GET /api/incidents/{slug}`

Returns the published incident record, including date precision, narrative, aliases, evidence, typed claims and claim evidence links, ordered timeline and event evidence links, related CVEs, ATT&CK relationships, verification state, and revision metadata.

### `GET /api/incidents/{slug}/timeline`

Returns the case's timeline events ordered by occurrence date, explicit position, then event ID. Each event includes its verification status and linked evidence.

### `GET /api/incidents/{slug}/evidence`

Returns evidence metadata for the published case, including organization/title, canonical URL, available publication/modification dates, retrieval timestamp, locator, optional excerpt, and source verification state.

### `GET /api/incidents/{slug}/related-cves`

Returns related CVE identifiers with NVD reference URLs, supporting claim text/status, and available local archive fields. `indexed=false` means the CVE is not present in the local CVE database; it does not imply the NVD reference is invalid.

## Protected administrator endpoints

All admin routes require `TC_ADMIN_TOKEN` to be configured and a valid `Authorization: Bearer <token>` header. If no token is configured, the operation is disabled (503); invalid/missing authorization returns 401. Existing Origin, cross-site, rate-limit, and request-shape checks also apply.

### `POST /api/admin/incidents/draft`

Accepts exactly one `Content-Type: application/json` body from 1 through 250,000 bytes and no query string. The body is a complete incident payload matching `validate_incident()` and the reviewed catalog schema. Returns the saved draft/revision result; invalid payloads return 400. Drafts are not visible through public routes.

### `POST /api/admin/incidents/publish?slug={slug}`

Requires exactly one valid slug, no body and a valid bearer token. Re-validates the stored revision and its evidence links before publication. Returns the published revision state or 404 when the draft does not exist.

### `POST /api/admin/incidents/seed`

No query string or body. Validates and upserts the four reviewed catalog cases and publishes them after evidence checks. The action is idempotent. This is a write operation; use only with an explicitly selected and backed-up database.

### `POST /api/admin/incidents/discover`

No query string or body. Requests the fixed official CISA advisory index and stores validated source entries as unreviewed candidates. It does not create or publish incident records. Provider failures are recorded and returned as service errors; the live CISA endpoint returned HTTP 403 in the verification environment.

## Operational and compatibility notes

- `connect()` applies pending schema migrations. On an existing database, the migration infrastructure requires a verified pre-migration backup. The current production/local archive has not yet been migrated from v3 to v4.
- The public candidate list/review API is not implemented. Candidate data is internal persistence; discovery is not an editorial workflow UI.
- This contract describes current local implementation, not a public service or availability guarantee.
- Vulnerability endpoints and their contracts are unchanged.

See [PHASE_4A_REPORT.md](PHASE_4A_REPORT.md) for verification evidence and [INCIDENT_DATA_MODEL.md](INCIDENT_DATA_MODEL.md) for entity definitions.
