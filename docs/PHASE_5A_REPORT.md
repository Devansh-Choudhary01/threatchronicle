# Phase 5A · Genuine AI intelligence engine

**Status:** Implementation and isolated regression checks completed. Genuine model inference is **not verified**.  
**Database:** The schema-v5 migration is implemented and rehearsed only against temporary data. The actual application database was not opened, migrated or written in this task.

## Outcome

The React CVE and published-incident pages now expose six contextual actions: simple explanation, technical summary, why it matters, documented defense, lessons, and article summary. The local API routes those requests to a server-side provider interface with a Cloudflare Workers AI adapter. The output contract validates shape and source identifiers, includes a source revision, and keeps database metrics separate from prose. Cache reuse, local usage accounting, request limits, status/error disclosure, and deterministic source-based fallback are implemented.

The feature is off by default. No Cloudflare credentials or independently confirmed Workers Free plan were available. Therefore:

- No live Cloudflare API call or model inference was made.
- No model quality, latency, Neuron usage, or account-level billing result is claimed.
- No paid billing or other paid service was enabled.
- Frontend browser checks exercised only the deterministic fallback against isolated test databases.
- The operator confirmation flag does not verify account plan or prevent Cloudflare charges; the account must be checked independently.

## Data and database baseline

The latest available actual-application observation is the Phase 4B report's 5 December snapshot, not a fresh Phase 5A database read:

| Last reported metric | Historical value |
|---|---:|
| Schema | v4 |
| CVEs | 5,183 |
| KEV entries | 1,811 |
| Valid EPSS score rows | 4,341 |
| Published investigations | 4 |
| Unreviewed incident candidates | 123 |

This implementation did not verify whether those counts have changed since that observation. No production intelligence records were inserted, updated, deleted, or imported. No candidate was created by AI; no candidate content is included in AI context. The four published cases remain the last verified published count.

Schema v5 adds `ai_responses` and `ai_usage`. The isolated migration test started with a schema-v4 database containing one CVE, one KEV row, and one EPSS row. The existing migration mechanism created and verified a v4 backup, preserved each row, reached v5, and passed SQLite integrity checks. No backup was created from the actual application database during this task. On a later first connection, the existing migration code will make and verify a timestamped backup before DDL; see [AI architecture](AI_ARCHITECTURE.md).

## Provider and source verification

Cloudflare Workers AI is the only implemented provider. The API endpoint and supported model IDs are restricted server-side. The current documented models are Gemma 4 26B and GPT-OSS 20B; official model/license/pricing references and the 10,000-Neuron daily Workers Free allocation are documented in [AI_ARCHITECTURE.md](AI_ARCHITECTURE.md). Account plan, billing state, token permissions, endpoint reachability, and model inference could not be verified because credentials were unavailable. The adapter has no retry loop and falls back on provider errors or quota responses.

No live cybersecurity-source retrieval was run as part of this phase. Context comes only from the application's stored NVD/CVSS/EPSS/KEV fields and evidence-linked claims from published incident investigations. Existing source publication dates and stored retrieval timestamps are preserved; the implementation does not invent a fresh source-retrieval time. The previous Phase 4B source observations remain historical and are not represented as current AI-source checks.

## Feature and security details

- Fixed task identifiers and record IDs only; no freeform prompt or model-supplied URL.
- Published-only incident query; candidate and draft records are excluded.
- No model tools, database writes, candidate review, or publication operations.
- JSON-serialized untrusted evidence context; output shape and all cited IDs validated against server-supplied evidence.
- HTTPS evidence links filtered before rendering; plain-text React rendering, no Markdown/HTML execution.
- Structured CVSS/EPSS/KEV/product values remain authoritative database fields outside the model-generated output.
- Persistent cache key covers record, task, evidence revision, model, prompt version, and response-schema version; equivalent concurrent work is deduplicated.
- Default local budget is 40 provider requests/day (configurable 1–200), two concurrent provider calls, 30 AI route requests/minute per process, 12 requests/client/hour per process, 24,000 context characters, at most 550 output tokens, 48 KiB response, and 20-second timeout (clamped 5–30 seconds). These are local controls, not Cloudflare account-wide quota enforcement.
- Provider failure, missing credentials, quota, schema errors, or fabricated citations return a visibly labeled deterministic response when stored evidence permits it. Insufficient evidence is stated explicitly.

The public-read research endpoint has no admin side effects and does not require the administrator token. It remains protected by the loopback server and its request/origin controls. The service is not safe to expose publicly by changing the bind address. Full trust-boundary and remaining-risk notes are in [AI security](AI_SECURITY.md).

## Verification actually run

| Check | Result |
|---|---|
| Python regression suite | **57 passed** (`python -m unittest discover -s tests -v`) |
| Focused AI backend tests | **13 passed**: missing credentials, source-backed fallback, published-only incident context, timeline provenance, evidence URL filtering, prompt-injection framing, fabricated citation rejection, cache invalidation/reuse, concurrency deduplication, local budget, provider quota/error mapping, Cloudflare response parsing, HTTP route, and v4-to-v5 migration with CVE/KEV/EPSS preservation |
| Frontend unit tests | **8 passed** (`npm test`, from `apps/web`) |
| TypeScript check | **Passed** (`npm run typecheck`, from `apps/web`) |
| Production build | **Passed** (`npm run build`, from `apps/web`); existing Rollup/Zod annotation and >500 kB chunk warnings remain |
| Fixture browser suite | **6 passed** (`npm run test:e2e`, from `apps/web`); includes both contextual panels and deterministic citations |
| Real-archive browser suite | **Skipped** to keep automated testing limited to isolated test data; the actual database was not opened or copied |
| Live Cloudflare inference | **Blocked / not run**; credentials and confirmed free-plan access were unavailable |
| Actual database migration and application launch | **Not run**; the actual database was last observed as v4 and was not rechecked in this task |
| Security review, deployment and live source checks | **Not run** |

The fixture browser suite logged benign Windows `ConnectionAbortedError` events when Playwright cancelled static-asset requests; all six browser tests completed successfully.

Automated tests use temporary databases and provider doubles only. The fixture incident archive contains the existing reviewed source catalog in an isolated database; it was not copied into production.

## Operator commands

Run the app with AI disabled and avoid unrelated provider synchronization:

```powershell
Set-Location D:\ThreatChronicle
$env:TC_AI_ENABLED = '0'
python server.py --no-sync
```

Before a later migration of the actual local database, confirm the exact `TC_DB`, stop all server/sync writers, and ensure the backup directory has adequate space and permissions. Starting the app on a v4 database invokes the existing migration, which creates and verifies the automatic v4-to-v5 SQLite backup before DDL. Keep `--no-sync` during this first startup. Verify the `.migration.json` sidecar, resulting schema, CVE/KEV/EPSS counts and digests, `quick_check`, `integrity_check`, and `foreign_key_check` before using AI. This production-intended local migration has not been run as part of Phase 5A.

Only after independently verifying that the account is on Workers Free and paid billing is not enabled, configure the following in a trusted server-side environment (never in Vite/browser variables or source control):

```powershell
$env:TC_AI_ENABLED = '1'
$env:TC_AI_PROVIDER = 'cloudflare'
$env:TC_AI_MODEL = '@cf/google/gemma-4-26b-a4b-it'
$env:TC_AI_FREE_PLAN_CONFIRMED = '1'
$env:TC_AI_DAILY_REQUEST_BUDGET = '40'
$env:TC_AI_TIMEOUT_SECONDS = '20'
# Set CLOUDFLARE_ACCOUNT_ID and CLOUDFLARE_API_TOKEN from secure local secret storage.
python server.py --no-sync
```

The `TC_AI_FREE_PLAN_CONFIRMED` setting is only an operator assertion. If plan or billing status becomes uncertain, leave AI disabled. To revert, stop the server and keep `TC_AI_ENABLED=0`; stored CVE/KEV/EPSS and incident records are unchanged by AI calls.

## Remaining blockers

1. Perform the actual v4-to-v5 migration only after operator preflight and verify the actual database; no production migration was performed here.
2. Provide valid server-side Cloudflare credentials and verify the account is Workers Free without paid billing before any genuine model request.
3. Make a bounded live request for `CVE-2021-44228` and one published incident, then manually review every factual sentence against its evidence and record the real outcome.
4. Evaluate model factuality, abstention, citation precision and performance before treating output as operational intelligence.
5. Keep the local server private; public hosting, centralized rate limits, hosted automation and deployment verification are out of scope.

See [AI evaluation](AI_EVALUATION.md), [AI security](AI_SECURITY.md), and [development handover](DEVELOPMENT_HANDOVER.md) for runbooks and limitations.
