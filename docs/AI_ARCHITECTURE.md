# ThreatChronicle AI research architecture

**Status:** Implemented locally; live model inference has not been verified.  
**Schema:** The earlier v5 migration introduced the fixed-task cache and usage tables. The current schema is v6. The conversation endpoint reuses the usage ledger and requires no new tables.

Chronicle AI sends a selected archive record, one question and up to three recent turns to `POST /api/ai/conversation`. Current evidence comes from the archive. Older turns can resolve a reference in the question, but cannot authorize tools or provide citations. Questions and answers are held only in the browser's bounded history and in transient request memory. The server reserves quota before calling the fixed Cloudflare endpoint, blocks redirects, and returns an unavailable state if inference or citation validation fails. Closing or canceling a browser request stops waiting; a dispatched provider call can still consume quota.

## Request path

1. The React CVE or published-incident page submits one enumerated action and a record identifier to `POST /api/ai/research`. No user prompt or source URL is accepted.
2. The loopback server validates the small JSON body, request origin and size, then calls `ai_engine.py`.
3. The service reads only the stored CVE record, or `incident_archive.incident_detail()` which selects `status='published'`. It does not retrieve or include incident candidates.
4. It builds an evidence registry from NVD description/metrics/references, stored EPSS/KEV values, or published incident claims and linked evidence. Retrieval metadata is only reported when the existing record has it.
5. A SHA-256 source revision and cache key are computed from the structured record and evidence. A valid cache entry is reused; equivalent concurrent requests share one inference.
6. If configured and within local limits, the Cloudflare provider is called with a fixed, bounded JSON request. Otherwise a deterministic source-based response is returned and labeled as such.
7. Model output must match the expected JSON shape. Every model-supplied evidence identifier is checked against that request's evidence registry. Unsupported identifiers or uncited findings are rejected and fall back to the deterministic response.
8. The response includes the generated timestamp, model/classification, source revision, limitations, citations, cache status, and authoritative structured record facts. The React UI renders text as plain React text and provides only validated HTTPS evidence links.

## Provider and model details

The provider boundary is `AIProvider`; the implemented adapter is `CloudflareWorkersAI`. Ollama and other providers are not implemented. The application does not silently select a different or paid provider.

| Model | Current official catalog/licensing reference | Published model-page token rates* |
|---|---|---:|
| `@cf/google/gemma-4-26b-a4b-it` | [Cloudflare model page](https://developers.cloudflare.com/workers-ai/models/gemma-4-26b-a4b-it/); model materials identify Apache 2.0 | $0.10/M input, $0.30/M output |
| `@cf/openai/gpt-oss-20b` | [Cloudflare model page](https://developers.cloudflare.com/workers-ai/models/gpt-oss-20b/); [OpenAI release and license](https://openai.com/index/introducing-gpt-oss/) identify Apache 2.0 | $0.20/M input, $0.30/M output |

Both Cloudflare model pages currently identify zero data retention. Treat this as a provider-published model property, not an independent audit or substitute for reviewing the current account/service terms.

Cloudflare documents a Workers Free allocation of 10,000 Neurons per day and documents that usage beyond the free allocation can be billed on Workers Paid. Model catalog availability and model-page token rates do not verify an individual account's plan, billing state, or free-plan eligibility. Before enabling the provider, an operator must independently verify the account is on Workers Free and must not enable paid billing. `TC_AI_FREE_PLAN_CONFIRMED=1` is an explicit operator assertion, not an account-plan verification. Local request counts are not Cloudflare neuron counts. The application does not query or claim access to authoritative account-wide neuron usage.

The current pricing page's enumerated paid-billing-only list does not include either configured model, so those two are not currently documented as paid-plan-only. The account must still remain on Workers Free: excess requests on Workers Free fail, while Workers Paid bills overage. Recheck the live pricing/model pages before enabling inference because model eligibility and prices can change.

The REST call targets the documented account endpoint:

`https://api.cloudflare.com/client/v4/accounts/{account_id}/ai/run/{model}`

The request uses the fixed model allowlist and a server-side bearer token. Cloudflare's token documentation requires Workers AI read/edit permissions for the documented REST operations. Keep this credential server-side and grant no broader permissions than necessary. The response adapter accepts Cloudflare's `result.response` shape and the documented chat-completion `result.choices[].message.content` shape, normalizing provider prompt/completion usage fields when present. It does not expose usage as authoritative account Neuron data.

Current provider documentation is the authority for model availability, API behavior, token scope, pricing and terms:

- [Workers AI REST API](https://developers.cloudflare.com/workers-ai/get-started/rest-api/)
- [Workers AI pricing](https://developers.cloudflare.com/workers-ai/platform/pricing/)
- [Workers AI limits](https://developers.cloudflare.com/workers-ai/platform/limits/)
- [OpenAI-compatible API documentation](https://developers.cloudflare.com/workers-ai/configuration/open-ai-compatibility/)
- [Gemma 4 license](https://ai.google.dev/gemma/docs/gemma_4_license)

No live request was made in this task because credentials and account free-plan status were unavailable. Do not treat this documentation review as a successful inference or account billing check.

## Configuration and operations

`TC_AI_ENABLED` defaults to `0`. The supported variables and blank examples are in `.env.example`; process environment is read at server startup. `TC_AI_PROVIDER` currently supports only `cloudflare`. `TC_AI_MODEL` is restricted to the two identifiers above. Account ID and API token are never returned by `/api/ai/status` or research responses.

The feature actions are:

- `simple` — simple-language explanation
- `technical` — technical summary
- `why` — why the threat matters
- `defense` — documented defensive recommendations
- `lessons` — documented lessons
- `article` — concise article summary

The model has no tools, database write access, or network-fetch capability. All six tasks share the same bounded evidence input. CVSS, EPSS, KEV, affected products, and incident relationships remain separately supplied database facts; model-generated numeric fields do not exist in the response schema.

`GET /api/ai/status` reports readiness, local request-budget usage, and an explicit `cloudflare_account_neuron_usage_available: false`. `POST /api/ai/research` accepts only `{record_type, record_id, task}`. It does not require the administrative token because it performs public-record research only and has no privileged side effects. Existing loopback, host/origin, request-size, and process-local limits still apply.

## Persistence and migration

Schema v5 adds:

- `ai_responses`: validated output keyed by record, action, source revision, model, prompt version and response-schema version.
- `ai_usage`: local request outcomes and provider-reported input/output token counts when available.

The existing migration mechanism backs up and verifies an existing database before DDL. It is applied automatically on the first `intelligence.connect()` when the database is older than v5. This task tested the v4-to-v5 migration on a temporary database and verified preservation of its CVE row, backup integrity and resulting SQLite integrity. The real application database was not opened, migrated or written in this task. Review [the Phase 5A report](PHASE_5A_REPORT.md) before upgrading it.

## Not included

There is no full conversational RAG, vector database, hosted scheduler, public deployment, Ollama adapter, AI-generated PDF, automatic incident publication, or access to unpublished candidates. No model quality or latency claim is made without a real inference evaluation.
