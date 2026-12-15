# ThreatChronicle AI evaluation record

## What is evaluated

The research API accepts six fixed actions for stored CVEs and published incidents. It does not accept a conversational prompt. Every generated result is checked for its required fields, string/array bounds, boolean state, and citation identifiers. A citation identifier must match the server's evidence registry for the current record. The API returns deterministic source-based output when inference is off or any provider/validation/quota failure occurs.

The application returns authoritative numeric CVSS/EPSS/KEV/product facts separately from model output. In evaluation and production review, compare each prose assertion with its cited source; a valid evidence ID proves only that the reference exists, not that the model's interpretation is correct.

## Test evidence from this implementation

All automated tests use temporary isolated SQLite databases or the existing browser test server's isolated database. Provider tests use a mock function; they do not call Cloudflare and do not claim model quality.

| Evaluation check | Result |
|---|---|
| Empty/fixture source behavior and deterministic fallback | Python regression tests |
| Published-only incident context; unreviewed candidate excluded | Focused AI backend test |
| CVSS/EPSS values remain separate and exact | Focused AI backend test |
| Fabricated citation identifier rejected | Focused AI backend test |
| Prompt-injection text remains serialized as untrusted record data | Focused AI backend test |
| HTTPS link validation rejects IP literals and non-HTTPS URLs | Focused AI backend test |
| Cache reuse and source-revision invalidation | Focused AI backend test |
| Equivalent concurrent requests deduplicated | Focused AI backend test |
| Local daily budget and provider-quota failure fallback | Focused AI backend tests |
| Missing credentials and public API fallback without admin token | Focused AI backend tests |
| v4-to-v5 isolated migration, backup and preserved CVE | Focused AI backend test |
| React panel and deterministic evidence links on fixture CVE and incident pages | Fixture Playwright test |

Final command totals and outcomes are maintained in [PHASE_5A_REPORT.md](PHASE_5A_REPORT.md). A passing mocked provider test verifies response handling only; it is not evidence that a live provider request succeeds or that an actual model is accurate.

## Live inference and model-quality status

**Live inference: blocked, not run.** No Cloudflare account ID or API token was configured in the inspected process environment, and Workers Free account/billing status could not be verified. No request was sent and no paid billing was enabled.

There are no measured task-quality, citation precision/recall, unsupported-claim, latency, throughput, neuron-use, model-comparison, or robustness scores for Gemma or GPT-OSS. Do not describe the models as evaluated or production-ready based on the local tests.

## Evaluation procedure before enabling a model

1. Confirm the Cloudflare account remains on Workers Free and paid billing is not enabled. Verify model availability and API permissions in that account.
2. Provide `CLOUDFLARE_ACCOUNT_ID` and a narrowly scoped `CLOUDFLARE_API_TOKEN` through the server environment only. Set the supported model explicitly and confirm the free-plan assertion.
3. Run a bounded manual request against the published local record `CVE-2021-44228` and one currently published historical investigation. Do not run these checks against candidates or fixture text as though they were real intelligence.
4. Save the exact model identifier, source revision, response, cited evidence IDs, limitations, timestamp, and local request count in a review record. Do not record credentials.
5. Have a reviewer verify every factual sentence against its cited source, preserve all official numeric fields exactly, and mark unsupported or omitted content. Do not promote AI prose into incident claims without the existing editorial workflow.
6. Exercise a quota/error path and disable AI again after the bounded evaluation. Confirm the UI returns the clearly labeled source-based fallback.
7. Record model, prompt, schema, evidence revision and evaluation results separately; repeat evaluation after changing any of them.

No expected model completion is prewritten here because no genuine inference has been run. A future benchmark should use a small, reviewed set with source-grounded assertions and explicit expected abstentions, not synthetic source responses.
