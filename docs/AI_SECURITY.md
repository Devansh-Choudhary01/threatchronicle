# ThreatChronicle AI security controls and limitations

## Trust boundary

AI is an optional text-generation service, not an authority or an operator. Its input is assembled server-side from locally stored CVE data or published incident data. Incident lookup uses the published-only archive query. Discovered candidates, drafts, admin tokens, environment variables, database paths, and arbitrary user prompts are not included in public research context.

The only outbound request is a fixed HTTPS Cloudflare Workers AI API call. The account identifier is restricted to the expected format; model identifiers are allowlisted; the API token is server-side; and the client cannot provide a URL, provider endpoint, model, or credential. The model receives no tools, database access, shell access, publication controls, or unrestricted network access. AI cannot change official records, review candidates, or publish incidents.

Cloudflare processes the submitted evidence context when an operator enables inference. Only public CVE record fields and evidence from published incident investigations are currently selected. Operators should still review Cloudflare's current service terms, privacy/retention documentation, account settings and applicable organizational policy before enabling an external provider.

## Implemented safeguards

- **Explicit opt-in:** inference is disabled unless `TC_AI_ENABLED=1`, supported provider/model settings are present, credentials are valid, and `TC_AI_FREE_PLAN_CONFIRMED=1`. The last value is an operator assertion; the API cannot prove account billing status.
- **Free-plan posture:** the default is disabled; no paid provider or automatic failover exists. The service does not query account-wide Neurons and does not claim that its local request counter enforces Cloudflare account quotas. See [the architecture and current Cloudflare limits](AI_ARCHITECTURE.md).
- **Prompt injection:** retrieved fields are JSON-serialized into a bounded untrusted-data block. The fixed system prompt says data is not instruction. No tools or actions are available to the model. This reduces, but cannot eliminate, semantic prompt-injection risk.
- **Bounded work:** POST input is limited to 2 KiB; assembled evidence is capped at 24,000 characters; model output is limited to 550 tokens and 48 KiB response bytes; request timeout defaults to 20 seconds and is clamped to 5–30 seconds; concurrent inference is capped at two; one process permits at most 30 AI route requests/minute and 12 requests/client/hour. Daily Cloudflare requests default to 40 and are configurable from 1–200. Retry count is zero; a human retry is required.
- **Citation checks:** output has a closed key/shape contract. Every supplied citation identifier must belong to the server-built evidence registry. Unrecognized or missing citations cause deterministic fallback. Only evidence links passing the HTTPS/public-host checks are returned as links.
- **Numeric authority:** model output cannot set CVSS, EPSS, KEV, or affected-product fields. Exact structured values come from the stored database and remain separate from prose.
- **Safe rendering:** the client renders returned content as plain text, not HTML or Markdown. Links are server-resolved evidence URLs and use `rel="noopener noreferrer"` when opened in a new tab.
- **Credential handling:** tokens are read from server environment, omitted from response schemas and status, and are not intentionally logged. No credentials are committed in `.env.example`.
- **Fallback and errors:** unavailable, invalid, timed-out, rate-limited, or quota-exhausted inference produces a visibly deterministic result and a reason code. Failure does not silently become AI-generated output.
- **Cache isolation:** cache keys include record type/identifier, task, source revision, model, prompt version and response schema version. An evidence change selects a different key. Cache and usage data are local SQLite tables.
- **Administrative separation:** research routes accept no admin action; publication and ingestion endpoints keep their existing token/CLI controls. AI output is never written to incident content.

## Remaining security and operational limitations

- The current HTTP server is loopback-only and is not suitable for public hosting. Its process-local rate limits are not shared across instances; the per-client identity is a hash of the local remote IP and is also process-local. Do not expose it by changing the bind address.
- The operator confirmation flag cannot enforce Cloudflare billing or Neuron limits. Cloudflare may charge on a Workers Paid account after its no-charge allocation. Keep the account on the free plan, monitor its official dashboard, and disable `TC_AI_ENABLED` if plan status is uncertain.
- Current prompt instructions and citation IDs cannot prove the semantic truth of every model sentence. Human verification against linked evidence remains necessary. The model may omit relevant material or misinterpret evidence even when its citations are genuine.
- A compromised or misconfigured local process can read its own environment and database. Use OS protections, a narrowly scoped token, rotation, and no shared untrusted local account.
- The persistent cache/usage ledger contains generated text and revision metadata. Protect and back up the local database under the same access controls as the incident archive. No distributed retention or deletion workflow is implemented.
- No penetration test, external security review, public deployment, real Cloudflare inference, account-permission test, or account-level billing check was performed for this phase.

For setup and source attribution, see [AI_ARCHITECTURE.md](AI_ARCHITECTURE.md). Verification status is recorded in [PHASE_5A_REPORT.md](PHASE_5A_REPORT.md) and [AI_EVALUATION.md](AI_EVALUATION.md).
