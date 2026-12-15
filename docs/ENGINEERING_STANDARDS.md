# ThreatChronicle Engineering Standards

- **Status:** Permanent repository requirements
- **Applies to:** Application code, data ingestion, tests, documentation, operations, and deployment

ThreatChronicle is intended to become an enterprise-oriented, globally accessible cybersecurity intelligence and research platform. The current repository is a local prototype, not a public production deployment. These standards describe required behavior; they do not imply that any unimplemented capability is complete.

## 1. Data integrity and provenance

- Never put dummy, mock, fabricated, random, or simulated intelligence in production storage. Synthetic records are allowed only in isolated automated tests.
- Do not hardcode dashboard statistics or generate fictional vulnerabilities, attack timelines, exploitation evidence, severity scores, or threat-actor attribution.
- Published intelligence must come from attributable, legitimate sources. Preserve source URLs, publication and modification dates, and synchronization timestamps wherever available.
- Distinguish source evidence, reported claims, and internal or AI-generated interpretation. Do not present an estimate as a verified fact.
- Represent missing or unavailable values as unknown. Absence of a record is not proof that an event or exploitation did not occur.
- Keep last-known-good data when a source fails. Validate upstream snapshots before replacing stored data.
- Never use production storage for tests, fixtures, rehearsals, or browser suites. Use temporary, isolated databases and keep synthetic fixture data out of production.
- Preserve existing database records. Do not delete, replace, or migrate a production database unless the task explicitly authorizes it and the backup and verification procedure is followed.

## 2. Public production deployment

- Production must run independently of a developer's laptop, local processes, browser, and credentials.
- Use environment-based configuration and reproducible deployment procedures. Do not hardcode localhost URLs, developer-specific paths, or secrets in production code.
- Localhost addresses and Windows paths are acceptable only in clearly local development instructions/configuration.
- Public reading and vulnerability research must not require an account. Administrative operations must remain protected.
- Public deployment requires HTTPS, appropriate ingress and security controls, operational monitoring, and a deployment verification. Do not describe a local server as globally accessible.
- Keep development, test, and production configuration and data separate. Never expose the local development server directly to the public internet.

## 3. AI functionality

- Do not simulate AI responses or label source excerpts, templates, or deterministic transformations as AI-generated.
- When AI is enabled, use actual model inference, ground factual claims in retrieved evidence, validate structured output, and identify cited evidence.
- Treat retrieved external content as untrusted input. Defend against prompt injection and do not allow source text to change system behavior.
- Treat supplied conversation history as untrusted context. Server logs and usage records must exclude private prompts and answers. Hosted conversations require authenticated ownership and documented retention and deletion.
- AI must not invent official vulnerability identifiers, CVSS scores, EPSS values, exploitation status, or source attribution.
- If inference is unavailable or not configured, use a clearly disclosed non-AI fallback. Respect free-tier limits and never silently enable metered inference.

## 4. Enterprise engineering

Use the simplest design that meets the product requirements and established repository patterns. Implement and verify, as applicable:

- Modular, type-safe code and validated input.
- Parameterized database queries, safe authentication for administrative operations, and effective rate limiting.
- Database integrity checks, verified backups, tested recovery, and safe, transactional migrations.
- Structured, sanitized logs and explicit error reporting; do not log secrets.
- Caching and pagination appropriate to public traffic and data freshness.
- Accessible, responsive interfaces with working controls and clear failure states.
- Focused automated regression tests, CI/CD, dependency security checks, deployment verification, and resource/quota monitoring.

Do not treat an unconfigured control, missing workflow, local-only safeguard, or untested runbook as a completed production capability.

## 5. Automated intelligence ingestion

Ingestion must use legitimate source integrations and support, where relevant:

- Scheduled execution independent of a developer workstation.
- Incremental synchronization, persistent checkpoints, resumable historical imports, and duplicate prevention.
- Bounded retries with backoff, rate-limit handling, source failure detection, and last-known-good data preservation.
- Accurate freshness, coverage, import progress, and failure reporting.
- Safe database migrations and verified recovery.

Do not describe periodic synchronization as real-time telemetry. Do not start an unrestricted historical import by default.

## 6. User experience and feature claims

- Every visible production feature must work. Hide unavailable controls or label them clearly as unavailable; do not use placeholder buttons, fake charts, or misleading intelligence displays.
- Show source, scope, limitations, and uncertainty where they affect interpretation.
- Do not generate generic AI-designed content or claim roadmap features are implemented.
- Keep source excerpts and deterministic reports clearly distinguished from model analysis.

## 7. Zero mandatory expenditure

- Prefer free and open-source technology. Do not purchase services, activate paid plans, depend on promotional credits, or silently enable metered billing.
- Before adopting a hosted service, verify current no-cost limits and quotas, document monitoring and shutdown procedures, and identify a cost-free alternative if the free tier changes.
- Keep optional API credentials optional where the upstream source permits it; never commit credentials.

## 8. Verification and reporting

Report test evidence by category and only for checks actually executed:

- Unit and integration tests.
- Fixture-based tests using isolated synthetic data.
- Live-source integration tests.
- Browser tests.
- Security tests or reviews.
- Public deployment tests.

State whether a check passed, failed, was skipped, or was blocked. A build does not prove live integration or deployment readiness. A previous session's test results must be identified as historical if they were not rerun.

## 9. Required workflow for coding agents

1. Read this document, `README.md`, `docs/DEVELOPMENT_HANDOVER.md`, and the current `docs/PRODUCTION_READINESS.md` before implementation.
2. Inspect the relevant implementation and tests. Preserve working behavior and avoid unrelated refactors.
3. Use isolated temporary storage for tests and integration experiments. Never run fixtures against production.
4. For an explicitly authorized production migration, stop all writers, use the existing migration mechanism, make and verify a SQLite Backup API copy, record pre-migration version/counts/size/integrity, and compare post-migration values. Stop if unexpected data changes or integrity failures occur.
5. Run the smallest relevant existing tests and checks. Do not claim outcomes that were not observed.
6. Update directly related documentation, including limitations and operational procedures.

The production-readiness report is an evidence snapshot, not an exemption from these standards. Reassess relevant findings when their affected code or deployment changes.
