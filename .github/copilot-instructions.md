# Copilot instructions for ThreatChronicle

Before changing this repository, read and follow:

1. [Engineering standards](../docs/ENGINEERING_STANDARDS.md)
2. [Development handover](../docs/DEVELOPMENT_HANDOVER.md)
3. [Production-readiness audit](../docs/PRODUCTION_READINESS.md)

The engineering standards are mandatory. In particular:

- Preserve real production data; never import synthetic fixtures or use the production database in tests.
- Use attributable cybersecurity sources, preserve provenance and timestamps, and show unavailable values as unknown.
- Never fabricate metrics, vulnerability records, AI output, exploitation evidence, or attribution.
- Keep local development settings separate from production. Never put secrets in frontend code or expose administrative operations without authorization.
- Prefer free services; do not activate paid plans, metered billing, or promotional credits.
- Reuse existing ingestion and migration mechanisms. Verify a backup and database integrity before and after production migrations.
- Test the requested behavior and state exactly what ran. Do not claim unexecuted tests, live integrations, security reviews, or public deployment as verified.
- Keep changes surgical, preserve working functionality, and update directly related documentation.
