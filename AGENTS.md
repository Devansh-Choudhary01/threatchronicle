# ThreatChronicle agent instructions

Before making changes, read [the engineering standards](docs/ENGINEERING_STANDARDS.md), [the development handover](docs/DEVELOPMENT_HANDOVER.md), and the latest [production-readiness audit](docs/PRODUCTION_READINESS.md). Treat the standards as mandatory project requirements.

- Preserve existing behavior and legitimate production data. Never use the production SQLite database for tests; point tests and integration checks at isolated temporary databases.
- Never add fabricated or synthetic production intelligence, hardcoded statistics, fake AI, or unsupported claims. Preserve attributable sources and dates; render missing information as unknown.
- Keep development and production configuration separate. Do not introduce production localhost URLs, developer-specific paths, or credentials in source or browser code.
- Do not activate paid services or metered billing. Verify free-tier limits and document cost-free alternatives before adding a service.
- Protect administrative operations; do not expose tokens to the browser. Do not make the local Python server public by merely changing its bind address.
- Use the existing migration and ingestion mechanisms. Before any production database migration, stop writers, create and verify a SQLite backup, record counts and integrity, and verify them again afterward.
- Keep changes scoped, add focused tests for changed behavior, and run the relevant existing checks. Report only validations actually executed, distinguishing unit, fixture, live-source, browser, security, and deployment results.
- Update directly related documentation and report incomplete or unavailable behavior honestly. Do not describe a local sync as real-time telemetry or a roadmap item as implemented.
