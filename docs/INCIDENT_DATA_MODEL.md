# Cyberattack Chronicle data model

**Schema version:** 4  
**Migration source:** existing SQLite migration infrastructure in `intelligence.py`  
**Local activation status:** schema v4 is active in `data/intelligence.sqlite3`, with four published investigations. The v3-to-v4 migration was rehearsed on an isolated copy and applied to the selected local archive after backup verification; this is not a public-production deployment.

## Design principles

- Treat an incident and a vulnerability as different entities. CVSS belongs to a CVE, never to an incident.
- Keep occurrence dates distinct from public disclosure and source publication dates. Every date includes an explicit precision when exact-day data is unavailable.
- Store factual claims and timeline events separately from their evidence so each assertion can have its own verification state and provenance.
- Keep drafts private. Public queries select only records whose status is `published`.
- Preserve edits as revision snapshots; publication validation is repeated against the revision being published.
- Store related CVEs and MITRE ATT&CK relationships as sourced relationships, not unsupported annotations.
- Keep candidate discovery separate from editorial review and publication.

## Entity relationships

```text
incidents
 ├── incident_aliases
 ├── incident_evidence
 │    ├── incident_claim_evidence ── incident_claims
 │    └── incident_event_evidence ── incident_timeline_events
 ├── incident_related_cves ── incident_claims
 ├── incident_techniques ── incident_claims
 └── incident_revisions

incident_candidates ── incident_provider_runs
```

`incident_claim_evidence` and `incident_event_evidence` are many-to-many link tables. Claims and events refer to evidence belonging to the same incident; validation rejects unknown evidence IDs. Related CVEs and techniques link to a claim that supplies their provenance.

## Tables

| Table | Responsibility and principal fields |
|---|---|
| `incidents` | Canonical ID/slug, title, category, occurrence start/end, date precision, `disclosed_on`, editorial summary, narrative, review state, draft/published state, publication time, current revision, creation/update timestamps. |
| `incident_aliases` | Unique case-insensitive names and aliases associated with an incident. |
| `incident_evidence` | Source organization/title, canonical HTTPS URL, publication/modification/retrieval timestamps, locator, optional short excerpt, and source verification state. Evidence URL validation rejects non-HTTPS URLs, credentials, fragments, invalid ports, and local hosts. |
| `incident_claims` | Typed claim text and status (`confirmed`, `reported`, `disputed`, `unknown`, or `editorial`). Optional numeric impact is stored as a decimal string with ISO currency and date; partial financial tuples are rejected. |
| `incident_claim_evidence` | Evidence links for claims. A claim can cite multiple evidence records. |
| `incident_timeline_events` | Event date/range, precision, type, title, narrative, verification state, and stable ordering position. |
| `incident_event_evidence` | Evidence links for timeline events. |
| `incident_related_cves` | CVE identifier and the claim that supports relating it to the incident. Local archive lookup is optional; the reference does not fabricate a CVE record. |
| `incident_techniques` | MITRE ATT&CK technique ID/name and relationship type, each linked to a supporting claim. |
| `incident_revisions` | Per-incident revision number, state, JSON snapshot, editorial note, and timestamp. |
| `incident_candidates` | Provider, validated source URL/title, optional date, discovery time, review state, and review note. Candidate status defaults to `unreviewed`. |
| `incident_provider_runs` | Provider execution start/completion, status, candidate count, and sanitized outcome detail. |

Foreign keys cascade incident-owned records on deletion. Uniqueness constraints prevent duplicate slugs, aliases, evidence URLs per case, candidate URLs per provider, related CVEs per case, and repeated incident/technique links.

## Validation and publication boundary

The backend validates field types and lengths, identifier formats, ISO dates/precision, allowed verification states, unique aliases/IDs, safe HTTPS source URLs, financial values, evidence references, related CVE identifiers, and MITRE technique identifiers. Publication additionally requires nonempty sourced material, evidence for each claim and event, and evidence-linked editorial summary and narrative claims. Invalid data fails publication; it is not silently downgraded or supplemented.

Public list, coverage, detail, timeline, evidence, and related-CVE queries all filter to published incidents. A missing or draft slug returns not found. The admin draft endpoint accepts one JSON body up to 250,000 bytes; admin operations require a configured `TC_ADMIN_TOKEN` and constant-time bearer-token comparison through the existing authorization helper.

## Initial catalog shape

The reviewed source file contains four entries. Case records currently have the following evidence/claim/timeline counts:

| Case | Sources | Claims | Timeline events |
|---|---:|---:|---:|
| WannaCry (2017) | 4 | 14 | 3 |
| SolarWinds (2020) | 3 | 10 | 6 |
| Colonial Pipeline (2021) | 2 | 10 | 5 |
| MOVEit Transfer (2023) | 3 | 10 | 4 |

These counts describe the reviewed catalog shape. The active local database contains four published investigations, 13 evidence records, 44 claims, 17 timeline events, two CVE relationships, eight revisions and 123 separate unreviewed discovery candidates as of 5 December 2026.

## Migration and storage

The v3-to-v4 migration runs under the existing transaction and verified SQLite backup preflight. It creates the incident tables and indexes; it does not insert the reviewed catalog. Seeding is a separate, idempotent administrator action. Rehearsal and catalog seeding were measured on an isolated copy; see [PHASE_4A_REPORT.md](PHASE_4A_REPORT.md). Do not point the running application at a valuable database until the migration backup and target path have been reviewed.
