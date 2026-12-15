# Cyberattack Chronicle editorial verification

## Editorial standard

Every published case must distinguish sourced fact from report, uncertainty, dispute, and editorial interpretation. The application stores verification state on both claims and timeline events. A reader can inspect the linked sources and their locators; source publication dates are not represented as incident occurrence dates.

The archive is not an automated attribution service. It does not infer a perpetrator from an advisory headline, turn a vulnerability disclosure into proof of exploitation, or invent dates or losses. The optional Phase 5A research panel may produce supplementary model prose, but that text is not an incident claim, editorial revision, or publication decision. A known unknown remains unknown.

## Optional AI research

The CVE and published-investigation pages can request one of six bounded contextual explanations. Context is assembled only from stored CVE fields or the published incident query and its linked evidence. Unreviewed candidates and drafts are excluded. The response is visibly labeled as AI-generated only after a real provider response passes schema and evidence-ID validation; otherwise it is labeled deterministic/source-based with a fallback reason. Source links are resolved by the server, and unsupported citation identifiers are rejected.

AI output is an interpretation, not a new source or editorially verified claim. It cannot alter records, assert a candidate, or publish an investigation. Editors must independently verify every statement against its linked original source before reusing any prose. Numeric CVSS, EPSS, KEV, impact and date fields remain authoritative only when read directly from their structured source records. AI-generated prose must never replace unknown or disputed data with an unsupported value. Genuine model inference has not yet been verified in this environment; see [AI evaluation](AI_EVALUATION.md).

## Evidence record requirements

Each evidence record includes:

- Source organization and title.
- Canonical HTTPS URL.
- Source publication/modification date when explicitly available.
- Retrieval timestamp.
- Relevant locator (section, advisory ID, or record reference).
- Optional short excerpt.
- Source verification state (`verified`, `reported`, or `disputed`).
- Links to the specific claims and/or timeline events it supports.

Claims use `confirmed`, `reported`, `disputed`, `unknown`, or `editorial` states. Timeline events use `confirmed`, `reported`, `disputed`, or `editorial`. An editor must not upgrade a source's confidence merely because several derivative articles repeat the same claim.

## Case research and source coverage

### WannaCry

The catalog uses CERT-In's 2017 critical alert, the UK National Audit Office's NHS investigation, CISA's WannaCry technical alert, and the NVD record for CVE-2017-0144. The record distinguishes the ransomware outbreak and documented NHS effects from the separate CVE publication record.

### SolarWinds

The catalog uses MITRE ATT&CK campaign C0024, the joint CISA/FBI/NSA advisory distributed through CISA's GovDelivery bulletin, and the UK NCSC statement. The incident occurrence period is recorded separately from 2020 discovery and public disclosure events. Attribution is presented as a publicly documented government assessment with its source, not as ThreatChronicle's independent conclusion.

### Colonial Pipeline

The catalog uses the U.S. Department of Energy incident page and CISA/FBI advisory AA21-131A. The supplied FBI press-release page returned HTTP 403 in this environment, so it was not treated as retrieved evidence. The alternative primary sources support the case. No unsupported loss total or victim count is added.

### MOVEit Transfer

The catalog uses CISA/FBI advisory AA23-158A, the CISA bulletin, and NVD's CVE-2023-34362 record. The original Progress notice could not be retrieved. The timeline does not claim the first public disclosure date based solely on a later advisory; occurrence, disclosure, and advisory dates remain distinct.

### PHP self-hosted Git server compromise

The Phase 4C investigation uses the PHP maintainer's 28 March 2021 announcement, the two cited php-src commit records, and CNCF TAG Security's retrospective. The story records two malicious commits and the project's move to GitHub as canonical. The suspected access path remains a maintainer's assessment, not a confirmed account of compromise. The source-build risk is attributed to CNCF TAG Security; no reviewed source establishes that a release binary or deployed production system contained the code. No actor, exploitation, or affected-build total is asserted.

### CVE-2024-4577 exploitation reporting

The Phase 4C investigation separates CERT-EU's June 2024 active-exploitation advisory from Cisco Talos's later report of a distinct intrusion observed since early January 2025, GreyNoise's honeypot observations, and the Canadian Cyber Centre's March 2025 warning. Talos did not attribute its intrusion to a named group. GreyNoise's 1,089 unique source IPs are reported as observed exploit attempts, not victims. The sources do not establish the first exploitation date or an aggregate victim/loss total. The occurrence date is therefore unknown; advisory and report dates remain disclosure events.

The two cases were reviewed as original editorial summaries and published through the existing catalog seed mechanism on 5 December 2026. Their complete source records, locators, retrieval timestamps, claims and timeline evidence are in `incident_data/phase4c-reviewed.json`. Their publication timestamp is not presented as the incident occurrence date.

### Editorial research backlog (not public incident data)

The following are proposed topics only. They are not verified findings, incident records, or evidence that a specific event occurred as named. Each remains unpublished until an editor reviews original sources, records provenance and dates, validates impact and relationships, and meets the publication checks below.

- Prioritized and completed in Phase 4C: PHP's self-hosted Git repository compromise; documented exploitation reporting for CVE-2024-4577.
- Remaining research topics: Morris Worm; Melissa; ILOVEYOU; Code Red; SQL Slammer; Estonia cyberattacks; Stuxnet; Target; Yahoo; Sony Pictures; OPM; Mirai; Bangladesh Bank; NotPetya; Equifax; Marriott; Capital One; Microsoft Exchange exploitation; Kaseya; AIIMS Delhi; 3CX; MGM Resorts; XZ Utils; Change Healthcare.

This editorial topic list is separate from the 123 unreviewed automated discovery candidates in SQLite. Neither list is exposed as a published investigation or used to infer incidents from news headlines.

### News versus incident verification

Cybersecurity news is a separate, metadata-only archive. Feed titles, publisher tags, CVE advisories, or article links are discovery context—not proof of a cyberattack, attribution, victim count, or impact. News publication dates are retained separately from incident occurrence dates. The reader stores publisher attribution and canonical source links and does not copy full articles; editors must verify any prospective case against original evidence before drafting.

## Catalog review and limits

The initial four records were manually curated from the cited source content and stored in `incident_data/phase4a-reviewed.json`; Phase 4C added the two reviewed cases above. Their concise narratives are original summaries, not copied articles. The six-case catalog is not a forensic investigation, exhaustive chronology, or independent third-party fact audit. Any unresolved or unavailable source is disclosed in the case record/report, not silently replaced by model-generated detail.

Before publication, the service validates that:

1. Evidence URLs are valid HTTPS URLs and contain no embedded credentials or fragments.
2. Claims and timeline events point to evidence records belonging to that case.
3. The editorial summary and narrative have evidence-linked claims.
4. Date precision, ordering, numeric/currency/date tuples, CVE identifiers, and ATT&CK identifiers are valid.
5. The published revision is the one that passed validation.

The reviewed-catalog seed action is idempotent. Candidate discovery is a separate operation and records `unreviewed` candidates only. An advisory's presence does not establish a real-world incident. Human source review and explicit administrator publication are required; discovery never publishes automatically.

## Source-access verification

Source URLs are stored with retrieval timestamps and metadata in the catalog. Direct access was blocked for the supplied FBI press-release URL (HTTP 403) and the original Progress MOVEit notice. The CISA advisory index request also returned HTTP 403 during the live-provider check. Unit tests cover parsing, domain/path restrictions, candidate persistence, sanitized failed-run recording, and prevention of invented year-only dates. They do not prove current upstream availability.

## Corrections

Phase 4B rechecked the four investigations against original government, vendor and research documents. It revised source links, removed an ambiguous WannaCry trust count, strengthened the explicit CVE relationship and removed an uncorroborated MOVEit update date. The deployed local archive contains the revised catalog. [Case-by-case review](PHASE_4B_REPORT.md)

Use `incident_admin.py inspect` to review a private candidate. A feed title supplies a lead only. Check the original disclosure, separate dates of activity and publication, and attach locators for each claim, event and relationship. Draft promotion from a candidate requires its canonical source URL in the evidence list. Save the review rationale or dismiss the candidate with a reason. Publish the validated draft in a separate operation. Canonical incident IDs and slugs belong to the investigated event, so several advisory URLs may support one investigation. The local CLI uses filesystem access, while HTTP publication remains bearer-protected.

Corrections should be made by creating a new draft/revision with updated evidence and an editorial note, reviewing the claims and timeline links, and publishing that revision with the admin endpoint. Do not edit the database manually or overwrite a published snapshot. Preserve the prior revision for auditability.

### 5 December 2026 source recheck

For the activation follow-up, original official material was opened directly: CERT-In's WannaCry alert; the UK National Audit Office's NHS investigation; the UK ministerial attribution statement; Microsoft's WannaCry technical review; MITRE ATT&CK campaign C0024; the original CISA-distributed SolarWinds bulletin; the UK NCSC SolarWinds statement; DOE's Colonial Pipeline incident page; the CISA-distributed MOVEit advisory; and NVD's CVE-2023-34362 record. The current text supports the recorded occurrence/disclosure distinctions, qualified attribution, impacts and the MOVEit vulnerability relationship. CISA's HTML advisory endpoints continued returning 403; publisher-distributed bulletin/PDF sources were used where available. No access restrictions were bypassed.

This was a source-access and fact spot-check, not an exhaustive independent audit of every claim. It did not modify the case catalog, add evidence rows or alter existing source retrieval timestamps. The reviewed records continue to cite the sources and retrieval timestamps stored at publication; any new source review should be recorded as a revision rather than silently changing those records.

The Phase 4C original-source review separately inspected the PHP maintainer notice, both GitHub commit records, the CNCF TAG Security retrospective, CERT-EU Advisory 2024-058, Cisco Talos's Japan intrusion report, GreyNoise's January 2025 telemetry analysis, and the Canadian Cyber Centre alert. The report distinguishes source assertions and sensor observations from established victims, and preserves unknown dates and attribution. This review does not imply that the Cisco Talos news feed is permitted for automated retrieval; its feed adapter remains disabled pending rights clarification.

See [INCIDENT_DATA_MODEL.md](INCIDENT_DATA_MODEL.md) for storage structure and [API_CONTRACTS.md](API_CONTRACTS.md) for publication controls.
