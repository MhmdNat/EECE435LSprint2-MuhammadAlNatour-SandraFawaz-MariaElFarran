# Security Reports Service (Maria El Farran)

## Responsibility (Maria El Farran)

The Security Reports Service aggregates existing security data to help administrators and auditors understand the current system state. It communicates through HTTP APIs with the Users, Assets, Incidents, Threat Intelligence, Audit Logging and Vulnerability services. Report requests do not create security findings; the collection's setup requests create clearly labeled local test records in their owning services.

## Architecture (Maria El Farran)

```mermaid
flowchart LR
  P[Postman: authenticated report caller] --> R[Service 6: /mariaelfarran/reports]
  R --> I[Service 1: identity and users]
  R --> A[Service 2: assets]
  R --> C[Service 3: incidents]
  R --> T[Service 4: threats]
  R --> L[Service 5: audit activities]
  R --> V[Service 7: vulnerabilities]
  R --> Q[(Service 6 audit_outbox)]
  Q --> L
```

Service 6 owns its audit-delivery queue. Source tables belong to their source services. It reads their API responses rather than opening their databases. Local setup physically stores separate source databases under an ignored development state directory; the report application still accesses them only through their services.

```mermaid
erDiagram
  AUDIT_OUTBOX {
    INTEGER id PK
    TEXT payload
    TEXT created_at
  }
```

No cross-service foreign keys are introduced by Service 6. The diagrams for users/assets/incidents/threats/logs/vulnerabilities remain part of the common database design.

## API implementation (Maria El Farran)

Use the method/path/parameter table in README. Explain at least three APIs in your own words, including their actual response structure and error behavior.

- **Summary:** totals across all six sources; Open means exactly Open; active incidents include Open, Under Investigation and Mitigated.
- **Threats:** total count and severity/type distributions; newest records by UTC date_added. The source severity field is normalized to severity_level internally.
- **Vulnerabilities:** total count and severity/status distributions; Critical counts all records whose severity is Critical, including resolved records.
- **Activity:** count of stored audit records, recorded 'Successful login'/'Failed login' totals, action frequencies and recent activities. The source timestamp/log_id fields are normalized internally.

[Insert actual API screenshots and captions. State the observed counts; do not copy unit-test fixture numbers.]

## Authentication, permissions and auditing (Maria El Farran)

Only active Service 1 administrators/auditors can generate reports. The team identity client validates JWT signatures and checks the current account through Service 1. Service 6's login proxy authenticates through Service 1 and records login outcomes through Service 5. Direct Service 1 logins that produce no audit event are outside the report's recorded-login count.

Services 2/7 currently use the earlier local-token mechanism. A source credential bridge reads those services on behalf of already-authorized report callers. Describe this honestly as a temporary integration boundary, not a unified identity migration.

Audit events first enter a local outbox and are sent to Service 5 using the configured service account. Failed delivery leaves the event queued; the response exposes the pending count. Source failures produce errors instead of misleading zero statistics.

[Insert actual administrator/auditor success, analyst/employee denial, bad-token and Service 5 audit screenshots.]

## Verification and validation (Maria El Farran)

Query validation checks allowed fields, repeated parameters, and limit ranges. HTTP source clients reject oversized, malformed and incomplete/paginated results. SQL values for the audit outbox use parameter binding. Source entity operations remain with their owning services.

[Insert actual database SELECT/GROUP BY screenshots and compare them with each report. Include generated test records with varied severity/status/type values and explain that they are lab inputs.]

Developer automated checks run in temporary databases. They support code verification but do not replace your own Postman/database evidence. Reports are live multi-service reads, not a single atomic database snapshot; activity counts can change when subsequent requests create audit events.

## Contributions and references (Maria El Farran)

[Insert your actual GitHub commit ID, branch and contribution screenshots.]

The included team_shared clients are adapted from Muhammad Al Natour's shared identity/audit implementation in the team repository. Preserve their attribution. Source API contracts were inspected from main at short commit fe2e70a. The report routes, aggregation, source normalization, local launcher, verification tooling and collection are Service 6 work prepared with Codex assistance.

[State exactly where AI assistance was used, what you changed yourself, and how you verified and understood the submitted implementation. Do not claim generated code was entirely self-written.]
