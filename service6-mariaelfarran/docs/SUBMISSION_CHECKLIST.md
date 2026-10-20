# Service 6 submission checklist — Maria El Farran

The code/collection alone do not complete the assignment. Generate the following evidence on your own system. Do not use developer-test fixtures or invented screenshots as submission evidence.

## Code and API documentation

- Submit this service’s source, requirements, tests, SQL schema, README, and Postman JSON.
- Preserve the original author attribution of `team_shared/`. Your report should distinguish your report implementation from the team's reused clients.
- Use the common team project name required by the assignment. This service folder is one component, not a replacement for the common project.
- Include actual integration configuration and architecture explanations. Never include `instance/local_settings.json`, environment exports, passwords, tokens, virtual environments or live identity/session database files.

## Postman screenshots you must take

Run the collection after the local servers start. Save your screenshots with readable method, URL, request parameters, actual status and response. Caption each with your full name and what it proves. A large response may require two screenshots or scrolling; keep the request name/status visible where possible.

| Evidence | Suggested caption |
|---|---|
| Summary report | Maria El Farran — Security summary aggregates current users, assets, incidents, threats, vulnerabilities and recent activities through service APIs. |
| Incident report | Maria El Farran — Incident report groups stored incidents by severity and lifecycle status. |
| Asset report | Maria El Farran — Asset report counts all assets, Critical assets and asset types from Service 2. |
| Threat report | Maria El Farran — Threat report counts indicators by severity/type and lists recently added records from Service 4. |
| Vulnerability report | Maria El Farran — Vulnerability report groups Service 7 records by severity/status and counts Critical vulnerabilities. |
| Activity report | Maria El Farran — Activity report summarizes actual Service 5 audit records, including recorded login attempts, failed logins and frequent actions. |
| Successful login | Maria El Farran — The report client authenticates through Service 1; successful login is recorded in Service 5. |
| Failed login | Maria El Farran — Incorrect credentials are rejected and the failure is recorded in Service 5. |
| Auditor report | Maria El Farran — An auditor is authorized to generate security reports. |
| Analyst/employee denied | Maria El Farran — An authenticated user without report permission receives HTTP 403. |
| Missing/bad token | Maria El Farran — Report generation rejects missing or invalid authentication with HTTP 401. |
| Invalid limit/parameter | Maria El Farran — Report query validation rejects an unsupported or out-of-range value with HTTP 400. |
| Service 5 events | Maria El Farran — Security Reports audit events reached the team's audit logging service. |
| Source creation/read requests | Maria El Farran — Actual test records stored by the source service provide the data used for report verification. |

The explicit Service 6 evidence requirements call for multiple threats with different types/severities, multiple vulnerabilities with different severities/statuses, different activities, and verification against stored records. Folder 0 creates these through actual APIs; folder 1 reads them back. Sample domains, hashes and CVE-format identifiers are test inputs, not verified cybersecurity findings.

## Database evidence

From the Service 6 folder, with the launcher still running and after Postman setup:

```bash
sqlite3 < docs/DATABASE_EVIDENCE.sql
```

The script opens databases read-only and prints queries/results. It does not insert, update or delete data. It assumes the default sibling Service 2 folder; adjust the legacy path in a copy if you chose another `--assets-root`.

Capture separate readable sections for:

1. User count for the summary.
2. Incident records plus total/severity/status GROUP BY queries.
3. Threat records plus total/severity/type GROUP BY queries.
4. Asset total, Critical count and grouping by type.
5. Vulnerability records plus total/severity/status/Critical queries.
6. Audit total, login counts and most frequent actions, plus Security Reports log records.
7. Service 6 audit_outbox schema and pending count. Normally pending should be 0 when Service 5 is available. If pending is nonzero, show the actual state and resolve delivery before claiming integration succeeded.

Example caption: **Maria El Farran — SQL GROUP BY results match the vulnerability report’s severity and status totals.**

Run activity verification without other clients generating records: each report call itself creates a 'Report generation' event. Totals may increase after another request, so compare the corresponding point in time and explain this behavior. Missing severity/status groups in SQL mean zero; the API explicitly includes zero-valued groups.

`verify_reports.py` provides an additional live API check. Its output complements database screenshots; it does not replace them.

## GitHub evidence

Follow `START_HERE.md` to commit/push using your own GitHub identity. Then screenshot:

- Your Service 6 branch’s commit history with author, message, date and commit ID.
- Your Service 6 commit details and changed files.
- Your contribution identity. Your branch may include earlier Service 2/7 folders; that is expected.

Suggested caption: **Maria El Farran — GitHub history showing my Security Reports Service implementation and verification contribution.**

## Common final report

Add **Security Reports Service (Maria El Farran)** and identify your name beside the relevant subsections. Include:

- Responsibilities, six report APIs, method/path/parameters, request/response formats and errors.
- Report formulas, field normalization and source APIs.
- Architecture/data-flow diagram and Service 6 outbox schema; reference the source services’ own table diagrams.
- Authentication/authorization with actual 200/401/403 evidence.
- Validation/error handling and source-unavailability behavior.
- Captioned actual screenshots and database comparisons.
- GitHub contribution evidence and actual division of work.
- Limits: current local token bridge for Services 2/7, non-atomic cross-service snapshots, recorded-login coverage, and audit delivery behavior.
- AI-use disclosure and teammate-client attribution, accurately describing your own work/adaptations.

`REPORT_SECTION_TEMPLATE.md` is a writing scaffold. Replace every evidence placeholder with your actual observations; it is not a completed report. The team's CREATES meeting and common submission requirements still apply.
