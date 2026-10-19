# Service 6 — Security Reports (Maria El Farran)

Flask service implementing all six required reports from **actual HTTP APIs**. It does not read the other services’ databases or use fabricated incident/threat records. The collection creates labeled local test records through the real source APIs.

Start with **docs/START_HERE.md**. It gives exact Mac setup, Postman steps, screenshots to take yourself, and Git commands. No screenshots or credentials are included in this package.

## API routes

Base: `http://127.0.0.1:5006/mariaelfarran`

| Method / endpoint | Purpose | Parameters | Success data |
|---|---|---|---|
| POST `/session/login` | Forward credentials to Service 1; record the actual login outcome in Service 5 | JSON `identifier`, `password` | Service 1 `data.token` and `data.user` |
| GET `/reports/summary` | Overall security overview | Optional `recent_limit` | User, asset, incident, threat and vulnerability totals; open/active incidents; incident severity distribution; critical threats; recent activity |
| GET `/reports/incidents` | Incident statistics | None | Total incidents; severity and status distributions |
| GET `/reports/assets` | Asset statistics | None | Total/critical assets; type, criticality and status distributions |
| GET `/reports/threats` | Threat statistics | Optional `recent_limit` | Total; severity/type distributions; recent threats |
| GET `/reports/vulnerabilities` | Vulnerability statistics | None | Total/critical vulnerabilities; severity/status distributions |
| GET `/reports/activity` | Recorded security activity | Optional `recent_limit`, `top_actions` | Total activities; successful/failed login counts; login attempts; most frequent actions; recent activities |

All report routes accept only authenticated **Security Administrators and Auditors**. Analysts/employees receive 403; missing/invalid/expired tokens receive 401. Suspended accounts receive 403. Role changes/account deletion are checked through Service 1 for every request.

Report response envelope:

```text
{
  "status": "success",
  "report": "incidents",
  "generated_at": UTC timestamp,
  "generated_by": {"id": current Service 1 user ID, "role": short role key},
  "data": report-specific statistics,
  "sources": {source name: {"source": URL, "count": source row count,
                            "transport": "HTTP", "authentication": mechanism}},
  "audit_pending": number of locally queued audit events
}
```

This is a structural description, not a sample execution result. Actual numbers come from your running services. List/group counts include all stored records, including resolved/closed items; critical counts mean severity/criticality is exactly `Critical`.

## Source mapping

| Data | Actual endpoint | Data fields used |
|---|---|---|
| Users | Service 1: `GET http://127.0.0.1:5001/users` | Array length; users are not returned in full by the summary |
| Assets | Service 2: `GET http://127.0.0.1:5002/mariaelfarran/assets` | `asset_type`, `criticality_level`, `status` |
| Incidents | Service 3: `GET http://127.0.0.1:5003/muhammadalnatour/incidents` | `severity`, `status` |
| Threats | Service 4: `GET http://127.0.0.1:5004/muhammadalnatour/threats` | `severity`, `threat_type`, `date_added`; normalize severity to `severity_level` internally |
| Activities | Service 5: `GET http://127.0.0.1:5005/logs` | `action`, `timestamp`, `log_id`; normalize timestamp/id internally |
| Vulnerabilities | Service 7: `GET http://127.0.0.1:5007/mariaelfarran/vulnerabilities` | `severity_level`, `status` |

Service 1/3/4/5 contracts were inspected from the team’s `main` source snapshot at commit `fe2e70a`. The snapshot download was made through Maria’s signed-in Chrome session. Existing Services 2/7 contracts are from Maria’s implementation in this workspace.

## Authentication, bridge and audit

Service 6 uses Service 1 JWTs, the shared `JWT_SECRET`, and the team’s identity/audit clients. Service account credentials let the identity client look up the caller’s current account and let the audit client deliver events to Service 5. Tokens are checked with HS256 and required claims. No alternate development login or separate Service 6 user database exists.

`/session/login` is a proxy to the real Service 1 login endpoint, not a new identity provider. It records `LOGIN_SUCCESS`/`LOGIN_FAILED` for calls through this route. **Activity statistics count recorded login events only.** Direct Service 1 logins currently do not produce these events in the inspected source, so the report cannot claim to count unlogged logins across the whole platform. Postman uses the proxy to generate actual recorded attempts.

Services 2 and 7 currently use their earlier local opaque tokens. A temporary **source credential bridge** logs into Service 2 as the existing `maria_admin` and uses that token for both source APIs. Report callers still authenticate through Service 1; an employee/analyst cannot bypass report authorization by supplying a local token. The response `sources` field discloses which sources use the bridge. When the team migrates Services 2/7 to Service 1, set `REPORT_LEGACY_SOURCES` to an empty string and remove the local credentials.

The bridge uses an administrator source account to read these two services, so the local test architecture is not yet a single identity system. Service 6 nevertheless communicates with all six actual APIs. Database screenshots and IDs must distinguish the legacy asset owner IDs from Service 1 IDs.

Every permitted report request records `REPORT_REQUESTED`; authentication/permission violations are recorded too. Events first enter Service 6’s `audit_outbox`, then go to Service 5 with the service account. Undelivered or rejected events remain queued; no successful delivery is claimed for pending events. `audit_pending` makes incomplete delivery visible. Outbox retries occur when the next audit event is recorded, not through a background scheduler. At-least-once delivery may duplicate an event after a lost response; Service 5 does not expose an idempotency key.

## Calculations and validation

- Groupings initialize all specified severity/status values to zero, even when a category has no rows.
- `open_incidents` means exactly `Open`. `active_incidents` includes Open, Under Investigation and Mitigated.
- Recent records sort by parsed UTC timestamps, newest first.
- Most frequent actions sort by descending count, then alphabetically for ties.
- `recent_limit` accepts integers 1–50; `top_actions` accepts 1–20. Defaults are 5. Unsupported/repeated query parameters return 400.
- Source URLs are server configuration, never caller query parameters. JSON responses have a 2 MB cap and a five-second timeout. Redirects are rejected by the source collector. Plain HTTP source URLs are limited to localhost; remote sources require HTTPS.
- Missing/malformed/failed sources cause an error response, **not invented zero totals**. Paginated/inconsistent arrays are rejected until an adapter is provided, preventing silently incomplete statistics. The inspected team APIs return complete arrays.
- Reports use sequential source calls, so the summary is a live overview, not an atomic cross-service snapshot. Avoid changing source records during verification. This lab version has no pagination, report export format, cache, scheduler, UI, or report-history table because they are not required.

## Error format

All Service 6 errors return `{"status":"error","message":"..."}`:

| Code | Meaning |
|---|---|
| 400 | Invalid JSON, login body, query value or parameter |
| 401 | Missing/invalid/expired authentication, incorrect credentials |
| 403 | Role denied or inactive/suspended account |
| 404 | Unknown report/route |
| 405 / 413 / 415 | Wrong method / oversized body / non-JSON login body |
| 502 | Source HTTP failure, malformed/partial source response, unavailable report source |
| 503 | Identity/service credentials or audit-outbox database unavailable |
| 500 | Unexpected internal error; details are logged locally |

## Environment configuration

The local launcher supplies these automatically after prompting privately. For manual startup use them in the terminal running Service 6:

| Variable | Purpose |
|---|---|
| `JWT_SECRET` | Same signing secret as Service 1/3/4/5 |
| `SERVICE_USERNAME`, `SERVICE_PASSWORD` | Existing Service 1 administrator/service account |
| `IDENTITY_URL`, `AUDIT_URL` | Defaults: `http://127.0.0.1:5001`, `http://127.0.0.1:5005` |
| `LOCAL_SOURCE_USERNAME`, `LOCAL_SOURCE_PASSWORD` | Existing Service 2 account; username defaults to `maria_admin` |
| `LOCAL_SOURCE_TOKEN` | Optional existing opaque token instead of local username/password; expires normally |
| `LOCAL_LOGIN_URL` | Default Service 2 `/mariaelfarran/dev/login` |
| `REPORT_LEGACY_SOURCES` | Default `assets,vulnerabilities`; empty after those services migrate to Service 1 |
| `REPORT_USERS_URL`, `REPORT_ASSETS_URL`, `REPORT_INCIDENTS_URL`, `REPORT_THREATS_URL`, `REPORT_ACTIVITY_URL`, `REPORT_VULNERABILITIES_URL` | Override individual source URLs |
| `REPORT_DATABASE` | Service 6’s own audit outbox file |

## Files and attribution

- `app.py`: routes, validation and response envelope.
- `reports.py`: `ReportService` aggregation class.
- `sources.py`: HTTP data collection, normalization and legacy token bridge.
- `database.py`, `schema.sql`: Service 6 audit outbox, not source data tables.
- `team_shared/`: adapted copies of Muhammad Al Natour’s shared Service 1/5 clients. Original author attribution is retained. Imports use the local package name; the audit client was changed to retain all rejected events.
- `launch_local.py`: local Mac launcher for actual source applications.
- `verify_reports.py`: recomputes statistics against live source records.
- `tests/`: temporary test fixtures and automated checks, not submission evidence.

This package was prepared with Codex assistance. The assignment requires you to develop/understand your own work and prohibits copying complete external/AI solutions. Review and adapt this reference, preserve teammate attribution, and disclose the actual assistance in the common report. Follow `docs/SUBMISSION_CHECKLIST.md` before submitting.
