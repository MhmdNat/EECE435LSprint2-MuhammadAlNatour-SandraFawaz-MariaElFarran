# Service 3: Incident Management (Muhammad Al Natour)

Python/Flask + SQLite. All routes use the `/muhammadalnatour` prefix. Runs on port **5003** (Service 2 uses 5002).

## Run

See [`../README.md`](../README.md) for configuration and how to start all services together. This service listens on port **5003**; its database path can be overridden with `INCIDENT_DATABASE`.

Authentication is done by **Service 1** (Sandra Fawaz): log in with `POST /users/login` there and send the returned JWT as `Authorization: Bearer <token>`.

## Postman

In `../postman/MuhammadAlNatour.postman_collection.json`, run folder **0 Setup - Service 1 login** first, then **Service 3 - Incident Management (port 5003)** top to bottom. The last request checks that this service's audit events reached Service 5.

## API reference

| API | Method and path | Allowed roles | Success |
|---|---|---|---|
| Create incident | `POST /incidents` | Admin, Employee | 201 |
| List incidents | `GET /incidents` | Admin, Auditor | 200 |
| Get incident | `GET /incidents/{id}` | Admin, Auditor, Analyst (assigned only), Employee (own only) | 200 |
| Assign analyst | `PUT /incidents/{id}/assign` | Admin | 200 |
| Update status | `PUT /incidents/{id}/status` | Admin, Analyst (assigned only) | 200 |
| Add note | `POST /incidents/{id}/notes` | Admin, Analyst (assigned only) | 201 |

### Create

```json
{
  "title": "Phishing email targeting finance",
  "description": "Employee received a credential-harvesting link",
  "category": "Phishing",
  "severity": "High",
  "affected_asset_id": 1
}
```

All five fields are required; unknown fields are rejected. The reporter is the authenticated user and cannot be set in the body. New incidents start `Open` and unassigned.

- Categories: `Malware`, `Unauthorized Access`, `Phishing`, `Data Leakage`, `Account Compromise`, `Denial of Service`, `Other`
- Severity: `Low`, `Medium`, `High`, `Critical`

### Assign — `{"analyst_id": 2}` (a Service 1 user_id)

The incident must exist and not be Closed; the user must exist, be Active and hold the Security Analyst role. Every assignment is written to the audit log.

### Status — `{"status": "Under Investigation"}`

Lifecycle: `Open → Under Investigation → Mitigated → Resolved → Closed`, one step at a time, forward only.

- Leaving `Open` requires an assigned analyst.
- Entering `Resolved` sets `resolved_at`.
- Only an Administrator may move an incident to `Closed`.
- Every change is stored in `incident_status_history` and the audit log.

### Notes — `{"content": "Sender domain blocked"}`

The note's analyst is the authenticated user. Closed incidents reject new notes. `GET /incidents/{id}` returns the incident with `investigation_notes` and `status_history`.

### Errors

All errors use `{"status": "error", "message": "..."}`.

| Code | Meaning |
|---|---|
| 400 | Missing/invalid fields, malformed JSON, invalid enum value, assignee is not an analyst |
| 401 | Missing, invalid or expired token (checked against Service 1) |
| 403 | Account inactive/suspended in Service 1; role not allowed, or record not visible to this user (not your incident / not assigned to you) |
| 404 | Incident or analyst not found, or unknown route |
| 405 | HTTP method not supported for that URL |
| 409 | Lifecycle conflict: skipped/backward transition, unassigned investigation, change to a Closed incident |
| 415 | Body sent without a JSON Content-Type |
| 500 | Unexpected server error; no internal details returned |
| 503 | Service 1 or the service account is unavailable, so the request cannot be verified |

## Design

- `IncidentInput` validates create requests; `IncidentRepository` holds persistence and lifecycle rules; `app.py` holds routes and authorization. SQL values are always bound with placeholders.
- Tables: `incidents`, `investigation_notes` (FK → incidents, many notes per incident), `incident_status_history`, plus `audit_outbox`. User IDs are Service 1 `user_id` values; because users live in another service's database there are no local foreign keys to them.
- `affected_asset_id` refers to Service 2's assets. Since each service owns its own database there is no local foreign key; the cross-service existence check is part of integration.

## Tests

```bash
python -m unittest discover -s tests -v
```

AI assistance: developed with help from Claude (Anthropic). Record the extent of AI use in the report.

## Cross-service calls

- **Service 1**: every request: verify the JWT, then confirm the user is still Active (`GET /users/{username}`). Assignee checks use `GET /users`.
- **Service 5**: creates, changes, and every authentication/permission failure are sent to `POST /logs` (queued in `audit_outbox` if Service 5 is down).
