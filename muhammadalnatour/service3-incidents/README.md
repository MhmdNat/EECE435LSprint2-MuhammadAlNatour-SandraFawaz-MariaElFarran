# Service 3: Incident Management (Muhammad Al Natour)

Python/Flask + SQLite. All routes use the `/muhammadalnatour` prefix. Runs on port **5003** (Service 2 uses 5002).

## Run locally

```bash
python -m venv .venv
# Windows: .venv\Scripts\activate    macOS/Linux: source .venv/bin/activate
python -m pip install -r requirements.txt
python -m flask --app app init-db
python -m flask --app app seed-demo-users
python app.py
```

`seed-demo-users` asks for a password (at least 12 characters), stored only as a salted hash. Demo accounts:

| Username | Role | User ID |
|---|---|---|
| `muhammad_admin` | Security Administrator | 1 |
| `demo_analyst` | Security Analyst | 2 |
| `demo_employee` | Regular Employee/User | 3 |
| `demo_auditor` | Auditor | 4 |
| `demo_analyst2` | Security Analyst (used to show "not assigned to you") | 5 |

## Postman

The shared collection is `../postman/MuhammadAlNatour.postman_collection.json`; this service is the folder **Service 3 - Incident Management**.

1. Import the collection and create a local environment with `demo_password` set to the password you chose. Do not commit it.
2. Run the subfolders in order: **1 Authentication** → **2 Incident lifecycle** → **3 Error handling**. Logins and creates save `s3_*` tokens/IDs automatically.

Command-line run, from `muhammadalnatour/`: `npx newman run postman/MuhammadAlNatour.postman_collection.json --folder "Service 3 - Incident Management (port 5003)" --env-var demo_password=YOUR_PASSWORD`

## API reference

| API | Method and path | Allowed roles | Success |
|---|---|---|---|
| Local login | `POST /dev/login` | anyone | 200 |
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

### Assign — `{"analyst_id": 2}`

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
| 401 | Missing, invalid or expired token; failed login; inactive/suspended account |
| 403 | Role not allowed, or record not visible to this user (not your incident / not assigned to you) |
| 404 | Incident or analyst not found, or unknown route |
| 405 | HTTP method not supported for that URL |
| 409 | Lifecycle conflict: skipped/backward transition, unassigned investigation, change to a Closed incident |
| 415 | Body sent without a JSON Content-Type |
| 500 | Unexpected server error; no internal details returned |

## Design

- `IncidentInput` validates create requests; `IncidentRepository` holds persistence and lifecycle rules; `app.py` holds routes and authorization. SQL values are always bound with placeholders.
- Tables: `incidents`, `investigation_notes` (FK → incidents, many notes per incident), `incident_status_history`, plus local `users`, `auth_sessions` and `logs`. A trigger blocks updates to `logs`.
- `affected_asset_id` refers to Service 2's assets. Since each service owns its own database there is no local foreign key; the cross-service existence check is part of integration.

## Integration still to do

- Replace `/dev/login` and the local `users` table with Service 1 token verification.
- Send audit events to Service 5 instead of the local `logs` table.
- Verify `affected_asset_id` against Service 2 (`GET /mariaelfarran/assets/{id}`).

## Tests

```bash
python -m unittest discover -s tests -v
```

AI assistance: developed with help from Claude (Anthropic). Record the extent of AI use in the report.
