# Service 9: Security Playbook and Response Automation (Muhammad Al Natour)

Python/Flask + SQLite. All routes use the `/muhammadalnatour` prefix. Runs on port **5009**.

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
| `demo_analyst2` | Security Analyst (used to show "assigned to another user") | 5 |

## Postman

Use the folder **Service 9 - Security Playbooks** in `../postman/MuhammadAlNatour.postman_collection.json`, with `demo_password` set in a local environment. Run **1 Authentication** → **2 Playbooks and response actions** → **3 Error handling**. IDs are saved as `s9_*` variables. Playbook names include a timestamp, so the folder can be re-run.

Command line, from `muhammadalnatour/`: `npx newman run postman/MuhammadAlNatour.postman_collection.json --folder "Service 9 - Security Playbooks (port 5009)" --env-var demo_password=YOUR_PASSWORD`

## API reference

| API | Method and path | Allowed roles | Success |
|---|---|---|---|
| Local login | `POST /dev/login` | anyone | 200 |
| Create playbook | `POST /playbooks` | Admin | 201 |
| List playbooks | `GET /playbooks` | Admin, Analyst, Auditor | 200 |
| Get playbook | `GET /playbooks/{id}` | Admin, Analyst, Auditor | 200 |
| Add response action | `POST /playbooks/{id}/actions` | Admin, Analyst | 201 |
| Update action status | `PUT /actions/{id}/status` | Admin, Analyst | 200 |
| Delete playbook | `DELETE /playbooks/{id}` | Admin | 200 |
| Action history (additional) | `GET /actions/{id}/history` | Admin, Analyst, Auditor | 200 |

Employees have no access.

### Create playbook

```json
{
  "name": "Phishing Response",
  "description": "Contain, eradicate and recover from a phishing campaign",
  "incident_category": "Phishing",
  "severity": "High"
}
```

All four fields are required. Names are unique (case-insensitive, 409). `incident_category` uses Service 3's categories (`Malware`, `Unauthorized Access`, `Phishing`, `Data Leakage`, `Account Compromise`, `Denial of Service`, `Other`), so an incident can be matched to its playbook. Severity: `Low`, `Medium`, `High`, `Critical`.

`GET /playbooks` accepts optional `incident_category` and `severity` filters, e.g. `/playbooks?incident_category=Phishing&severity=High`. Each item includes `action_count`.

`GET /playbooks/{id}` returns the playbook with `response_actions` sorted by `step_number`, plus `progress: {total_actions, completed_actions, next_step}`.

### Add response action — `{"action_description": "Quarantine the emails", "step_number": 1}`

`step_number` is a positive integer, unique within the playbook (409). Steps may be added in any order; they are always returned sorted. `assigned_user_id` is optional. New actions start `Pending`.

### Update action — `PUT /actions/{id}/status`

Body: any of `status`, `assigned_user_id`, `completed_at`.

Execution rules:

1. **Status flow:** `Pending → In Progress → Completed`, one step forward at a time. `Completed` is final (409).
2. **Order:** a step cannot start or complete until every lower-numbered step in the playbook is `Completed` (409 naming the blocking step).
3. **Assignment:** assignees must be active administrators or analysts. Starting an unassigned action assigns it to the caller. Analysts cannot change actions assigned to someone else, and can only assign actions to themselves (403).
4. **Completion date:** set automatically on completion, or supplied as ISO 8601 (`2026-10-18T14:30:00Z`). It is only allowed together with `"status": "Completed"`, and cannot be in the future or before the action was created (400).
5. **History:** every creation, status change and reassignment is written to `action_history`, which cannot be modified and is kept even after the playbook is deleted.

### Responses

- Create/add/update: `{"status": "success", "message": "...", "data": <object>}`
- List/history: `{"status": "success", "count": n, "data": [...]}`
- Delete: `{"status": "success", "message": "Playbook deleted", "deleted_id": n}`

### Errors

All errors use `{"status": "error", "message": "..."}`.

| Code | Meaning |
|---|---|
| 400 | Missing/unknown fields, invalid category/severity/status, bad step number, invalid assignee role, bad or misplaced `completed_at`, bad filter |
| 401 | Missing, invalid or expired token; failed login; inactive/suspended account |
| 403 | Role not allowed; action assigned to another user; analyst assigning someone else |
| 404 | Playbook, action or assignee not found, or unknown route |
| 409 | Duplicate playbook name or step number, invalid transition, earlier step not completed, completed action changed |
| 415 | Body sent without a JSON Content-Type |
| 500 | Unexpected server error; no internal details returned |

## Design

- `PlaybookRepository` and `ActionRepository` hold validation, workflow rules and persistence; `app.py` holds routes and authorization. SQL values are bound with placeholders.
- `response_actions.playbook_id` → `playbooks.id` (`ON DELETE CASCADE`); `assigned_user_id` → `users.id`. `UNIQUE(playbook_id, step_number)` enforces ordering. `action_history` deliberately has no foreign keys, so execution history outlives deletion.
- Playbook/action changes, failed logins and permission denials go to the append-only `logs` table.

## Integration still to do

- Replace `/dev/login` and the local `users` table with Service 1 token verification.
- Send audit events to Service 5 instead of the local `logs` table.
- Service 3 can call `GET /playbooks?incident_category=...&severity=...` to suggest a playbook for an incident.

## Tests

```bash
python -m unittest discover -s tests -v
```

AI assistance: developed with help from Claude (Anthropic). Record the extent of AI use in the report.
