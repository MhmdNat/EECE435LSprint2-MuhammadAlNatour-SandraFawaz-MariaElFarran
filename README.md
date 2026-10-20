# Security Incident Response Backend (EECE 435L Sprint 1)

Team: Muhammad Al Natour, Sandra Fawaz, Maria El Farran. Nine independent Flask + SQLite services that
talk to each other only over REST.

| Service | Folder | Port | Owner |
|---|---|---|---|
| 1 Users and Identity (login, JWT) | `services/service1` | 5001 | Sandra Fawaz |
| 2 Asset Management | `services/service2` | 5002 | Maria El Farran |
| 3 Incident Management | `services/service3` | 5003 | Muhammad Al Natour |
| 4 Threat Intelligence | `services/service4` | 5004 | Muhammad Al Natour |
| 5 Security Audit Logging | `services/service5` | 5005 | Sandra Fawaz |
| 6 Security Reports | `services/service6` | 5006 | Maria El Farran |
| 7 Vulnerability Management | `services/service7` | 5007 | Maria El Farran |
| 8 Notifications and Alerts | `services/service8` | 5008 | Sandra Fawaz |
| 9 Security Playbooks | `services/service9` | 5009 | Muhammad Al Natour |

`services/shared` holds the team's clients for Services 1, 2, 5, 8 and 9 (Muhammad Al Natour), used by
Services 2, 3, 4, 7 and 9. `postman/` holds every Postman collection.

## Run everything

```bash
python -m venv .venv
.venv/Scripts/python -m pip install -r requirements.txt     # macOS/Linux: .venv/bin/python
.venv/Scripts/python run_all.py
```

On Windows you can instead run `powershell -ExecutionPolicy Bypass -File run_all.ps1` (creates `.venv`
on first use; `-Stop` stops the servers).

`run_all.py` asks for one password (12+ characters). It seeds the Service 1 test accounts
(`seed_admin`, `seed_analyst`, `seed_employee`, `seed_auditor`, ...), registers the service account
`svc_muhammadalnatour` that the services use to call each other, creates every database, and starts all
nine services. Logs go to `instance/logs/`; Ctrl+C stops everything. The shared `database.db`
(Services 1, 5, 8) is at the repository root.

Log in with `POST http://127.0.0.1:5001/users/login` (`identifier`, `password`) and send `data.token` as
`Authorization: Bearer <token>` to any service. In Postman, set `demo_password` (and `team_password` for
Service 6) to the same password.

## How the services work together

- Every service verifies the Service 1 JWT and asks Service 1 whether the account is still Active.
- Audit events from every service go to Service 5 (`POST /logs`), through a local outbox if Service 5 is down.
- Service 3 checks affected assets in Service 2, notifies the assigned analyst through Service 8, and shows
  matching playbooks from Service 9.
- Services 4 and 7 send Threat / Vulnerability Alerts for High and Critical records through Service 8.
- Service 7 checks assets in Service 2; Service 6 builds its reports from Services 1, 2, 3, 4, 5 and 7.

## Tests

From each of `services/service2`, `service3`, `service4`, `service6`, `service7`, `service9`:
`python -m unittest discover -s tests`. Shared clients, from `services/`:
`python -m unittest discover -s shared/tests -t .`. End-to-end (starts Services 1-7 on temporary
databases and replays the Service 6 collection): `python services/service6/tests/integration_local.py`.

Existing databases from before the restructure (old Service 2 `users`/`logs` tables, old action names) should
be deleted so the services start clean.
