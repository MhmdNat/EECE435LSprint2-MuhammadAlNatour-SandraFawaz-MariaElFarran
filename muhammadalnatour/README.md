# Muhammad Al Natour: Services 3, 4, 9

Every service here is **independent**: it has its own Flask app, port, SQLite database, tests and README. Services never read each other's tables; they only interact through REST calls. All routes use the `/muhammadalnatour` prefix.

| Service | Folder | Port |
|---|---|---|
| 3. Incident Management | `service3-incidents/` | 5003 |
| 4. Threat Intelligence | `service4-threats/` | 5004 |
| 9. Security Playbook and Response Automation | `service9-playbooks/` | 5009 |

`shared/` holds the clients for Sandra Fawaz's services, used by all three: `identity.py` (Service 1), `audit.py` (Service 5), `auth.py` (the `roles_allowed` decorator).

## Communication with other services

| From | To | Call | Why |
|---|---|---|---|
| 3, 4, 9 | Service 1 (5001) | Verify JWT locally with `JWT_SECRET`, then `GET /users/{username}` | Authenticate the caller; reject deleted or suspended accounts immediately |
| 3, 9 | Service 1 | `GET /users` | Check an assignee exists, is Active and has the right role |
| 3, 4, 9 | Service 5 (5005) | `POST /logs` | Record creates, changes, and every authentication/permission failure |

Service-to-service calls use a **service account**, `svc_muhammadalnatour`, an Administrator registered in Service 1. Service 5 only accepts logs from administrators, so a request made by an analyst or employee cannot write its own audit record. If Service 5 is down, events wait in each service's `audit_outbox` table and are re-sent before the next event.

Planned next: Service 3 → Service 2 (asset exists), Service 3 → Service 9 (suggest playbook), Service 3 → Service 4 (indicator lookup).

## Configuration

All five services must share the same `JWT_SECRET`.

| Variable | Used by | Example |
|---|---|---|
| `JWT_SECRET` | 1, 5, 3, 4, 9 | a random string of at least 32 characters |
| `DATABASE_PATH`, `SEED_PASSWORD` | 1, 5 | see Service 1 |
| `IDENTITY_URL` / `AUDIT_URL` | 3, 4, 9 | `http://127.0.0.1:5001` / `http://127.0.0.1:5005` (defaults) |
| `SERVICE_USERNAME` / `SERVICE_PASSWORD` | 3, 4, 9 | `svc_muhammadalnatour` / its password |

## Run everything

From the repository root, once Services 1 and 5 are in the same checkout:

```powershell
powershell -ExecutionPolicy Bypass -File muhammadalnatour\run_all.ps1
```

The script asks for a password, uses it for the seeded Service 1 users and the service account, creates each service's virtual environment on first run, and starts Services 1, 5, 3, 4 and 9 in separate windows.

## Postman

`postman/MuhammadAlNatour.postman_collection.json`:

1. Create a local environment with `demo_password` set to the same password. Do not commit it.
2. Run **0 Setup - Service 1 login** first. It logs in every role, saves `token_*` and `user_id_*`, and registers `seed_analyst2` and the service account (409 on later runs is expected).
3. Run each service folder top to bottom. Each one ends by checking that its audit events reached Service 5.

Command line (all folders): `npx newman run postman/MuhammadAlNatour.postman_collection.json --env-var demo_password=YOUR_PASSWORD`

Regenerate the collection with `python postman/build_collection.py postman/MuhammadAlNatour.postman_collection.json`.

## Tests

From each service folder: `python -m unittest discover -s tests -v`. From `muhammadalnatour/`: `python -m unittest discover -s shared/tests -t .`. Unit tests use test doubles for Services 1 and 5 (`shared/testing.py`), so they run without the other services.
