# Muhammad Al Natour: Services 3, 4, 9

Every service here is **independent**: it has its own Flask app, port, SQLite database, tests and README. Services never read each other's tables; they only interact through REST calls. All routes use the `/muhammadalnatour` prefix.

| Service | Folder | Port |
|---|---|---|
| 3. Incident Management | `service3-incidents/` | 5003 |
| 4. Threat Intelligence | `service4-threats/` | 5004 |
| 9. Security Playbook and Response Automation | `service9-playbooks/` | 5009 |

`shared/` holds the clients for the other services: `identity.py` (Service 1), `audit.py` (Service 5), `auth.py` (the `roles_allowed` decorator), used by all three; `assets.py` (Service 2) and `notifications.py` (Service 8), used by Service 3.

## Communication with other services

| From | To | Call | Why |
|---|---|---|---|
| 3, 4, 9 | Service 1 (5001) | Verify JWT locally with `JWT_SECRET`, then `GET /users/{username}` | Authenticate the caller; reject deleted or suspended accounts immediately |
| 3, 9 | Service 1 | `GET /users` | Check an assignee exists, is Active and has the right role |
| 3, 4, 9 | Service 5 (5005) | `POST /logs` | Record creates, changes, and every authentication/permission failure |
| 3 | Service 2 (5002) | `GET /mariaelfarran/assets/{id}` | Reject incidents whose affected asset does not exist |
| 3 | Service 8 (5008) | `POST /notifications` | Tell the analyst an incident was assigned to them (`Incident Assignment`) |

Service-to-service calls use a **service account**, `svc_muhammadalnatour`, an Administrator registered in Service 1. Service 5 only accepts logs from administrators, so a request made by an analyst or employee cannot write its own audit record. If Service 5 is down, events wait in each service's `audit_outbox` table and are re-sent before the next event; Service 3's notifications work the same way through `notification_outbox`. Service 2 still has its own local login, so Service 3 signs in there with `ASSET_USERNAME`/`ASSET_PASSWORD`.

Planned next: Service 3 → Service 9 (suggest playbook), Service 3 → Service 4 (indicator lookup).

## Configuration

All the services started together must share the same `JWT_SECRET`.

| Variable | Used by | Example |
|---|---|---|
| `JWT_SECRET` | 1, 5, 3, 4, 9 | a random string of at least 32 characters |
| `DATABASE_PATH`, `SEED_PASSWORD` | 1, 5 | see Service 1 |
| `IDENTITY_URL` / `AUDIT_URL` | 3, 4, 9 | `http://127.0.0.1:5001` / `http://127.0.0.1:5005` (defaults) |
| `SERVICE_USERNAME` / `SERVICE_PASSWORD` | 3, 4, 9 | `svc_muhammadalnatour` / its password |
| `ASSET_URL`, `ASSET_USERNAME` / `ASSET_PASSWORD` | 3 | `http://127.0.0.1:5002/mariaelfarran` (default), `maria_admin` / its Service 2 password |
| `NOTIFICATION_URL` | 3 | `http://127.0.0.1:5008` (default) |
| `AUDIT_ADMIN_USERNAME` | 1, 8 | `seed_admin` (an Active administrator; Services 1 and 8 send their own audit events as this user) |

## Run everything

From the repository root (main contains Services 1, 2, 5 and 8 as well):

```powershell
powershell -ExecutionPolicy Bypass -File muhammadalnatour\run_all.ps1
```

The script asks for a password, uses it for the seeded Service 1 users and the service account, creates each service's virtual environment on first run, seeds Service 2's demo users with the same password, and starts Services 1, 5, 8, 2, 3, 4 and 9 in separate windows.

## Postman

`postman/MuhammadAlNatour.postman_collection.json`:

1. Create a local environment with `demo_password` set to the same password. Do not commit it.
2. Run **0 Setup - Service 1 login** first. It logs in every role, saves `token_*` and `user_id_*`, registers `seed_analyst2` and the service account (409 on later runs is expected), then logs in to Service 2 and creates the two assets the incidents refer to.
3. Run each service folder top to bottom. Each one ends by checking that its audit events reached Service 5.

Command line (all folders): `npx newman run postman/MuhammadAlNatour.postman_collection.json --env-var demo_password=YOUR_PASSWORD`

Regenerate the collection with `python postman/build_collection.py postman/MuhammadAlNatour.postman_collection.json`.

## Tests

From each service folder: `python -m unittest discover -s tests -v`. From `muhammadalnatour/`: `python -m unittest discover -s shared/tests -t .`. Unit tests use test doubles for Services 1 and 5 (`shared/testing.py`), so they run without the other services.
