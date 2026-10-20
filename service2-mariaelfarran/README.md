# Service 2: Asset Management (Maria El Farran)

Python/Flask + SQLite implementation and learning reference for Sprint I. All routes use `/mariaelfarran`. Only Service 2 is implemented here; Services 6 and 7 are later work.

**Read this before integration:** the team repository could not be read because GitHub required authentication. This is a standalone service, not a verified patch for the team's existing application. Review the code, adapt it to your project, and be prepared to explain it. Your assignment explicitly disallows copying a complete AI solution and requires disclosure of AI use. Use this package as a reference while developing your own implementation. All submitted screenshots must come from your own running system. No screenshots or student commit history are supplied.

## 1. Run on your Mac in VS Code

Copy this entire folder into your local team repository as `service2-mariaelfarran`. In VS Code, open that folder and choose **Terminal → New Terminal**. Run these commands from the service folder:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python -m flask --app app init-db
python -m flask --app app seed-demo-users
python -m flask --app app run --host 127.0.0.1 --port 5002
```

The seed command asks for a password twice. Choose your own local password of at least 12 characters. It is hidden as you type. The four demo accounts share that password. It is stored as a salted hash, never plain text. No default credentials are embedded in the code. Existing accounts are left unchanged if seeding is repeated.

| Username | Role | User ID |
|---|---|---|
| `maria_admin` | Security Administrator | 1 |
| `demo_analyst` | Security Analyst | 2 |
| `demo_employee` | Regular Employee/User | 3 |
| `demo_auditor` | Auditor | 4 |

These IDs are for a fresh local demo database only. Check actual owner IDs if integrating into an existing database. On later runs, activate `.venv` and start Flask; do not recreate the database. Stop the server with Control+C. A browser visit to `/` returns 404 because this is a backend with no homepage.

If port 5002 is occupied, use port 5003 and change `base_url` in Postman to `http://127.0.0.1:5003`.

## 2. Run the Postman collection

1. Import `postman/Service2-MariaElFarran.postman_collection.json` into Postman.
2. Create and select a local environment named **Maria Service 2 Local**.
3. Add `demo_password` with the password you chose. Keep it local/private. Do not export or commit this environment.
4. Send requests in numeric order, starting with the four logins. Each successful login saves its token automatically in the active environment.
5. The three create requests save the returned IDs automatically. Later requests reference those IDs. Do not replace IDs with guessed numbers.
6. Use **Send** individually for screenshots. You can also run the entire collection to check expected status codes.

Login URL: `POST http://127.0.0.1:5002/mariaelfarran/dev/login`

```json
{"username": "maria_admin", "password": "YOUR_LOCAL_PASSWORD"}
```

The login response contains `data.access_token`. Protected requests use **Authorization → Bearer Token** with `{{token_admin}}`, `{{token_analyst}}`, `{{token_employee}}`, or `{{token_auditor}}`. The collection already sets this on each request. Tokens expire after one hour; log in again when needed.

The collection contains request bodies, descriptions, assertions, role examples, and validation failures, but no fabricated response examples. Re-running the collection creates three additional assets and deletes the new disposable third asset. Existing assets are preserved. Capture database insertion screenshots before sending the delete request.

## 3. Asset API reference

Base: `http://127.0.0.1:5002/mariaelfarran`

| API | Method and path | Allowed roles | Success |
|---|---|---|---|
| Add asset | `POST /assets` | Administrator | 201 |
| Update asset | `PUT /assets/{id}` | Administrator | 200 |
| Delete asset | `DELETE /assets/{id}` | Administrator | 200 |
| List all assets | `GET /assets` | Administrator, Auditor | 200 |
| Get asset | `GET /assets/{id}` | Administrator, Analyst, Auditor | 200 |
| Search assets | `GET /assets/search` | Administrator, Analyst, Auditor | 200 |
| Get asset history (additional) | `GET /assets/{id}/history` | Administrator, Auditor | 200 |

Employees have no access. Analysts do not have list-all access, following Service 2's explicit permission table. All denied authentication/permission attempts and every asset change are audited. Audit events (asset/vulnerability creation, update and deletion, and every denied request as `Unauthorized access attempts`) are kept in the local `logs` table and also sent to Service 5 (`POST /logs`) through `service5_audit.py`. Events wait in `audit_outbox` until Service 5 accepts them. Set `SERVICE_USERNAME` / `SERVICE_PASSWORD` to a Service 1 administrator account (the service account); `IDENTITY_URL` and `AUDIT_URL` default to `http://127.0.0.1:5001` and `http://127.0.0.1:5005`.

### Create request

```json
{
  "asset_name": "Finance Server",
  "asset_type": "Server",
  "ip_address": "192.168.1.10",
  "operating_system": "Ubuntu 24.04",
  "department": "Finance",
  "owner_id": 1,
  "location": "Beirut / Server Room",
  "criticality_level": "Critical",
  "status": "Active"
}
```

Required: `asset_name`, `asset_type`, `ip_address`, `department`, `owner_id`, `criticality_level`. `operating_system` and `location` are optional and nullable. `status` defaults to `Active`.

Types: `Server`, `Workstation`, `Database`, `Application`, `Network Device`, `Cloud Resource`. These are the chosen vocabulary based on the assignment examples. Criticality: `Low`, `Medium`, `High`, `Critical`. Status: `Active`, `Inactive`, `Under Maintenance`. Values are case-sensitive. IPv4 and IPv6 are accepted. Owner must be an existing integer user ID. Unknown fields, empty strings, invalid enums and invalid IPs are rejected. Name and IP uniqueness are not imposed because the specification does not require them.

Create response: `{ "status": "success", "message": "Asset created", "data": <asset object> }`, with a `Location` header. Asset object fields: `id`, all nine input fields, `created_at`, `updated_at`. Timestamps use UTC.

### Update request

`PUT /assets/{id}` accepts a non-empty JSON object containing fields to change. This project uses merge-style PUT: omitted fields retain their current values. Example:

```json
{
  "asset_name": "Finance Main Server",
  "owner_id": 2,
  "department": "IT",
  "criticality_level": "High",
  "status": "Under Maintenance"
}
```

Response: `{ "status": "success", "message": "Asset updated", "data": <updated asset object> }`.

### Reads, deletion and history

List/search: `{ "status": "success", "count": <integer>, "data": [<asset objects>] }`.

Get one: `{ "status": "success", "data": <asset object> }`.

Delete: `{ "status": "success", "message": "Asset deleted", "deleted_id": <integer> }`. A later GET returns 404. Deletion and history creation share a database transaction.

History: `{ "status": "success", "data": [<history rows>] }`. Each row has `id`, `asset_id`, `user_id`, `action`, `before_json`, `after_json`, `created_at`. Snapshots are JSON strings. History survives deletion; the history endpoint can retrieve it afterwards.

### Search query parameters

All five filters are optional. Multiple filters use AND. Name/department use literal case-insensitive substring matching; other filters use exact matching. Empty searches return all accessible assets, as the detailed Service 2 specification does not define an analyst asset-assignment restriction. If the team implements the overview's narrower “related asset” visibility, add incident/assignment checks before final integration.

```text
/assets/search?asset_name=Finance
/assets/search?asset_type=Server
/assets/search?ip_address=192.168.1.10
/assets/search?department=HR
/assets/search?criticality_level=Medium
/assets/search?department=IT&criticality_level=High
```

No match returns 200 with `count: 0` and `data: []`. Unsupported/repeated parameters and invalid filter values return 400. No pagination is implemented in this lab-sized version.

### Errors

All errors use `{ "status": "error", "message": "..." }`.

| Code | Meaning |
|---|---|
| 400 | Missing/invalid fields, malformed JSON, invalid search criteria |
| 401 | Missing, invalid, expired token; failed login or inactive/suspended account |
| 403 | Authenticated user's role lacks permission |
| 404 | Asset not found or URL does not match a route |
| 405 | HTTP method not supported for that URL |
| 409 | Database relationship/constraint conflict |
| 413 | Request larger than 16 KiB |
| 415 | JSON Content-Type required for request body |
| 500 | Unexpected server error; internal details are not returned |

## 4. Design you should understand

`AssetInput` validates input, `AssetRepository` performs database operations, and `app.py` defines HTTP routes. `database.py` opens a request-scoped SQLite connection and enables foreign keys. SQL values are bound with placeholders; dynamic column names come exclusively from fixed allowlists. This separates validation, persistence and HTTP concerns and uses classes for the asset model/repository.

`assets.owner_id` references `users.id`. Criticality/status/type are validated in Python and constrained in SQLite. `asset_history` keeps before/after snapshots for creation, updates, and deletion. `logs` records denied operations and failed logins; an SQL trigger prevents updates to logs. This local table is **not yet connected to the team's Security Audit Logging Service**.

Local authentication uses Werkzeug password hashing and opaque random bearer tokens. Only token hashes are stored in SQLite. The server checks token expiry, account status and the current database role for every protected request. Sending a claimed role in JSON or a custom header does not grant access. This local demo server runs on loopback; its authentication adapter is for development, with no login rate limiter or production deployment configuration.

## 5. Team integration still required

This standalone package is ready to run locally, but the following team-level requirements are not claimed as completed:

- Replace `/dev/login` and the local identity lookup with Service 1's verified identity/token mechanism. Reuse actual user IDs. Do not accept a role supplied by a caller. Avoid adding a second conflicting users table to the shared database.
- Done: audit events go to Service 5 through `service5_audit.py` (local outbox, Service 1 service account).
- Service 3 should link incidents to `assets.id`; Service 7 should link vulnerabilities to `assets.id`. With a shared database add foreign keys with `ON DELETE RESTRICT`, so referenced assets cannot be deleted. With independent databases provide authenticated lookup/link checks and coordinate deletion. Their schemas/API contracts were unavailable, so no fictitious incident/vulnerability tables are created here.
- Add analyst visibility checks against related incidents if that interpretation is required by your instructor.
- Include your team schema/architecture diagrams and document actual service communication in the common report. Your required project name remains the full team name specified by the assignment; this folder is only one service inside it.

## 6. Verify code and inspect your database

In a second VS Code terminal, from this folder:

```bash
source .venv/bin/activate
python -m unittest discover -s tests -v
sqlite3 instance/assets.sqlite3
```

Inside the SQLite prompt:

```sql
.headers on
.mode column
.schema assets
PRAGMA foreign_key_list(assets);
SELECT id, full_name, username, role, account_status FROM users;
SELECT id, asset_name, asset_type, ip_address, owner_id, department, criticality_level, status FROM assets ORDER BY id;
SELECT asset_id, action, before_json, after_json, created_at FROM asset_history ORDER BY id;
SELECT id, user_id, action, description, severity_level, created_at FROM logs ORDER BY id;
.quit
```

SQLite is available on many Macs. If `sqlite3` is unavailable, open `instance/assets.sqlite3` with your existing SQLite database viewer. Never show password hashes or authentication tokens in a database screenshot. Keep the database file local; commit the schema instead.

See `docs/EVIDENCE_AND_COMMITS.md` for the exact screenshot sequence, captions, and Git commands.

## References

- Flask database tutorial: https://flask.palletsprojects.com/en/stable/tutorial/database/
- Flask testing documentation: https://flask.palletsprojects.com/en/stable/testing/
- Werkzeug password hashing: https://werkzeug.palletsprojects.com/en/stable/utils/#werkzeug.security.generate_password_hash

AI assistance: This reference package was generated with Codex. Record the actual extent of AI use and your own modifications in the report; do not describe generated code as entirely self-written.
