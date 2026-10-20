# Service 7 — Vulnerability Management (Maria El Farran)

Flask backend for all six required vulnerability APIs, with a Postman collection and tests. All routes include `/mariaelfarran`. This is an AI-assisted reference implementation: review/adapt it, understand it, and disclose AI assistance as your assignment requires. Example findings and CVE-format identifiers in Postman are local test inputs, not verified findings or claims that those identifiers are assigned CVEs.

## Run on your Mac

Keep this folder beside `service2-mariaelfarran`. Service 7 reuses the **existing** Service 2 SQLite database, accounts, assets, sessions, and audit logs. Do not create or seed another set of accounts.

Terminal 1, inside your original Service 2 folder:

```bash
source .venv/bin/activate
python -m flask --app app run --host 127.0.0.1 --port 5002
```

Terminal 2, inside `service7-mariaelfarran`:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python -m flask --app app init-db
python -m flask --app app run --host 127.0.0.1 --port 5007
```

`init-db` only adds `vulnerabilities` and `vulnerability_history`; it preserves existing Service 2 data. If the database is elsewhere, set its absolute path before initialization/startup:

```bash
export SECURITY_DATABASE="/ABSOLUTE/PATH/TO/service2-mariaelfarran/instance/assets.sqlite3"
```

The default asset API is `http://127.0.0.1:5002`. Override with `ASSET_BASE_URL` if necessary. All services here run on loopback for local development. Service 6 is not used.

## Postman

Import `postman/Service7-MariaElFarran.postman_collection.json`. Select your existing **Maria Service 2 Local** environment; `demo_password` already contains your local password. All Service 7 tokens/IDs use separate `s7_` variables. No password or token is included in the downloadable collection.

Run requests in numeric order **once**. Requests 01–04 log in the administrator, analyst, employee and auditor. The create requests save returned IDs automatically. Default example assets are 1 (Finance Main Server) and 2 (HR Laptop); replace IDs with your real ones if different. Repeating creation with the same CVE/asset returns 409: edit the test identifier or use the existing record.

Base URL: `http://127.0.0.1:5007/mariaelfarran`.

| Method / path | Permission | Success |
|---|---|---|
| POST `/dev/login` | Existing local accounts | 200 |
| POST `/vulnerabilities` | Administrator | 201 |
| GET `/vulnerabilities` | Administrator, Analyst, Auditor | 200 |
| GET `/vulnerabilities/{id}` | Administrator, Analyst, Auditor | 200 |
| PUT `/vulnerabilities/{id}` | Administrator, Analyst | 200 |
| GET `/vulnerabilities/search` | Administrator, Analyst, Auditor | 200 |
| DELETE `/vulnerabilities/{id}` | Administrator | 200 |
| GET `/vulnerabilities/{id}/history` | Administrator, Analyst, Auditor | 200 |

Employees have no access to vulnerability APIs. Auditors cannot modify data; analysts cannot create/delete vulnerabilities. Protected routes accept Service 1 tokens. Audit events (vulnerability creation, update and deletion, and every denied request as `Unauthorized access attempts`) are kept in the local `logs` table and also sent to Service 5 (`POST /logs`) through `service5_audit.py`. Events wait in `audit_outbox` until Service 5 accepts them. Set `SERVICE_USERNAME` / `SERVICE_PASSWORD` to a Service 1 administrator account (the service account); `IDENTITY_URL` and `AUDIT_URL` default to `http://127.0.0.1:5001` and `http://127.0.0.1:5005`. The related service is `Vulnerability Management Service`.

## Request and response formats

Create requires all seven fields below. Status defaults to Open; a new record cannot start in another status.

```json
{
  "title": "Lab test - server remediation",
  "description": "Sample vulnerability for local workflow testing; not a verified finding.",
  "cve_identifier": "CVE-2026-10001",
  "cvss_score": 9.5,
  "severity_level": "Critical",
  "affected_asset_id": 1,
  "discovery_source": "Manual lab test"
}
```

Create/update responses: `{"status":"success","message":"...","data":{...}}`. Records contain `id`, all create fields, `status`, `created_at`, `updated_at`, and `resolution_date`. The create response also provides a Location header.

List/search: `{"status":"success","count":3,"data":[...]}`. The number shown is illustrative; actual counts come from your database. Specific GET: `{"status":"success","data":{...}}`. DELETE returns `status`, `message`, and `deleted_id`. History returns snapshots and actor IDs, and survives deletion.

PUT accepts a non-empty subset of `description`, `severity_level`, `status`, `cvss_score`, and `resolution_date`. Omitted fields retain their values. Title, CVE, asset and discovery source are immutable in this version, matching the assignment's listed update fields.

### Lifecycle and dates

```text
Open → Under Investigation → In Progress → Resolved → Closed
```

A status can remain unchanged while other fields are edited. Skipping, reversing, or reopening is rejected with 400. The server automatically sets `resolution_date` when moving to Resolved and keeps it when closing. An explicit resolution date is accepted only for Resolved/Closed records, must include a timezone, and must be between the creation timestamp and now. UTC timestamps are stored consistently. State validation and update run within a SQLite write transaction to prevent concurrent requests from bypassing transitions.

### Validation

- Required text fields reject blank/non-string values; descriptions have a 4000-character limit; other text fields 255.
- CVE format is `CVE-YYYY-NNNN` with at least four final digits; letters are normalized to uppercase. This checks syntax, not existence in the CVE catalog.
- CVSS is a finite JSON number from 0 through 10. Boolean/string values are rejected.
- Severity is Low, Medium, High or Critical, stored as text with an SQL CHECK constraint. It is an independently entered assessment; this project does not calculate a CVSS vector or automatically derive severity.
- The affected asset must be a positive integer ID. Service 7 calls Service 2's actual GET asset API using the authenticated bearer token, then relies on an SQL foreign key for integrity.
- A CVE/asset pair is unique (a chosen deduplication rule); the same CVE may affect different assets.
- Unknown fields and invalid dates/statuses are rejected. SQL values use placeholders.

### Search

All search filters are exact matches; combinations use AND:

```text
/vulnerabilities/search?cve_identifier=CVE-2026-10001
/vulnerabilities/search?severity_level=High
/vulnerabilities/search?affected_asset_id=1
/vulnerabilities/search?status=Under%20Investigation
/vulnerabilities/search?severity_level=High&affected_asset_id=1
```

No match returns 200 with `count:0,data:[]`. Unsupported, repeated or invalid parameters return 400. No pagination is implemented for this small lab dataset.

### Errors

Errors consistently use `{"status":"error","message":"..."}`. Codes: 400 invalid input/transition, 401 missing/invalid/expired login, 403 forbidden role, 404 absent record/unmatched URL, 409 duplicate/foreign-key conflict, 413 oversized body, 415 non-JSON body, 502 invalid/rejected asset-service response, 503 unavailable service/database, 500 unexpected error without internal details.

## Database and evidence

The schema adds a real FK `vulnerabilities.affected_asset_id → assets.id ON DELETE RESTRICT`. Existing Service 2 has SQLite foreign keys enabled, so it will reject deleting an asset referenced by a vulnerability. Each asset can have many vulnerabilities. The shared authentication and asset database is a deliberate local integration choice; a future independent-database architecture needs service-based identity/reference management.

Run `python -m unittest discover -s tests -v` inside this folder for temporary-database developer checks. These tests are not screenshot evidence.

To capture your database evidence, open the shared database:

```bash
sqlite3 ../service2-mariaelfarran/instance/assets.sqlite3
```

**Type each dot command separately and press Return**:

```text
.headers on
```

```text
.mode column
```

```text
.schema vulnerabilities
```

Then run SQL statements separately:

```sql
PRAGMA foreign_key_list(vulnerabilities);
SELECT id,title,cve_identifier,cvss_score,severity_level,affected_asset_id,status,resolution_date FROM vulnerabilities;
SELECT vulnerability_id,actor_id,action,created_at FROM vulnerability_history;
SELECT user_id,action,description,related_service FROM logs WHERE related_service='Vulnerability Management Service';
```

Screenshot the query and actual rows. Caption every screenshot with **Maria El Farran — [API/database action and what it proves]**. Capture inserts before deletion, the before/after update, all four filters, skipped transition rejection, each lifecycle stage, automatic resolution timestamp, permission denials and successful deletion. Current screenshots/captions are delivered separately after actual execution. Do not screenshot authentication sessions/password hashes. No database file is bundled because it contains credentials/sessions.

## Commit to the team repository

From the `work` folder used for Service 2, copy the reviewed code while excluding local secrets:

```bash
rsync -av --exclude='.venv/' --exclude='__pycache__/' --exclude='instance/' --exclude='.env' \
  ../outputs/service7-mariaelfarran/ team-project/service7-mariaelfarran/
cd team-project
git status
git branch --show-current
```

If you are still on your Service 2 branch and want a separate Service 7 branch:

```bash
git switch -c mariaelfarran/service7-vulnerabilities
```

The new branch includes your existing Service 2 commit. If it already exists, switch to it instead. Check your Git identity, then:

```bash
git config user.name
git config user.email
git add service7-mariaelfarran
git diff --cached --stat
git commit -m "Implement vulnerability management and lifecycle validation (Maria El Farran)"
git push -u origin mariaelfarran/service7-vulnerabilities
```

Do not recreate history or backdate commits. This package has not been committed/pushed automatically. Capture your actual GitHub commit history and changed files after pushing. Do not commit live databases, `.venv`, tokens, passwords or exported Postman environments. Include Service 7 API/design explanations, captions, actual database evidence and AI-use disclosure in the common report.
