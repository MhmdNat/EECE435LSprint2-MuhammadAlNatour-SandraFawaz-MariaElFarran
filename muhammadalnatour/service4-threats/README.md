# Service 4: Threat Intelligence (Muhammad Al Natour)

Python/Flask + SQLite. All routes use the `/muhammadalnatour` prefix. Runs on port **5004**.

## Run locally

```bash
python -m venv .venv
# Windows: .venv\Scripts\activate    macOS/Linux: source .venv/bin/activate
python -m pip install -r requirements.txt
python -m flask --app app init-db
python -m flask --app app seed-demo-users
python app.py
```

`seed-demo-users` asks for a password (at least 12 characters), stored only as a salted hash. Demo accounts: `muhammad_admin` (Administrator, id 1), `demo_analyst` (Analyst, 2), `demo_employee` (Employee, 3), `demo_auditor` (Auditor, 4).

## Postman

Use the folder **Service 4 - Threat Intelligence** in `../postman/MuhammadAlNatour.postman_collection.json`, with `demo_password` set in a local environment. Run **1 Authentication** → **2 Threat indicators** → **3 Error handling**. Logins and creates save `s4_*` variables automatically. Threat values are generated per run, so the folder can be re-run without hitting the duplicate rule.

Command line, from `muhammadalnatour/`: `npx newman run postman/MuhammadAlNatour.postman_collection.json --folder "Service 4 - Threat Intelligence (port 5004)" --env-var demo_password=YOUR_PASSWORD`

## API reference

| API | Method and path | Allowed roles | Success |
|---|---|---|---|
| Local login | `POST /dev/login` | anyone | 200 |
| Add threat | `POST /threats` | Admin | 201 |
| List threats | `GET /threats` | Admin, Analyst, Auditor | 200 |
| Get threat | `GET /threats/{id}` | Admin, Analyst, Auditor | 200 |
| Search threats | `GET /threats/search` | Admin, Analyst, Auditor | 200 |
| Update threat | `PUT /threats/{id}` | Admin | 200 |
| Delete threat | `DELETE /threats/{id}` | Admin | 200 |

Employees have no access. The Service 4 permission table omits search for auditors, but the auditor role description explicitly grants "Search threat indicators", so search is allowed for auditors.

### Create

```json
{
  "threat_type": "IP Address",
  "threat_value": "185.220.101.4",
  "description": "Tor exit node seen brute-forcing VPN logins",
  "severity": "High",
  "source": "AbuseIPDB"
}
```

All five fields are required. `created_by` and `date_added` are set by the server.

- Types: `IP Address`, `Domain`, `File Hash`, `Malware Signature`, `Other`
- Severity: `Low`, `Medium`, `High`, `Critical`

### Validation by type

| Type | Rule | Stored as |
|---|---|---|
| IP Address | Valid IPv4 or IPv6 | Canonical form (`2001:0db8::0001` → `2001:db8::1`) |
| Domain | Labels of letters/digits/hyphens, alphabetic TLD, ≤ 253 chars | Lower case, trailing dot removed |
| File Hash | Hex MD5 (32), SHA-1 (40) or SHA-256 (64) | Lower case |
| Malware Signature / Other | Non-empty text ≤ 255 chars | As given (trimmed) |

**Uniqueness:** the pair (`threat_type`, `threat_value`) is unique, enforced in the API (409 with the existing ID) and by a `UNIQUE` constraint. Values are normalised first, so `EVIL.com` and `evil.com.` count as the same domain. The same value under a different type is allowed.

### Update

`PUT /threats/{id}` accepts any of `description`, `severity`, `source`; omitted fields keep their values. `threat_type` and `threat_value` are immutable (400): changing them would create a different indicator, so delete and re-add instead.

### Search

Query parameters `threat_type`, `threat_value`, `severity`, `source` are all optional and combine with AND. `threat_type`/`severity` are exact and validated. `threat_value`/`source` are case-insensitive literal substrings (`%` and `_` are not wildcards). No match returns 200 with `count: 0`. Unknown, empty or repeated parameters return 400.

### Responses

- Create/update: `{"status": "success", "message": "...", "data": <threat>}`
- List/search: `{"status": "success", "count": n, "data": [<threat>, ...]}`
- Delete: `{"status": "success", "message": "Threat indicator deleted", "deleted_id": n}`
- Threat object: `id, threat_type, threat_value, description, severity, source, created_by, date_added, updated_at`

### Errors

All errors use `{"status": "error", "message": "..."}`.

| Code | Meaning |
|---|---|
| 400 | Missing/unknown fields, invalid type/severity, bad IP/domain/hash format, read-only field on update, bad search |
| 401 | Missing, invalid or expired token; failed login; inactive/suspended account |
| 403 | Role not allowed |
| 404 | Threat not found, or unknown route |
| 409 | Duplicate threat type + value |
| 415 | Body sent without a JSON Content-Type |
| 500 | Unexpected server error; no internal details returned |

## Design

- `ThreatInput` validates and normalises input; `ThreatRepository` handles persistence and search; `app.py` holds routes and authorization. SQL values are always bound with placeholders, and column names come only from fixed allowlists.
- Create, update and delete are written to the append-only `logs` table (a trigger blocks updates), as are failed logins and permission denials.

## Integration still to do

- Replace `/dev/login` and the local `users` table with Service 1 token verification.
- Send audit events to Service 5 instead of the local `logs` table.
- Let Service 3 query indicators during incident investigation (planned lookup endpoint).

## Tests

```bash
python -m unittest discover -s tests -v
```

AI assistance: developed with help from Claude (Anthropic). Record the extent of AI use in the report.
