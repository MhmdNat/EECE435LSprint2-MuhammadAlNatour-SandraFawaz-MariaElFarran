# Service 4: Threat Intelligence (Muhammad Al Natour)

Python/Flask + SQLite. All routes use the `/muhammadalnatour` prefix. Runs on port **5004**.

## Run

See [`../README.md`](../README.md) for configuration and how to start all services together. This service listens on port **5004**; its database path can be overridden with `THREAT_DATABASE`.

Authentication is done by **Service 1** (Sandra Fawaz): log in with `POST /users/login` there and send the returned JWT as `Authorization: Bearer <token>`.

## Postman

In `../postman/MuhammadAlNatour.postman_collection.json`, run folder **0 Setup - Service 1 login** first, then **Service 4 - Threat Intelligence (port 5004)** top to bottom. The last request checks that this service's audit events reached Service 5.

## API reference

| API | Method and path | Allowed roles | Success |
|---|---|---|---|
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
| 401 | Missing, invalid or expired token (checked against Service 1) |
| 403 | Account inactive/suspended in Service 1; role not allowed |
| 404 | Threat not found, or unknown route |
| 409 | Duplicate threat type + value |
| 415 | Body sent without a JSON Content-Type |
| 500 | Unexpected server error; no internal details returned |
| 503 | Service 1 or the service account is unavailable, so the request cannot be verified |

## Design

- `ThreatInput` validates and normalises input; `ThreatRepository` handles persistence and search; `app.py` holds routes and authorization. SQL values are always bound with placeholders, and column names come only from fixed allowlists.
- Tables: `threats`, plus `audit_outbox`. `created_by` is a Service 1 `user_id`.

## Tests

```bash
python -m unittest discover -s tests -v
```

AI assistance: developed with help from Claude (Anthropic). Record the extent of AI use in the report.

## Cross-service calls

- **Service 1**: every request: verify the JWT, then confirm the user is still Active (`GET /users/{username}`). 
- **Service 5**: creates, changes, and every authentication/permission failure are sent to `POST /logs` (queued in `audit_outbox` if Service 5 is down).
