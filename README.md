# Sprint 1: Services 1, 5 and 8

Author: Sandra Fawaz

Three separate Flask processes share one SQLite database:

| Service | Purpose | Base URL |
| --- | --- | --- |
| 1 | Users, login and identity management | `http://127.0.0.1:5001` |
| 5 | Security audit logs | `http://127.0.0.1:5005` |
| 8 | Notifications and alerts | `http://127.0.0.1:5008` |

## 1. Install and initialize

Run all commands from the repository root, which contains `service1`, `service5`, `service8` and `requirements.txt`.

```powershell
# Create the virtual environment only if it does not already exist.
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt

$env:DATABASE_PATH = Join-Path (Get-Location).Path 'database.db'
python -m service1.database
python -m service5.database
python -m service8.database
```

These commands create missing `users`, `logs` and `notifications` tables without changing existing rows. **Starting an app does not create its tables.** Plain table creation does not seed accounts.

## 2. Configure each terminal

Open three PowerShell terminals in the repository root. Run this block in **each terminal before starting its service**:

```powershell
.\.venv\Scripts\Activate.ps1
$env:DATABASE_PATH = Join-Path (Get-Location).Path 'database.db'
$env:JWT_SECRET = [System.Net.NetworkCredential]::new('', (Read-Host 'Shared JWT secret' -AsSecureString)).Password
$env:AUDIT_ADMIN_USERNAME = 'sandra_admin'
```

- Use the **same secret and database file** for all services. Keep your existing secret when restarting; changing it invalidates existing tokens.
- Without `DATABASE_PATH`, the default is repository-root `database.db`. Relative paths resolve from that root. SQLite connections have a five-second timeout.
- Services 1 and 8 require `AUDIT_ADMIN_USERNAME` to name an existing **Active Security Administrator**, such as `sandra_admin`. Service 5 does not use this variable.
- Set variables again in new terminals. `config.example.env` is **not loaded automatically**.

### Fresh database: test accounts

If no administrator exists, run the opt-in test-account command after choosing the database path:

```powershell
$env:SEED_PASSWORD = [System.Net.NetworkCredential]::new('', (Read-Host 'Test-account password (12+ characters)' -AsSecureString)).Password
python -m service1.database --seed-test-users
Remove-Item Env:SEED_PASSWORD
```

It creates six test accounts, including Active administrator `seed_admin`, and skips existing usernames or emails. Set `$env:AUDIT_ADMIN_USERNAME = 'seed_admin'` in the Service 1 and 8 terminals for this setup. Seeding never runs automatically or changes existing accounts.

## 3. Start the services

After configuring each terminal, run one command per terminal, in this order:

```powershell
# Terminal 1: start audit logging first.
python -m service5.app
```

```powershell
# Terminal 2: users and login.
python -m service1.app
```

```powershell
# Terminal 3: notifications.
python -m service8.app
```

Keep all three running; **Ctrl+C** stops a service. Services 5 and 8 use `import service1.auth as auth`. Run from the repository root with `python -m`; no `sys.path` changes are needed.

## 4. Use Postman

Send `POST http://127.0.0.1:5001/users/login` with JSON fields `identifier` (username or email) and `password`, and `Content-Type: application/json`.

Copy `data.token` into Postman's **Authorization > Bearer Token** for protected requests. Tokens expire after one hour. Each service enforces current account status, roles and ownership.

Route families are `/users`, `/logs` and `/notifications`, respectively. Notifications are created through the API; there are no automatic notification triggers.

## 5. Option A: why Service 1 can return 500

Services 1 and 8 send audit records using HTTP `POST http://127.0.0.1:5005/logs`, with a five-second timeout. They create and automatically refresh an internal administrator token in-process, without an HTTP login request or an audit entry for token creation.

For an audited action, the order is:

**Perform action -> commit and close SQLite connection -> send audit record -> return success.**

Under the approved **Option A**, if the audit write fails, the client receives HTTP **500**:

```json
{"status":"error","message":"An unexpected server error occurred"}
```

**The action may already be committed and is not rolled back.** Login may update `last_login_date`, or registration may create a user, despite returning 500. Check the resulting state before retrying a write.

Common causes:

- Service 5 is stopped or cannot be reached on port 5005.
- `AUDIT_ADMIN_USERNAME` is missing, or its account is missing, inactive, suspended or not a Security Administrator.
- Services use different `JWT_SECRET` values or database files.
- The `logs` table was not initialized, or SQLite is locked by an unsaved database-editor transaction.

Authentication and permission failures are also audited, so an intended **401 or 403 can become 500** if logging fails. Successful reads without audit writes do not depend on Service 5 in this way. **Service 8 uses the same Option A behavior.**

Inspect the Service 5 terminal when diagnosing failures: a successful `POST /logs` returns **201**. Our earlier fixes were selecting the valid `sandra_admin` audit account and initializing the missing `logs` table.
