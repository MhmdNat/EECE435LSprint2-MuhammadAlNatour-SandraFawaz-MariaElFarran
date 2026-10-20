-- Service 2: Maria El Farran. Local identity/audit tables are integration scaffolding.
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY,
    full_name TEXT NOT NULL,
    username TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL CHECK(role IN ('admin','analyst','employee','auditor')),
    account_status TEXT NOT NULL DEFAULT 'Active'
        CHECK(account_status IN ('Active','Inactive','Suspended'))
);
CREATE TABLE IF NOT EXISTS auth_sessions (
    token_hash TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    expires_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS assets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    asset_name TEXT NOT NULL CHECK(length(trim(asset_name)) > 0),
    asset_type TEXT NOT NULL CHECK(asset_type IN
        ('Server','Workstation','Database','Application','Network Device','Cloud Resource')),
    ip_address TEXT NOT NULL,
    operating_system TEXT,
    department TEXT NOT NULL,
    owner_id INTEGER NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    location TEXT,
    criticality_level TEXT NOT NULL CHECK(criticality_level IN ('Low','Medium','High','Critical')),
    status TEXT NOT NULL DEFAULT 'Active' CHECK(status IN ('Active','Inactive','Under Maintenance')),
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);
CREATE TABLE IF NOT EXISTS asset_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    asset_id INTEGER NOT NULL,
    user_id INTEGER NOT NULL, -- Service 1 actor id; independent of local owners.
    action TEXT NOT NULL,
    before_json TEXT,
    after_json TEXT,
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
    -- asset_id deliberately has no FK: history survives physical deletion.
);
CREATE TABLE IF NOT EXISTS logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER, -- Service 1 actor id, or NULL for an unverified identity.
    action TEXT NOT NULL,
    description TEXT NOT NULL,
    severity_level TEXT NOT NULL,
    related_service TEXT NOT NULL DEFAULT 'Asset Management',
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);
CREATE TRIGGER IF NOT EXISTS logs_no_update BEFORE UPDATE ON logs
BEGIN SELECT RAISE(ABORT, 'Audit records cannot be modified'); END;
-- Events waiting to be delivered to Service 5 (POST /logs); see service5_audit.py.
CREATE TABLE IF NOT EXISTS audit_outbox (id INTEGER PRIMARY KEY AUTOINCREMENT, payload TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')));
