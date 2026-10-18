-- Service 4: Threat Intelligence (Muhammad Al Natour).
-- users/auth_sessions/logs are local integration scaffolding until Services 1 and 5 are wired in.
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
CREATE TABLE IF NOT EXISTS threats (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    threat_type TEXT NOT NULL CHECK(threat_type IN
        ('IP Address','Domain','File Hash','Malware Signature','Other')),
    -- Stored normalised (canonical IP, lower-case domain/hash) so the UNIQUE rule catches variants.
    threat_value TEXT NOT NULL CHECK(length(trim(threat_value)) > 0),
    description TEXT NOT NULL CHECK(length(trim(description)) > 0),
    severity TEXT NOT NULL CHECK(severity IN ('Low','Medium','High','Critical')),
    source TEXT NOT NULL CHECK(length(trim(source)) > 0),
    created_by INTEGER NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    date_added TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    UNIQUE(threat_type, threat_value)
);
CREATE TABLE IF NOT EXISTS logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER REFERENCES users(id),
    action TEXT NOT NULL,
    description TEXT NOT NULL,
    severity_level TEXT NOT NULL CHECK(severity_level IN ('Information','Warning','Error','Critical')),
    related_service TEXT NOT NULL DEFAULT 'Threat Intelligence',
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);
CREATE TRIGGER IF NOT EXISTS logs_no_update BEFORE UPDATE ON logs
BEGIN SELECT RAISE(ABORT, 'Audit records cannot be modified'); END;
