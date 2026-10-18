-- Service 3: Incident Management (Muhammad Al Natour).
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
CREATE TABLE IF NOT EXISTS incidents (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    title TEXT NOT NULL CHECK(length(trim(title)) > 0),
    description TEXT NOT NULL CHECK(length(trim(description)) > 0),
    category TEXT NOT NULL CHECK(category IN
        ('Malware','Unauthorized Access','Phishing','Data Leakage','Account Compromise',
         'Denial of Service','Other')),
    severity TEXT NOT NULL CHECK(severity IN ('Low','Medium','High','Critical')),
    reporter_id INTEGER NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    -- Assets are owned by Service 2, so this is a cross-service reference without a local FK.
    affected_asset_id INTEGER,
    assigned_analyst_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
    status TEXT NOT NULL DEFAULT 'Open' CHECK(status IN
        ('Open','Under Investigation','Mitigated','Resolved','Closed')),
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    resolved_at TEXT
);
CREATE TABLE IF NOT EXISTS investigation_notes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_id INTEGER NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
    analyst_id INTEGER NOT NULL REFERENCES users(id),
    content TEXT NOT NULL CHECK(length(trim(content)) > 0),
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);
CREATE TABLE IF NOT EXISTS incident_status_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_id INTEGER NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
    from_status TEXT,
    to_status TEXT NOT NULL,
    changed_by INTEGER NOT NULL REFERENCES users(id),
    changed_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);
CREATE INDEX IF NOT EXISTS idx_notes_incident ON investigation_notes(incident_id);
CREATE INDEX IF NOT EXISTS idx_history_incident ON incident_status_history(incident_id);
CREATE TABLE IF NOT EXISTS logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER REFERENCES users(id),
    action TEXT NOT NULL,
    description TEXT NOT NULL,
    severity_level TEXT NOT NULL CHECK(severity_level IN ('Information','Warning','Error','Critical')),
    related_service TEXT NOT NULL DEFAULT 'Incident Management',
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);
CREATE TRIGGER IF NOT EXISTS logs_no_update BEFORE UPDATE ON logs
BEGIN SELECT RAISE(ABORT, 'Audit records cannot be modified'); END;
