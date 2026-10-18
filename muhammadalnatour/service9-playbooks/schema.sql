-- Service 9: Security Playbook and Response Automation (Muhammad Al Natour).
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
CREATE TABLE IF NOT EXISTS playbooks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE CHECK(length(trim(name)) > 0),
    description TEXT NOT NULL CHECK(length(trim(description)) > 0),
    -- Same vocabulary as Service 3 so incidents can be matched to playbooks.
    incident_category TEXT NOT NULL CHECK(incident_category IN
        ('Malware','Unauthorized Access','Phishing','Data Leakage','Account Compromise',
         'Denial of Service','Other')),
    severity TEXT NOT NULL CHECK(severity IN ('Low','Medium','High','Critical')),
    created_by INTEGER NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);
CREATE TABLE IF NOT EXISTS response_actions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    playbook_id INTEGER NOT NULL REFERENCES playbooks(id) ON DELETE CASCADE,
    action_description TEXT NOT NULL CHECK(length(trim(action_description)) > 0),
    step_number INTEGER NOT NULL CHECK(step_number > 0),
    status TEXT NOT NULL DEFAULT 'Pending' CHECK(status IN ('Pending','In Progress','Completed')),
    assigned_user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
    completed_at TEXT,
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    UNIQUE(playbook_id, step_number)
);
CREATE TABLE IF NOT EXISTS action_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    -- No FKs on purpose: execution history survives deletion of the playbook/action.
    action_id INTEGER NOT NULL,
    playbook_id INTEGER NOT NULL,
    from_status TEXT,
    to_status TEXT NOT NULL,
    assigned_user_id INTEGER,
    changed_by INTEGER NOT NULL,
    changed_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);
CREATE INDEX IF NOT EXISTS idx_actions_playbook ON response_actions(playbook_id, step_number);
CREATE INDEX IF NOT EXISTS idx_history_action ON action_history(action_id);
CREATE TABLE IF NOT EXISTS logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER REFERENCES users(id),
    action TEXT NOT NULL,
    description TEXT NOT NULL,
    severity_level TEXT NOT NULL CHECK(severity_level IN ('Information','Warning','Error','Critical')),
    related_service TEXT NOT NULL DEFAULT 'Security Playbooks',
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);
CREATE TRIGGER IF NOT EXISTS logs_no_update BEFORE UPDATE ON logs
BEGIN SELECT RAISE(ABORT, 'Audit records cannot be modified'); END;
CREATE TRIGGER IF NOT EXISTS history_no_update BEFORE UPDATE ON action_history
BEGIN SELECT RAISE(ABORT, 'Action history cannot be modified'); END;
