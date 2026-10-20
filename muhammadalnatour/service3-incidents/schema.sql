-- Service 3: Incident Management (Muhammad Al Natour).
-- User IDs are Service 1 user_id values (another service's database, so no local FKs).
-- Audit events are delivered to Service 5 through audit_outbox.
CREATE TABLE IF NOT EXISTS incidents (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    title TEXT NOT NULL CHECK(length(trim(title)) > 0),
    description TEXT NOT NULL CHECK(length(trim(description)) > 0),
    category TEXT NOT NULL CHECK(category IN
        ('Malware','Unauthorized Access','Phishing','Data Leakage','Account Compromise',
         'Denial of Service','Other')),
    severity TEXT NOT NULL CHECK(severity IN ('Low','Medium','High','Critical')),
    reporter_id INTEGER NOT NULL,
    -- Assets are owned by Service 2, so this is a cross-service reference without a local FK.
    affected_asset_id INTEGER,
    assigned_analyst_id INTEGER,
    status TEXT NOT NULL DEFAULT 'Open' CHECK(status IN
        ('Open','Under Investigation','Mitigated','Resolved','Closed')),
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    resolved_at TEXT
);
CREATE TABLE IF NOT EXISTS investigation_notes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_id INTEGER NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
    analyst_id INTEGER NOT NULL,
    content TEXT NOT NULL CHECK(length(trim(content)) > 0),
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);
CREATE TABLE IF NOT EXISTS incident_status_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_id INTEGER NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
    from_status TEXT,
    to_status TEXT NOT NULL,
    changed_by INTEGER NOT NULL,
    changed_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);
CREATE INDEX IF NOT EXISTS idx_notes_incident ON investigation_notes(incident_id);
CREATE INDEX IF NOT EXISTS idx_history_incident ON incident_status_history(incident_id);
-- Audit events waiting to be delivered to Service 5 (POST /logs); emptied as they are delivered.
CREATE TABLE IF NOT EXISTS audit_outbox (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    payload TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);
-- Notifications waiting to be delivered to Service 8 (POST /notifications); emptied as they are delivered.
CREATE TABLE IF NOT EXISTS notification_outbox (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    payload TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);
