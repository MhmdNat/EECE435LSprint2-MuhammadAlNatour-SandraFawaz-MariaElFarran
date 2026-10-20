-- Service 4: Threat Intelligence (Muhammad Al Natour).
-- User IDs are Service 1 user_id values (another service's database, so no local FKs).
-- Audit events are delivered to Service 5 through audit_outbox.
CREATE TABLE IF NOT EXISTS threats (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    threat_type TEXT NOT NULL CHECK(threat_type IN
        ('IP Address','Domain','File Hash','Malware Signature','Other')),
    -- Stored normalised (canonical IP, lower-case domain/hash) so the UNIQUE rule catches variants.
    threat_value TEXT NOT NULL CHECK(length(trim(threat_value)) > 0),
    description TEXT NOT NULL CHECK(length(trim(description)) > 0),
    severity TEXT NOT NULL CHECK(severity IN ('Low','Medium','High','Critical')),
    source TEXT NOT NULL CHECK(length(trim(source)) > 0),
    created_by INTEGER NOT NULL,
    date_added TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    UNIQUE(threat_type, threat_value)
);
-- Audit events waiting to be delivered to Service 5 (POST /logs); emptied as they are delivered.
CREATE TABLE IF NOT EXISTS audit_outbox (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    payload TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);

-- Notifications waiting to be delivered to Service 8 (POST /notifications); see services/shared/notifications.py.
CREATE TABLE IF NOT EXISTS notification_outbox (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    payload TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);
