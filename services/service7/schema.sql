-- Maria El Farran — Service 7. Additive schema; preserves Service 2 records.
CREATE TABLE IF NOT EXISTS vulnerabilities (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 title TEXT NOT NULL CHECK(length(trim(title))>0),
 description TEXT NOT NULL CHECK(length(trim(description))>0),
 cve_identifier TEXT NOT NULL,
 cvss_score REAL NOT NULL CHECK(cvss_score>=0 AND cvss_score<=10),
 severity_level TEXT NOT NULL CHECK(severity_level IN ('Low','Medium','High','Critical')),
 affected_asset_id INTEGER NOT NULL REFERENCES assets(id) ON DELETE RESTRICT,
 discovery_source TEXT NOT NULL,
 status TEXT NOT NULL DEFAULT 'Open' CHECK(status IN ('Open','Under Investigation','In Progress','Resolved','Closed')),
 created_at TEXT NOT NULL DEFAULT(strftime('%Y-%m-%dT%H:%M:%fZ','now')),
 updated_at TEXT NOT NULL DEFAULT(strftime('%Y-%m-%dT%H:%M:%fZ','now')),
 resolution_date TEXT,
 UNIQUE(cve_identifier,affected_asset_id),
 CHECK((status IN ('Resolved','Closed') AND resolution_date IS NOT NULL) OR
       (status NOT IN ('Resolved','Closed') AND resolution_date IS NULL))
);
CREATE TABLE IF NOT EXISTS vulnerability_history (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 vulnerability_id INTEGER NOT NULL,
 actor_id INTEGER NOT NULL, -- Service 1 actor id; no local-user requirement.
 action TEXT NOT NULL,
 before_json TEXT,
 after_json TEXT,
 created_at TEXT NOT NULL DEFAULT(strftime('%Y-%m-%dT%H:%M:%fZ','now'))
 -- No vulnerability FK: preserve history after physical deletion.
);
CREATE INDEX IF NOT EXISTS vulnerabilities_asset ON vulnerabilities(affected_asset_id);
CREATE INDEX IF NOT EXISTS vulnerabilities_status ON vulnerabilities(status);
-- Events waiting to be delivered to Service 5 (POST /logs); see services/shared/audit.py.
CREATE TABLE IF NOT EXISTS audit_outbox (id INTEGER PRIMARY KEY AUTOINCREMENT, payload TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')));

-- Notifications waiting to be delivered to Service 8 (POST /notifications); see services/shared/notifications.py.
CREATE TABLE IF NOT EXISTS notification_outbox (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    payload TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);
