-- Service 2: Maria El Farran. Users live in Service 1; audit records go to Service 5.
CREATE TABLE IF NOT EXISTS assets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    asset_name TEXT NOT NULL CHECK(length(trim(asset_name)) > 0),
    asset_type TEXT NOT NULL CHECK(asset_type IN
        ('Server','Workstation','Database','Application','Network Device','Cloud Resource')),
    ip_address TEXT NOT NULL,
    operating_system TEXT,
    department TEXT NOT NULL,
    owner_id INTEGER NOT NULL, -- Service 1 user_id, checked through Service 1 (no local FK).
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
-- Events waiting to be delivered to Service 5 (POST /logs); see services/shared/audit.py.
CREATE TABLE IF NOT EXISTS audit_outbox (id INTEGER PRIMARY KEY AUTOINCREMENT, payload TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')));
