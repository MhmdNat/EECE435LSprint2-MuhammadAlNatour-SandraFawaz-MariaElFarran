-- Reports aggregate live API responses; source records belong to their services.
-- Durable local delivery queue for Service 5 audit events.
CREATE TABLE IF NOT EXISTS audit_outbox (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 payload TEXT NOT NULL,
 created_at TEXT NOT NULL DEFAULT(strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);
