-- Run from the service6-mariaelfarran folder AFTER actual Postman setup execution:
-- sqlite3 < docs/DATABASE_EVIDENCE.sql
-- For custom --assets-root, adjust the two legacy .open paths below.
.headers on
.mode column
.echo on
.open --readonly instance/local_state/identity.sqlite3
SELECT COUNT(*) AS total_users FROM users;
SELECT role,COUNT(*) AS users_by_role FROM users GROUP BY role;
SELECT COUNT(*) AS total_activities FROM logs;
SELECT SUM(action IN ('Successful login','Failed login')) AS recorded_login_attempts,
       SUM(action='Successful login') AS successful_logins,
       SUM(action='Failed login') AS failed_logins FROM logs;
SELECT action,COUNT(*) AS action_count FROM logs GROUP BY action ORDER BY action_count DESC,action LIMIT 5;
SELECT log_id,user_id,action,related_service,timestamp FROM logs WHERE related_service='Security Reports Service' ORDER BY log_id DESC LIMIT 15;
.open --readonly instance/local_state/incidents.sqlite3
SELECT id,title,severity,status,affected_asset_id FROM incidents ORDER BY id;
SELECT COUNT(*) AS total_incidents FROM incidents;
SELECT severity,COUNT(*) AS incident_count FROM incidents GROUP BY severity;
SELECT status,COUNT(*) AS incident_count FROM incidents GROUP BY status;
.open --readonly instance/local_state/threats.sqlite3
SELECT id,threat_type,threat_value,severity,date_added FROM threats ORDER BY id;
SELECT COUNT(*) AS total_threats FROM threats;
SELECT severity,COUNT(*) AS threat_count FROM threats GROUP BY severity;
SELECT threat_type,COUNT(*) AS threat_count FROM threats GROUP BY threat_type;
SELECT id,threat_type,severity,date_added FROM threats ORDER BY date_added DESC LIMIT 5;
.open --readonly ../service2-mariaelfarran/instance/assets.sqlite3
SELECT id,asset_name,asset_type,criticality_level,status FROM assets ORDER BY id;
SELECT COUNT(*) AS total_assets,SUM(criticality_level='Critical') AS critical_assets FROM assets;
SELECT asset_type,COUNT(*) AS asset_count FROM assets GROUP BY asset_type;
SELECT id,title,severity_level,status,affected_asset_id,resolution_date FROM vulnerabilities ORDER BY id;
SELECT COUNT(*) AS total_vulnerabilities,SUM(severity_level='Critical') AS critical_vulnerabilities FROM vulnerabilities;
SELECT severity_level,COUNT(*) AS vulnerability_count FROM vulnerabilities GROUP BY severity_level;
SELECT status,COUNT(*) AS vulnerability_count FROM vulnerabilities GROUP BY status;
.open --readonly instance/reports.sqlite3
.schema audit_outbox
SELECT COUNT(*) AS pending_audit_events FROM audit_outbox;
