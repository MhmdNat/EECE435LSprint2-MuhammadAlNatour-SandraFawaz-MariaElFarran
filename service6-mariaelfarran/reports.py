"""Pure aggregation rules for the six reports (Maria El Farran)."""
from collections import Counter
from datetime import datetime, timezone
from common import APIError

LEVELS = ('Low', 'Medium', 'High', 'Critical')
INCIDENT_STATUSES = ('Open', 'Under Investigation', 'Mitigated', 'Resolved', 'Closed')
VULNERABILITY_STATUSES = ('Open', 'Under Investigation', 'In Progress', 'Resolved', 'Closed')

class ReportService:
    def __init__(self, source):
        self.source = source
        self.provenance = {}

    def rows(self, name):
        rows, meta = self.source.collect(name)
        self.provenance[name] = meta
        return rows

    @staticmethod
    def grouped(rows, field, choices=None):
        if any(not isinstance(r.get(field), str) or not r[field].strip() or
               (choices is not None and r[field] not in choices) for r in rows):
            raise APIError(f'Source contains an invalid {field}', 502)
        counts = Counter(r[field] for r in rows)
        return {key: counts[key] for key in choices} if choices else dict(sorted(counts.items()))

    @staticmethod
    def recent(rows, date_field, fields, limit):
        def timestamp(row):
            value = row.get(date_field)
            if not isinstance(value, str):
                raise APIError(f'Source contains an invalid {date_field}', 502)
            try:
                parsed = datetime.fromisoformat(value.replace('Z', '+00:00'))
                if parsed.tzinfo is None:
                    parsed = parsed.replace(tzinfo=timezone.utc)
                return parsed.astimezone(timezone.utc)
            except ValueError:
                raise APIError(f'Source contains an invalid {date_field}', 502) from None
        ordered = sorted(rows, key=timestamp, reverse=True)
        return [{field: row.get(field) for field in fields} for row in ordered[:limit]]

    def incidents(self):
        rows = self.rows('incidents')
        return {'total_incidents': len(rows), 'by_severity': self.grouped(rows, 'severity', LEVELS),
                'by_status': self.grouped(rows, 'status', INCIDENT_STATUSES)}

    def assets(self):
        rows = self.rows('assets')
        levels = self.grouped(rows, 'criticality_level', LEVELS)
        return {'total_assets': len(rows), 'critical_assets': levels['Critical'],
                'by_type': self.grouped(rows, 'asset_type'), 'by_criticality': levels,
                'by_status': self.grouped(rows, 'status', ('Active', 'Inactive', 'Under Maintenance'))}

    def threats(self, limit=5):
        rows = self.rows('threats')
        return {'total_threats': len(rows), 'by_severity': self.grouped(rows, 'severity_level', LEVELS),
                'by_type': self.grouped(rows, 'threat_type'),
                'recent_threats': self.recent(rows, 'date_added',
                    ('id', 'threat_type', 'threat_value', 'severity_level', 'date_added'), limit)}

    def vulnerabilities(self):
        rows = self.rows('vulnerabilities')
        levels = self.grouped(rows, 'severity_level', LEVELS)
        return {'total_vulnerabilities': len(rows), 'by_severity': levels,
                'by_status': self.grouped(rows, 'status', VULNERABILITY_STATUSES),
                'critical_vulnerabilities': levels['Critical']}

    def activity(self, limit=5, top=5):
        rows = self.rows('activity')
        actions = self.grouped(rows, 'action')
        success = actions.get('Successful login', 0)
        failed = actions.get('Failed login', 0)
        most = sorted(actions.items(), key=lambda item: (-item[1], item[0]))[:top]
        return {'total_activities': len(rows), 'login_attempts': success + failed,
                'successful_login_attempts': success, 'failed_login_attempts': failed,
                'most_performed_actions': [{'action': action, 'count': count} for action, count in most],
                'recent_activities': self.recent(rows, 'created_at',
                    ('id', 'user_id', 'action', 'description', 'related_service', 'created_at'), limit)}

    def summary(self, limit=5):
        users = self.rows('users')
        assets = self.rows('assets')
        incidents = self.rows('incidents')
        threats = self.rows('threats')
        vulnerabilities = self.rows('vulnerabilities')
        activities = self.rows('activity')
        statuses = self.grouped(incidents, 'status', INCIDENT_STATUSES)
        severity = self.grouped(incidents, 'severity', LEVELS)
        threats_by_level = self.grouped(threats, 'severity_level', LEVELS)
        return {'users': len(users), 'assets': len(assets), 'incidents': len(incidents),
                'open_incidents': statuses['Open'],
                'active_incidents': sum(statuses[k] for k in ('Open', 'Under Investigation', 'Mitigated')),
                'incidents_by_severity': severity, 'threats': len(threats),
                'critical_threats': threats_by_level['Critical'], 'vulnerabilities': len(vulnerabilities),
                'recent_security_activities': self.recent(activities, 'created_at',
                    ('id', 'user_id', 'action', 'description', 'related_service', 'created_at'), limit)}
