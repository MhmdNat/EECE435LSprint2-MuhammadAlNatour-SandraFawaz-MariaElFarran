"""Incident validation, lifecycle rules and persistence (Muhammad Al Natour)."""
from dataclasses import dataclass
from flask import current_app
from database import get_db
from shared.errors import APIError

CATEGORIES = ('Malware', 'Unauthorized Access', 'Phishing', 'Data Leakage', 'Account Compromise',
              'Denial of Service', 'Other')
SEVERITIES = ('Low', 'Medium', 'High', 'Critical')
# Order matters: an incident may only advance one step at a time.
LIFECYCLE = ('Open', 'Under Investigation', 'Mitigated', 'Resolved', 'Closed')
FIELDS = {'title': 200, 'description': 5000, 'category': None, 'severity': None, 'affected_asset_id': None}
NOTE_MAX = 5000


def require_object(body):
    if not isinstance(body, dict) or not body:
        raise APIError('Request body must be a non-empty JSON object')
    return body


def positive_int(value, name):
    # bool is a subclass of int, so compare the exact type.
    if type(value) is not int or value < 1:
        raise APIError(f'{name} must be a positive integer')
    return value


def text(value, name, limit):
    if not isinstance(value, str) or not value.strip() or len(value) > limit:
        raise APIError(f'{name} must be a non-empty string of at most {limit} characters')
    return value.strip()


@dataclass(frozen=True)
class IncidentInput:
    values: dict

    @classmethod
    def parse(cls, body):
        body = require_object(body)
        unknown = set(body) - set(FIELDS)
        if unknown:
            raise APIError('Unknown fields: ' + ', '.join(sorted(unknown)))
        missing = [key for key in FIELDS if key not in body]
        if missing:
            raise APIError('Missing required fields: ' + ', '.join(missing))
        data = {'title': text(body['title'], 'title', FIELDS['title']),
                'description': text(body['description'], 'description', FIELDS['description']),
                'affected_asset_id': positive_int(body['affected_asset_id'], 'affected_asset_id')}
        for key, choices in (('category', CATEGORIES), ('severity', SEVERITIES)):
            if body[key] not in choices:
                raise APIError(f'{key} must be one of: ' + ', '.join(choices))
            data[key] = body[key]
        return cls(data)


class IncidentRepository:
    def get(self, incident_id):
        row = get_db().execute('SELECT * FROM incidents WHERE id = ?', (incident_id,)).fetchone()
        if row is None:
            raise APIError('Incident not found', 404)
        return dict(row)

    def details(self, incident_id):
        incident = self.get(incident_id)
        db = get_db()
        incident['investigation_notes'] = [dict(row) for row in db.execute(
            'SELECT * FROM investigation_notes WHERE incident_id = ? ORDER BY id', (incident_id,))]
        incident['status_history'] = [dict(row) for row in db.execute(
            'SELECT from_status, to_status, changed_by, changed_at FROM incident_status_history '
            'WHERE incident_id = ? ORDER BY id', (incident_id,))]
        return incident

    def list(self):
        return [dict(row) for row in get_db().execute('SELECT * FROM incidents ORDER BY id')]

    def create(self, values, reporter_id):
        db = get_db()
        with db:
            cursor = db.execute(
                'INSERT INTO incidents(title,description,category,severity,affected_asset_id,reporter_id) '
                'VALUES(?,?,?,?,?,?)',
                (values['title'], values['description'], values['category'], values['severity'],
                 values['affected_asset_id'], reporter_id))
            db.execute('INSERT INTO incident_status_history(incident_id,from_status,to_status,changed_by) '
                       'VALUES(?,NULL,?,?)', (cursor.lastrowid, 'Open', reporter_id))
        return self.get(cursor.lastrowid)

    def assign(self, incident_id, body):
        analyst_id = positive_int(require_object(body).get('analyst_id'), 'analyst_id')
        if set(body) != {'analyst_id'}:
            raise APIError('Only analyst_id may be supplied')
        incident = self.get(incident_id)
        if incident['status'] == 'Closed':
            raise APIError('Closed incidents cannot be reassigned', 409)
        # Users are owned by Service 1, so the assignee is checked there.
        analyst = current_app.config['IDENTITY'].get_user(analyst_id)
        if analyst is None:
            raise APIError('Analyst not found', 404)
        if analyst['role'] != 'analyst':
            raise APIError('Incidents can only be assigned to users with the Security Analyst role')
        if analyst['account_status'] != 'Active':
            raise APIError('Incidents can only be assigned to active analysts')
        with get_db():
            get_db().execute(
                "UPDATE incidents SET assigned_analyst_id = ?, "
                "updated_at = strftime('%Y-%m-%dT%H:%M:%fZ','now') WHERE id = ?", (analyst_id, incident_id))
        return self.get(incident_id), incident['assigned_analyst_id']

    def change_status(self, incident_id, body, user):
        new_status = require_object(body).get('status')
        if set(body) != {'status'}:
            raise APIError('Only status may be supplied')
        if new_status not in LIFECYCLE:
            raise APIError('status must be one of: ' + ', '.join(LIFECYCLE))
        incident = self.get(incident_id)
        current = incident['status']
        if new_status == current:
            raise APIError(f'Incident is already {current}', 409)
        if current == 'Closed' or LIFECYCLE.index(new_status) != LIFECYCLE.index(current) + 1:
            following = 'none' if current == 'Closed' else LIFECYCLE[LIFECYCLE.index(current) + 1]
            raise APIError(f'Invalid status transition from {current} to {new_status}; '
                           f'next allowed status is {following}', 409)
        if current == 'Open' and incident['assigned_analyst_id'] is None:
            raise APIError('Assign an analyst before starting the investigation', 409)
        if new_status == 'Closed' and user['role'] != 'admin':
            raise APIError('Only a Security Administrator can close incidents', 403)
        resolved = ", resolved_at = strftime('%Y-%m-%dT%H:%M:%fZ','now')" if new_status == 'Resolved' else ''
        db = get_db()
        with db:
            db.execute(f"UPDATE incidents SET status = ?, updated_at = strftime('%Y-%m-%dT%H:%M:%fZ','now')"
                       f"{resolved} WHERE id = ?", (new_status, incident_id))
            db.execute('INSERT INTO incident_status_history(incident_id,from_status,to_status,changed_by) '
                       'VALUES(?,?,?,?)', (incident_id, current, new_status, user['id']))
        return self.get(incident_id), current

    def add_note(self, incident_id, body, analyst_id):
        body = require_object(body)
        if set(body) != {'content'}:
            raise APIError('Request body must contain only content')
        content = text(body['content'], 'content', NOTE_MAX)
        if self.get(incident_id)['status'] == 'Closed':
            raise APIError('Notes cannot be added to closed incidents', 409)
        db = get_db()
        with db:
            cursor = db.execute('INSERT INTO investigation_notes(incident_id,analyst_id,content) VALUES(?,?,?)',
                                (incident_id, analyst_id, content))
        return dict(db.execute('SELECT * FROM investigation_notes WHERE id = ?', (cursor.lastrowid,)).fetchone())


def check_visibility(incident, user):
    """Employees see only incidents they reported; analysts only incidents assigned to them."""
    if user['role'] == 'employee' and incident['reporter_id'] != user['id']:
        raise APIError('You can only view incidents you reported', 403)
    if user['role'] == 'analyst' and incident['assigned_analyst_id'] != user['id']:
        raise APIError('This incident is not assigned to you', 403)
