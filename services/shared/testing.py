"""Test doubles for Services 1, 2, 5 and 8 so unit tests run without the other services (Muhammad Al Natour)."""
from datetime import datetime, timedelta, timezone

import jwt

from shared.errors import APIError
from shared.identity import IdentityClient

SECRET = 'unit-test-secret-at-least-32-bytes-long'
# user_id, username, Service 1 role, account status
USERS = [(1, 'seed_admin', 'Security Administrator', 'Active'),
         (2, 'seed_analyst', 'Security Analyst', 'Active'),
         (3, 'seed_employee', 'Regular Employee/User', 'Active'),
         (4, 'seed_auditor', 'Auditor', 'Active'),
         (5, 'seed_analyst2', 'Security Analyst', 'Active'),
         (6, 'seed_suspended', 'Security Analyst', 'Suspended')]


def issue(user_id, username, role, minutes=60):
    now = datetime.now(timezone.utc)
    return jwt.encode({'sub': str(user_id), 'username': username, 'role': role, 'iat': now,
                       'exp': now + timedelta(minutes=minutes)}, SECRET, algorithm='HS256')


class FakeIdentity(IdentityClient):
    """Real token verification logic; the Service 1 HTTP lookups are answered from USERS."""
    def __init__(self):
        super().__init__('http://identity.invalid', SECRET, 'svc', 'unused')
        self.records = {uid: {'user_id': uid, 'username': name, 'full_name': name.replace('_', ' ').title(),
                              'role': role, 'account_status': status} for uid, name, role, status in USERS}

    def service_token(self):
        return 'service-token'

    def _get(self, path):
        if path == '/users':
            return 200, {'data': list(self.records.values())}
        match = [r for r in self.records.values() if '/users/' + r['username'] == path]
        return (200, {'data': match[0]}) if match else (404, {})

    def token(self, username):
        record = next(r for r in self.records.values() if r['username'] == username)
        return issue(record['user_id'], username, record['role'])


class FakeAudit:
    def __init__(self):
        self.events = []
        self.available = True

    def record(self, action, description, severity='Warning', user_id=None):
        if not self.available:
            raise APIError('A dependent service is unavailable; try again later', 503)
        self.events.append({'action': action, 'description': description, 'severity': severity, 'user_id': user_id})

    def actions(self, name):
        return [event for event in self.events if event['action'] == name]


class FakeAssets:
    """Service 2 stand-in: assets 1-3 exist."""
    def __init__(self):
        self.ids = {1, 2, 3}
        self.available = True

    def exists(self, asset_id):
        if not self.available:
            raise APIError('A dependent service is unavailable; try again later', 503)
        return asset_id in self.ids


class FakeNotifications:
    """Service 8 stand-in: records what would be sent; 'queued' while unavailable."""
    def __init__(self):
        self.sent = []
        self.available = True

    def send(self, user_id, title, message, notification_type, severity):
        if not self.available:
            return 'queued'
        self.sent.append({'user_id': user_id, 'title': title, 'message': message,
                          'notification_type': notification_type, 'severity': severity})
        return 'sent'

    def send_to_role(self, role_key, title, message, notification_type, severity):
        analysts = [2, 5]  # seed_analyst and seed_analyst2 (seed_suspended is not Active)
        assert role_key == 'analyst'
        return [self.send(uid, title, message, notification_type, severity) for uid in analysts]


class FakePlaybooks:
    """Service 9 stand-in: one Phishing/High playbook."""
    def __init__(self):
        self.available = True

    def suggest(self, category, severity):
        if not self.available:
            return []
        if (category, severity) == ('Phishing', 'High'):
            return [{'id': 1, 'name': 'Phishing Response', 'action_count': 3}]
        return []


def test_config(database_path):
    return {'TESTING': True, 'DATABASE': database_path, 'IDENTITY': FakeIdentity(), 'AUDIT': FakeAudit(),
            'ASSETS': FakeAssets(), 'NOTIFICATIONS': FakeNotifications(), 'PLAYBOOKS': FakePlaybooks()}
