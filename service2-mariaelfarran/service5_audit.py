"""Forwards audit events to Service 5 (Security Audit Logging, Sandra Fawaz) through a local outbox.

Adapted from Muhammad Al Natour's shared audit client used by Services 3, 4 and 9.
Each event is first stored in the local audit_outbox table, then sent to POST /logs with the
Service 1 service account (SERVICE_USERNAME / SERVICE_PASSWORD), because Service 5 only accepts
log records from administrators. Events that cannot be delivered stay queued and are retried
before the next event, so nothing is lost while Service 1 or Service 5 is down.
"""
import json
import os
import time
from urllib import error, request

import jwt
from flask import current_app

OUTBOX_TABLE = ("CREATE TABLE IF NOT EXISTS audit_outbox ("
                "id INTEGER PRIMARY KEY AUTOINCREMENT, payload TEXT NOT NULL, "
                "created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')))")


def call(method, url, token=None, body=None, timeout=3):
    """Return (status, parsed JSON), or None when the other service cannot be reached."""
    headers = {'Accept': 'application/json'}
    data = None
    if body is not None:
        data = json.dumps(body).encode()
        headers['Content-Type'] = 'application/json'
    if token:
        headers['Authorization'] = 'Bearer ' + token
    try:
        with request.urlopen(request.Request(url, data=data, headers=headers, method=method),
                             timeout=timeout) as response:
            return response.status, json.loads(response.read() or b'{}')
    except error.HTTPError as response:
        try:
            return response.code, json.loads(response.read() or b'{}')
        except ValueError:
            return response.code, {}
    except (error.URLError, TimeoutError, ConnectionError, ValueError):
        return None


class Service5Audit:
    def __init__(self, related_service, identity_url=None, audit_url=None, username=None, password=None,
                 timeout=3):
        self.related_service = related_service
        self.identity_url = (identity_url or os.environ.get('IDENTITY_URL', 'http://127.0.0.1:5001')).rstrip('/')
        self.logs_url = (audit_url or os.environ.get('AUDIT_URL', 'http://127.0.0.1:5005')).rstrip('/') + '/logs'
        self.credentials = {'identifier': username or os.environ.get('SERVICE_USERNAME'),
                            'password': password or os.environ.get('SERVICE_PASSWORD')}
        self.timeout = timeout
        self._token, self._expiry = None, 0

    def service_token(self):
        if self._token and time.time() < self._expiry - 60:
            return self._token
        if not self.credentials['identifier'] or not self.credentials['password']:
            return None
        result = call('POST', self.identity_url + '/users/login', body=self.credentials, timeout=self.timeout)
        if result is None or result[0] != 200:
            return None
        try:
            self._token = result[1]['data']['token']
            self._expiry = jwt.decode(self._token, options={'verify_signature': False})['exp']
        except (KeyError, TypeError, jwt.InvalidTokenError):
            self._token = None
            return None
        return self._token

    def record(self, db, action, description, severity='Warning', user_id=None):
        payload = {'user_id': user_id, 'action': action, 'description': description,
                   'severity': severity, 'related_service': self.related_service}
        with db:
            db.execute(OUTBOX_TABLE)
            db.execute('INSERT INTO audit_outbox(payload) VALUES(?)', (json.dumps(payload),))
        self.flush(db)

    def flush(self, db):
        for row in db.execute('SELECT id, payload FROM audit_outbox ORDER BY id').fetchall():
            token = self.service_token()
            result = call('POST', self.logs_url, token=token, body=json.loads(row['payload']),
                          timeout=self.timeout) if token else None
            if result is None:
                current_app.logger.warning('Audit service unavailable; events stay queued in audit_outbox')
                return
            status = result[0]
            if status in (401, 403):
                self._token = None  # cached token rejected; retry with a new one next time
                return
            if status != 201 and not 400 <= status < 500:
                return
            if status != 201:
                # Permanently rejected (bad payload): drop it so the queue does not block forever.
                current_app.logger.error('Audit service rejected event %s with %s', row['id'], status)
            with db:
                db.execute('DELETE FROM audit_outbox WHERE id = ?', (row['id'],))
