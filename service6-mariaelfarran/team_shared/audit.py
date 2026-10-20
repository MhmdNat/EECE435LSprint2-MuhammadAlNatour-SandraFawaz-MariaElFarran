"""Client for Service 5 (Security Audit Logging, Sandra Fawaz) with a local outbox (Muhammad Al Natour).

Every event is first written to the service's local `audit_outbox` table, then forwarded to
POST /logs using the service account. Events that cannot be delivered stay in the outbox and are
retried before the next event, so nothing is lost while Service 5 is down.
"""
import json

from flask import current_app

from team_shared.errors import APIError
from team_shared.http import call


class AuditClient:
    def __init__(self, base_url, identity, related_service, get_db, timeout=3):
        self.url = base_url.rstrip('/') + '/logs'
        self.identity = identity
        self.related_service = related_service
        self.get_db = get_db
        self.timeout = timeout

    def record(self, action, description, severity='Warning', user_id=None):
        payload = {'user_id': user_id, 'action': action, 'description': description,
                   'severity': severity, 'related_service': self.related_service}
        db = self.get_db()
        with db:
            db.execute('INSERT INTO audit_outbox(payload) VALUES(?)', (json.dumps(payload),))
        self.flush()

    def flush(self):
        db = self.get_db()
        for row in db.execute('SELECT id, payload FROM audit_outbox ORDER BY id').fetchall():
            try:
                status, _ = call('POST', self.url, token=self.identity.service_token(),
                                 body=json.loads(row['payload']), timeout=self.timeout)
            except APIError:
                current_app.logger.warning('Audit service unavailable; %s event(s) queued', self.pending())
                return
            if status == 201:
                with db:
                    db.execute('DELETE FROM audit_outbox WHERE id = ?', (row['id'],))
            else:
                # Service 6 change: retain rejected events for diagnosis instead of discarding them.
                current_app.logger.warning('Audit event %s remains queued (HTTP %s)', row['id'], status)
                return

    def pending(self):
        return self.get_db().execute('SELECT count(*) FROM audit_outbox').fetchone()[0]
