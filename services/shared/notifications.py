"""Client for Service 8 (Notification and Alert Management, Sandra Fawaz) with a local outbox (Muhammad Al Natour).

Works like shared/audit.py: each notification is written to the local `notification_outbox` table,
then sent to POST /notifications with the service account. If Service 8 is down the notification
stays queued and is retried before the next one, so the operation that triggered it still succeeds.
"""
import json

from flask import current_app

from shared.errors import APIError
from shared.http import call


class NotificationClient:
    def __init__(self, base_url, identity, get_db, timeout=3):
        self.url = base_url.rstrip('/') + '/notifications'
        self.identity = identity
        self.get_db = get_db
        self.timeout = timeout

    def send(self, user_id, title, message, notification_type, severity):
        """Queue and try to deliver one notification; returns 'sent' or 'queued'."""
        payload = {'user_id': user_id, 'title': title, 'message': message,
                   'notification_type': notification_type, 'severity': severity}
        db = self.get_db()
        with db:
            row_id = db.execute('INSERT INTO notification_outbox(payload) VALUES(?)',
                                (json.dumps(payload),)).lastrowid
        self.flush()
        still_queued = db.execute('SELECT 1 FROM notification_outbox WHERE id = ?', (row_id,)).fetchone()
        return 'queued' if still_queued else 'sent'

    def send_to_role(self, role_key, title, message, notification_type, severity):
        """Send one alert to every Active user with a role. Never fails the request that triggered it."""
        try:
            users = self.identity.active_users(role_key)
        except APIError:
            current_app.logger.warning('Could not list %s users; %s not sent', role_key, notification_type)
            return []
        return [self.send(user['id'], title, message, notification_type, severity) for user in users]

    def flush(self):
        db = self.get_db()
        for row in db.execute('SELECT id, payload FROM notification_outbox ORDER BY id').fetchall():
            try:
                status, _ = call('POST', self.url, token=self.identity.service_token(),
                                 body=json.loads(row['payload']), timeout=self.timeout)
            except APIError:
                current_app.logger.warning('Notification service unavailable; %s notification(s) queued',
                                           self.pending())
                return
            if status == 201 or 400 <= status < 500 and status not in (401, 403):
                # Delivered, or permanently rejected (bad payload): either way do not retry forever.
                if status != 201:
                    current_app.logger.error('Notification service rejected notification %s with %s', row['id'], status)
                with db:
                    db.execute('DELETE FROM notification_outbox WHERE id = ?', (row['id'],))
            else:
                return

    def pending(self):
        return self.get_db().execute('SELECT count(*) FROM notification_outbox').fetchone()[0]
