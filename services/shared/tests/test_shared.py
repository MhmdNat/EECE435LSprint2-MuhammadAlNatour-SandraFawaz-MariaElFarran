"""Checks for the Service 1/2/5/8 clients (Muhammad Al Natour). Run from services/:
python -m unittest discover -s shared/tests -t ."""
import sqlite3
import unittest
from unittest import mock

from flask import Flask

from shared import assets, audit, notifications, playbooks
from shared.errors import APIError
from shared.testing import FakeIdentity, issue


class AuditOutboxTests(unittest.TestCase):
    def setUp(self):
        self.app = Flask(__name__)
        self.db = sqlite3.connect(':memory:')
        self.db.row_factory = sqlite3.Row
        self.db.execute('CREATE TABLE audit_outbox (id INTEGER PRIMARY KEY AUTOINCREMENT, payload TEXT NOT NULL, '
                        "created_at TEXT NOT NULL DEFAULT 'now')")
        self.client = audit.AuditClient('http://audit.invalid', FakeIdentity(), 'Incident Management Service', lambda: self.db)
        self.context = self.app.app_context()
        self.context.push()

    def tearDown(self):
        self.context.pop()

    def test_delivered_events_leave_the_outbox(self):
        with mock.patch.object(audit, 'call', return_value=(201, {})) as call:
            self.client.record('Incident creation', 'Incident 1 reported', 'Information', 3)
        body = call.call_args.kwargs['body']
        self.assertEqual(body, {'user_id': 3, 'action': 'Incident creation', 'description': 'Incident 1 reported',
                                'severity': 'Information', 'related_service': 'Incident Management Service'})
        self.assertEqual(call.call_args.kwargs['token'], 'service-token')
        self.assertEqual(self.client.pending(), 0)

    def test_events_are_queued_while_service5_is_down_then_flushed_in_order(self):
        with mock.patch.object(audit, 'call', side_effect=APIError('down', 503)):
            self.client.record('A', 'first')
            self.client.record('B', 'second')
        self.assertEqual(self.client.pending(), 2)
        with mock.patch.object(audit, 'call', return_value=(201, {})) as call:
            self.client.record('C', 'third')
        self.assertEqual([c.kwargs['body']['action'] for c in call.call_args_list], ['A', 'B', 'C'])
        self.assertEqual(self.client.pending(), 0)

    def test_server_errors_are_retried_but_bad_payloads_are_dropped(self):
        with mock.patch.object(audit, 'call', return_value=(500, {})):
            self.client.record('A', 'kept for retry')
        self.assertEqual(self.client.pending(), 1)
        with mock.patch.object(audit, 'call', return_value=(400, {})):
            self.client.record('B', 'rejected')
        self.assertEqual(self.client.pending(), 0)


class NotificationOutboxTests(unittest.TestCase):
    def setUp(self):
        self.app = Flask(__name__)
        self.db = sqlite3.connect(':memory:')
        self.db.row_factory = sqlite3.Row
        self.db.execute('CREATE TABLE notification_outbox (id INTEGER PRIMARY KEY AUTOINCREMENT, payload TEXT NOT NULL, '
                        "created_at TEXT NOT NULL DEFAULT 'now')")
        self.client = notifications.NotificationClient('http://notify.invalid', FakeIdentity(), lambda: self.db)
        self.context = self.app.app_context()
        self.context.push()

    def tearDown(self):
        self.context.pop()

    def send(self, title='Incident 1 assigned to you'):
        return self.client.send(2, title, 'Phishing (High) is assigned to you.', 'Incident Assignment', 'High')

    def test_delivered_notification_is_reported_sent(self):
        with mock.patch.object(notifications, 'call', return_value=(201, {})) as call:
            self.assertEqual(self.send(), 'sent')
        self.assertEqual(call.call_args.args[:2], ('POST', 'http://notify.invalid/notifications'))
        self.assertEqual(call.call_args.kwargs['body']['notification_type'], 'Incident Assignment')
        self.assertEqual(call.call_args.kwargs['token'], 'service-token')
        self.assertEqual(self.client.pending(), 0)

    def test_queued_while_service8_is_down_then_delivered_in_order(self):
        with mock.patch.object(notifications, 'call', side_effect=APIError('down', 503)):
            self.assertEqual(self.send('first'), 'queued')
        with mock.patch.object(notifications, 'call', return_value=(500, {})):
            self.assertEqual(self.send('second'), 'queued')
        with mock.patch.object(notifications, 'call', return_value=(201, {})) as call:
            self.assertEqual(self.send('third'), 'sent')
        self.assertEqual([c.kwargs['body']['title'] for c in call.call_args_list], ['first', 'second', 'third'])
        self.assertEqual(self.client.pending(), 0)


    def test_alert_goes_to_every_active_analyst(self):
        with mock.patch.object(notifications, 'call', return_value=(201, {})) as call:
            result = self.client.send_to_role('analyst', 'Critical threat', 'Details', 'Threat Alert', 'Critical')
        self.assertEqual(result, ['sent', 'sent'])
        self.assertEqual(sorted(c.kwargs['body']['user_id'] for c in call.call_args_list), [2, 5])

    def test_alert_skipped_when_service1_cannot_list_users(self):
        self.client.identity._get = lambda path: (500, {})
        with mock.patch.object(notifications, 'call') as call:
            self.assertEqual(self.client.send_to_role('analyst', 't', 'm', 'Threat Alert', 'High'), [])
        call.assert_not_called()


class PlaybookClientTests(unittest.TestCase):
    def setUp(self):
        self.client = playbooks.PlaybookClient('http://playbooks.invalid/muhammadalnatour', FakeIdentity())
        self.context = Flask(__name__).app_context()
        self.context.push()

    def tearDown(self):
        self.context.pop()

    def test_matching_playbooks_are_returned(self):
        reply = (200, {'data': [{'id': 4, 'name': 'Phishing Response', 'action_count': 3, 'severity': 'High'}]})
        with mock.patch.object(playbooks, 'call', return_value=reply) as call:
            self.assertEqual(self.client.suggest('Phishing', 'High'),
                             [{'id': 4, 'name': 'Phishing Response', 'action_count': 3}])
        self.assertEqual(call.call_args.args[1], 'http://playbooks.invalid/muhammadalnatour/playbooks'
                         '?incident_category=Phishing&severity=High')

    def test_unavailable_service9_gives_no_suggestions(self):
        with mock.patch.object(playbooks, 'call', side_effect=APIError('down', 503)):
            self.assertEqual(self.client.suggest('Malware', 'Critical'), [])
        with mock.patch.object(playbooks, 'call', return_value=(500, {})):
            self.assertEqual(self.client.suggest('Malware', 'Critical'), [])


class AssetClientTests(unittest.TestCase):
    def test_local_login_then_lookup(self):
        client = assets.AssetClient('http://assets.invalid/mariaelfarran', FakeIdentity(), 'maria_admin', 'pw')
        replies = [(200, {'data': {'access_token': 'local-token', 'expires_in': 3600}}), (200, {'data': {'id': 1}}),
                   (404, {})]
        with mock.patch.object(assets, 'call', side_effect=replies) as call:
            self.assertTrue(client.exists(1))
            self.assertFalse(client.exists(99))  # the cached local token is reused
        self.assertEqual(call.call_args_list[0].args[1], 'http://assets.invalid/mariaelfarran/dev/login')
        self.assertEqual(call.call_args_list[2].kwargs['token'], 'local-token')

    def test_service1_token_without_local_credentials(self):
        client = assets.AssetClient('http://assets.invalid/mariaelfarran', FakeIdentity())
        with mock.patch.object(assets, 'call', return_value=(200, {})) as call:
            self.assertTrue(client.exists(1))
        self.assertEqual(call.call_args.kwargs['token'], 'service-token')

    def test_unverifiable_asset_is_503(self):
        client = assets.AssetClient('http://assets.invalid/mariaelfarran', FakeIdentity())
        with mock.patch.object(assets, 'call', return_value=(401, {})), self.assertRaises(APIError) as caught:
            client.exists(1)
        self.assertEqual(caught.exception.code, 503)


class IdentityTests(unittest.TestCase):
    def setUp(self):
        self.identity = FakeIdentity()

    def test_valid_token_maps_service1_role(self):
        user = self.identity.verify(self.identity.token('seed_analyst'))
        self.assertEqual((user['id'], user['role']), (2, 'analyst'))

    def test_rejections(self):
        cases = [('garbage', 401), (issue(1, 'seed_admin', 'Security Administrator', minutes=-1), 401),
                 (issue(2, 'seed_admin', 'Security Administrator'), 401),  # sub does not match username
                 (issue(99, 'ghost', 'Auditor'), 401),  # user no longer exists in Service 1
                 (self.identity.token('seed_suspended'), 403)]
        for token, code in cases:
            with self.subTest(code=code), self.assertRaises(APIError) as caught:
                self.identity.verify(token)
            self.assertEqual(caught.exception.code, code)

    def test_get_user(self):
        self.assertEqual(self.identity.get_user(4)['role'], 'auditor')
        self.assertIsNone(self.identity.get_user(999))


if __name__ == '__main__':
    unittest.main()
