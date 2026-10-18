"""Functional checks. These are developer tests, not student screenshot evidence."""
from pathlib import Path
import sqlite3
import tempfile
import time
import unittest
from app import PREFIX, create_app
from auth import digest, seed_demo_users
from database import get_db, initialize

PASSWORD = 'Temporary-test-password-42!'
ASSET = dict(asset_name='Finance Server', asset_type='Server', ip_address='192.168.1.10',
             department='Finance', owner_id=1, criticality_level='Critical', status='Active')


class Service2Tests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.app = create_app({'TESTING': True, 'DATABASE': str(Path(self.directory.name) / 'test.db')})
        self.client = self.app.test_client()
        with self.app.app_context():
            initialize()
            seed_demo_users(PASSWORD)
        self.tokens = {}
        for role, username in [('admin', 'maria_admin'), ('analyst', 'demo_analyst'),
                               ('employee', 'demo_employee'), ('auditor', 'demo_auditor')]:
            response = self.client.post(PREFIX + '/dev/login', json={'username': username, 'password': PASSWORD})
            self.assertEqual(response.status_code, 200)
            self.tokens[role] = response.json['data']['access_token']

    def tearDown(self):
        self.directory.cleanup()

    def call(self, method, route='/assets', role='admin', **kwargs):
        headers = {'Authorization': 'Bearer ' + self.tokens[role]} if role else {}
        return self.client.open(PREFIX + route, method=method, headers=headers, **kwargs)

    def create(self, **changes):
        response = self.call('POST', json={**ASSET, **changes})
        self.assertEqual(response.status_code, 201, response.json)
        return response.json['data']['id']

    def test_crud_history_and_persistence(self):
        asset_id = self.create()
        self.assertEqual(self.call('GET').json['count'], 1)
        response = self.call('PUT', f'/assets/{asset_id}', json={'status': 'Under Maintenance', 'owner_id': 2})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json['data']['owner_id'], 2)
        other_client = create_app(self.app.config).test_client()
        response = other_client.get(PREFIX + f'/assets/{asset_id}',
                                    headers={'Authorization': 'Bearer ' + self.tokens['admin']})
        self.assertEqual(response.json['data']['status'], 'Under Maintenance')
        self.assertEqual(self.call('DELETE', f'/assets/{asset_id}').status_code, 200)
        self.assertEqual(self.call('GET', f'/assets/{asset_id}').status_code, 404)
        history = self.call('GET', f'/assets/{asset_id}/history').json['data']
        self.assertEqual([row['action'] for row in history], ['CREATE', 'UPDATE', 'DELETE'])

    def test_role_permission_matrix(self):
        asset_id = self.create()
        reads = [('GET', '/assets', {'admin', 'auditor'}),
                 ('GET', f'/assets/{asset_id}', {'admin', 'analyst', 'auditor'}),
                 ('GET', '/assets/search?asset_type=Server', {'admin', 'analyst', 'auditor'})]
        for method, route, allowed in reads:
            for role in self.tokens:
                with self.subTest(method=method, route=route, role=role):
                    self.assertEqual(self.call(method, route, role).status_code, 200 if role in allowed else 403)
        for role in ('analyst', 'employee', 'auditor'):
            self.assertEqual(self.call('POST', role=role, json=ASSET).status_code, 403)
            self.assertEqual(self.call('PUT', f'/assets/{asset_id}', role, json={'status': 'Inactive'}).status_code, 403)
            self.assertEqual(self.call('DELETE', f'/assets/{asset_id}', role).status_code, 403)
        self.assertEqual(self.call('GET', f'/assets/{asset_id}').status_code, 200)
        with self.app.app_context():
            self.assertGreater(get_db().execute("SELECT count(*) FROM logs WHERE action='PERMISSION_DENIED'").fetchone()[0], 0)
            with self.assertRaises(sqlite3.IntegrityError):
                get_db().execute("UPDATE logs SET description='changed'")

    def test_validation_rejects_invalid_values_and_empty_bodies(self):
        cases = [{'asset_name': ''}, {'asset_type': 'Invalid'}, {'ip_address': '999.1.1.1'},
                 {'criticality_level': 'Extreme'}, {'status': 'Broken'}, {'owner_id': 999},
                 {'owner_id': True}, {'owner_id': '1'}, {'department': None}, {'unexpected': 'field'}]
        for changes in cases:
            with self.subTest(changes=changes):
                self.assertEqual(self.call('POST', json={**ASSET, **changes}).status_code, 400)
        for body in ({}, [], [1], 'string', {'asset_name': 'Only name'}):
            self.assertEqual(self.call('POST', json=body).status_code, 400)
        self.assertEqual(self.call('POST', data='{', content_type='application/json').status_code, 400)
        self.assertEqual(self.call('POST', data='text').status_code, 415)
        self.assertEqual(self.call('GET').json['count'], 0)

    def test_all_search_filters_and_injection(self):
        self.create()
        self.create(asset_name='IT Laptop', asset_type='Workstation', ip_address='192.168.1.20',
                    department='IT', criticality_level='Low')
        for query in ('asset_name=finance', 'asset_type=Server', 'ip_address=192.168.1.10',
                      'department=finance', 'criticality_level=Critical', 'department=Finance&asset_type=Server'):
            response = self.call('GET', '/assets/search?' + query, role='analyst')
            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.json['count'], 1)
        response = self.call('GET', '/assets/search', query_string={'asset_name': "' OR 1=1 --"})
        self.assertEqual(response.json['count'], 0)
        self.assertEqual(self.call('GET').json['count'], 2)
        for query in ('asset_type=invalid', 'ip_address=oops', 'criticality_level=oops',
                      'owner_id=1', 'asset_name=', 'asset_name=a&asset_name=b'):
            self.assertEqual(self.call('GET', '/assets/search?' + query).status_code, 400)

    def test_missing_and_bad_tokens_and_login(self):
        self.assertEqual(self.call('GET', role=None).status_code, 401)
        response = self.client.get(PREFIX + '/assets', headers={'Authorization': 'Bearer fake-token'})
        self.assertEqual(response.status_code, 401)
        response = self.client.post(PREFIX + '/dev/login', json={'username': 'maria_admin', 'password': 'wrong'})
        self.assertEqual(response.status_code, 401)
        with self.app.app_context():
            db = get_db()
            self.assertNotEqual(db.execute('SELECT password_hash FROM users WHERE id=1').fetchone()[0], PASSWORD)
            self.assertIsNone(db.execute('SELECT * FROM auth_sessions WHERE token_hash=?', (self.tokens['admin'],)).fetchone())
            db.execute('UPDATE auth_sessions SET expires_at=? WHERE token_hash=?',
                       (int(time.time()) - 1, digest(self.tokens['admin'])))
            db.commit()
        self.assertEqual(self.call('GET').status_code, 401)

    def test_inactive_and_suspended_accounts_cannot_login_or_reuse_token(self):
        for status in ('Inactive', 'Suspended'):
            with self.app.app_context():
                get_db().execute('UPDATE users SET account_status=? WHERE id=1', (status,))
                get_db().commit()
            response = self.client.post(PREFIX + '/dev/login', json={'username': 'maria_admin', 'password': PASSWORD})
            self.assertEqual(response.status_code, 401)
            self.assertEqual(self.call('GET').status_code, 401)

    def test_ipv6_and_not_found_and_failed_update(self):
        asset_id = self.create(ip_address='2001:db8::1')
        self.assertEqual(self.call('GET', '/assets/search?ip_address=2001:0db8::1').json['count'], 1)
        self.assertEqual(self.call('GET', '/assets/999999').status_code, 404)
        self.assertEqual(self.call('GET', '/assets/not-an-id').status_code, 404)
        self.assertEqual(self.call('PUT', f'/assets/{asset_id}', json={'status': 'Broken'}).status_code, 400)
        self.assertEqual(self.call('GET', f'/assets/{asset_id}').json['data']['status'], 'Active')


if __name__ == '__main__':
    unittest.main()
