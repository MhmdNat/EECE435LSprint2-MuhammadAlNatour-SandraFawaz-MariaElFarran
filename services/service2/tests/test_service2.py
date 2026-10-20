"""Functional checks. These are developer tests, not student screenshot evidence."""
from pathlib import Path
from contextlib import closing
import os
import secrets
import sqlite3
import tempfile
import time
import unittest
from unittest.mock import patch
import jwt
from app import PREFIX, create_app
from auth import digest, seed_demo_users
from database import get_db, initialize
from service5_audit import Service5Audit

PASSWORD = 'Temporary-test-password-42!'
ASSET = dict(asset_name='Finance Server', asset_type='Server', ip_address='192.168.1.10',
             department='Finance', owner_id=1, criticality_level='Critical', status='Active')


ROLE_NAMES = {
    'admin': 'Security Administrator',
    'analyst': 'Security Analyst',
    'employee': 'Regular Employee/User',
    'auditor': 'Auditor',
}


class JWTChecks:
    def prepare_identity(self, directory):
        self.identity_path = Path(directory) / 'identity.db'
        self.jwt_secret = secrets.token_hex(32)
        self.identity_ids = {role: number for number, role in enumerate(ROLE_NAMES, 101)}
        with closing(sqlite3.connect(self.identity_path)) as db:
            db.execute('CREATE TABLE users(user_id INTEGER PRIMARY KEY, full_name TEXT, '
                       'username TEXT, role TEXT, account_status TEXT)')
            db.executemany('INSERT INTO users VALUES(?,?,?,?,?)', [
                (number, 'Identity ' + role, 'identity_' + role, ROLE_NAMES[role], 'Active')
                for role, number in self.identity_ids.items()])
            db.commit()
        environment = patch.dict(os.environ, {
            'DATABASE_PATH': str(self.identity_path), 'JWT_SECRET': self.jwt_secret})
        environment.start()
        self.addCleanup(environment.stop)
        self.tokens = {role: self.make_token(role) for role in ROLE_NAMES}

    def claims(self, role='admin'):
        now = int(time.time())
        return {'sub': str(self.identity_ids[role]), 'username': 'identity_' + role,
                'role': ROLE_NAMES[role], 'iat': now - 1, 'exp': now + 3600}

    def make_token(self, identity_role='admin', **changes):
        return jwt.encode({**self.claims(identity_role), **changes}, self.jwt_secret, algorithm='HS256')

    def update_identity(self, sql, parameters=()):
        with closing(sqlite3.connect(self.identity_path)) as db:
            db.execute(sql, parameters)
            db.commit()

    def assert_error(self, response, code, message):
        self.assertEqual(response.status_code, code)
        self.assertEqual(response.json, {'status': 'error', 'message': message})

    def test_jwt_rejections_and_error_json(self):
        tokens = [
            'not-a-jwt',
            self.make_token(exp=int(time.time()) - 1),
            jwt.encode(self.claims(), secrets.token_hex(32), algorithm='HS256'),
            jwt.encode(self.claims(), self.jwt_secret, algorithm='HS384'),
            jwt.encode(self.claims(), '', algorithm='none'),
            self.make_token(iat=int(time.time()) + 3600),
            self.make_token(sub='999999'),
            self.make_token(username='different_identity'),
        ]
        for claim in ('sub', 'username', 'role', 'iat', 'exp'):
            claims = self.claims()
            del claims[claim]
            tokens.append(jwt.encode(claims, self.jwt_secret, algorithm='HS256'))
        invalid_types = {
            'sub': [101, True, None, [], '', '0', '-1', '1.0', '\u0661', '9' * 20,
                    '9223372036854775808'],
            'username': [None, 1, []],
            'role': [None, 1, [], {}, 'admin'],
            'iat': [None, True, str(int(time.time()) - 1), float(int(time.time()) - 1)],
            'exp': [None, True, str(int(time.time()) + 3600), float(int(time.time()) + 3600)],
        }
        for claim, values in invalid_types.items():
            for value in values:
                tokens.append(self.make_token(**{claim: value}))
        headers = ['', 'Bearer', 'Basic invalid', 'Bearer invalid extra']
        headers.extend('Bearer ' + token for token in tokens)
        for number, header in enumerate(headers):
            with self.subTest(case=number):
                response = self.client.get(self.protected_url, headers={'Authorization': header})
                self.assert_error(response, 401, 'A valid Bearer token is required')
                with self.app.app_context():
                    row = get_db().execute('SELECT action,user_id FROM logs ORDER BY id DESC LIMIT 1').fetchone()
                    self.assertEqual(tuple(row), ('Unauthorized access attempts', None))

    def test_current_identity_role_username_and_existence(self):
        self.update_identity('UPDATE users SET role=? WHERE user_id=?',
                             ('Regular Employee/User', self.identity_ids['admin']))
        self.assert_error(self.call('GET'), 403,
                          'User does not have permission to perform this operation')
        with self.app.app_context():
            row = get_db().execute('SELECT action,user_id FROM logs ORDER BY id DESC LIMIT 1').fetchone()
            self.assertEqual(tuple(row), ('Unauthorized access attempts', self.identity_ids['admin']))
        self.update_identity('UPDATE users SET role=? WHERE user_id=?',
                             ('Security Administrator', self.identity_ids['employee']))
        self.assertEqual(self.call('GET', role='employee').status_code, 200)
        self.update_identity('UPDATE users SET username=? WHERE user_id=?',
                             ('renamed_identity', self.identity_ids['employee']))
        self.assert_error(self.call('GET', role='employee'), 401, 'A valid Bearer token is required')
        self.update_identity('DELETE FROM users WHERE user_id=?', (self.identity_ids['admin'],))
        self.assert_error(self.call('GET'), 401, 'A valid Bearer token is required')

    def test_inactive_and_suspended_service1_accounts(self):
        for status in ('Inactive', 'Suspended'):
            self.update_identity('UPDATE users SET account_status=? WHERE user_id=?',
                                 (status, self.identity_ids['admin']))
            self.assert_error(self.call('GET'), 403, 'Account is inactive or suspended')
            with self.app.app_context():
                row = get_db().execute('SELECT action,user_id FROM logs ORDER BY id DESC LIMIT 1').fetchone()
                self.assertEqual(tuple(row), ('Unauthorized access attempts', self.identity_ids['admin']))

    def test_local_id_collision_does_not_grant_permissions(self):
        self.update_identity('UPDATE users SET user_id=?,role=? WHERE user_id=?',
                             (1, 'Regular Employee/User', self.identity_ids['admin']))
        self.tokens['admin'] = self.make_token(sub='1')
        self.assert_error(self.call('GET'), 403,
                          'User does not have permission to perform this operation')

    def test_identity_connection_is_read_only_and_closed(self):
        original_connect = sqlite3.connect
        identity_connections = []
        def connect(*args, **kwargs):
            connection = original_connect(*args, **kwargs)
            if str(args[0]).endswith('?mode=ro'):
                identity_connections.append(connection)
                self.assertTrue(kwargs['uri'])
                self.assertEqual(kwargs['timeout'], 5.0)
                with self.assertRaises(sqlite3.OperationalError):
                    connection.execute('UPDATE users SET username=username')
            return connection
        before = self.identity_path.read_bytes()
        with patch('auth.sqlite3.connect', side_effect=connect):
            self.assertEqual(self.call('GET').status_code, 200)
        self.assertEqual(len(identity_connections), 1)
        with self.assertRaises(sqlite3.ProgrammingError):
            identity_connections[0].execute('SELECT 1')
        self.assertEqual(self.identity_path.read_bytes(), before)

    def test_identity_configuration_failures(self):
        with patch.dict(os.environ):
            os.environ.pop('JWT_SECRET', None)
            self.assert_error(self.call('GET'), 500, 'Internal server error')
        with patch.dict(os.environ, {'JWT_SECRET': 'replace-with-a-random-secret-before-running'}):
            self.assert_error(self.call('GET'), 500, 'Internal server error')
        missing = self.identity_path.with_name('missing.db')
        with patch.dict(os.environ, {'DATABASE_PATH': str(missing)}):
            self.assert_error(self.call('GET'), 503, 'Service 1 identity database is unavailable')
        self.assertFalse(missing.exists())
        incompatible = self.identity_path.with_name('incompatible.db')
        with closing(sqlite3.connect(incompatible)):
            pass
        with patch.dict(os.environ, {'DATABASE_PATH': str(incompatible)}):
            self.assert_error(self.call('GET'), 503, 'Service 1 identity database is unavailable')

    def test_identity_default_and_relative_paths_without_opening_real_database(self):
        root = Path(__file__).resolve().parents[3]
        for configured, expected in [(None, root / 'database.db'), ('identity-test.db', root / 'identity-test.db')]:
            with patch.dict(os.environ):
                if configured is None:
                    os.environ.pop('DATABASE_PATH', None)
                else:
                    os.environ['DATABASE_PATH'] = configured
                with patch('auth.sqlite3.connect', side_effect=sqlite3.OperationalError) as connect:
                    self.assert_error(self.call('GET'), 503, 'Service 1 identity database is unavailable')
                connect.assert_called_once_with(expected.resolve().as_uri() + '?mode=ro',
                                                uri=True, timeout=5.0)

    def test_valid_jwt_without_local_actor_or_session(self):
        with self.app.app_context():
            self.assertEqual(get_db().execute('SELECT count(*) FROM auth_sessions').fetchone()[0], 0)
            self.assertIsNone(get_db().execute('SELECT id FROM users WHERE id=?',
                                              (self.identity_ids['admin'],)).fetchone())
        self.assertEqual(self.call('GET').status_code, 200)
        self.create()


class Service2Tests(JWTChecks, unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.prepare_identity(self.directory.name)
        self.protected_url = PREFIX + '/assets'
        self.app = create_app({'TESTING': True, 'DATABASE': str(Path(self.directory.name) / 'test.db')})
        self.client = self.app.test_client()
        with self.app.app_context():
            initialize()
            seed_demo_users(PASSWORD)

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
        self.assertEqual([row['user_id'] for row in history], [self.identity_ids['admin']] * 3)

    def test_changes_and_denials_reach_service5(self):
        self.app.config['AUDIT'] = audit = FakeAudit()
        asset_id = self.create()
        self.call('PUT', f'/assets/{asset_id}', json={'status': 'Inactive'})
        self.call('DELETE', f'/assets/{asset_id}', role='analyst')
        self.call('DELETE', f'/assets/{asset_id}')
        admin, analyst = self.identity_ids['admin'], self.identity_ids['analyst']
        self.assertEqual(audit.events, [('Asset creation', 'Information', admin), ('Asset update', 'Information', admin),
                                        ('Unauthorized access attempts', 'Warning', analyst),
                                        ('Asset deletion', 'Warning', admin)])

    def test_role_permission_matrix(self):
        asset_id = self.create()
        reads = [('GET', '/assets', {'admin', 'auditor'}),
                 ('GET', f'/assets/{asset_id}', {'admin', 'analyst', 'auditor'}),
                 ('GET', '/assets/search?asset_type=Server', {'admin', 'analyst', 'auditor'}),
                 ('GET', f'/assets/{asset_id}/history', {'admin', 'auditor'})]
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
            self.assertGreater(get_db().execute("SELECT count(*) FROM logs WHERE action='Unauthorized access attempts'").fetchone()[0], 0)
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
        response = self.client.post(PREFIX + '/dev/login', json={'username': 'maria_admin', 'password': PASSWORD})
        self.assertEqual(response.status_code, 200)
        local_token = response.json['data']['access_token']
        self.assert_error(self.client.get(self.protected_url, headers={'Authorization': 'Bearer ' + local_token}),
                          401, 'A valid Bearer token is required')
        with self.app.app_context():
            db = get_db()
            self.assertNotEqual(db.execute('SELECT password_hash FROM users WHERE id=1').fetchone()[0], PASSWORD)
            self.assertIsNone(db.execute('SELECT * FROM auth_sessions WHERE token_hash=?', (local_token,)).fetchone())
            self.assertIsNotNone(db.execute('SELECT * FROM auth_sessions WHERE token_hash=?', (digest(local_token),)).fetchone())
        self.tokens['admin'] = self.make_token(exp=int(time.time()) - 1)
        self.assertEqual(self.call('GET').status_code, 401)

    def test_inactive_and_suspended_accounts_cannot_login_or_reuse_token(self):
        for status in ('Inactive', 'Suspended'):
            with self.app.app_context():
                get_db().execute('UPDATE users SET account_status=? WHERE id=1', (status,))
                get_db().commit()
            response = self.client.post(PREFIX + '/dev/login', json={'username': 'maria_admin', 'password': PASSWORD})
            self.assertEqual(response.status_code, 401)
            self.assertEqual(self.call('GET').status_code, 200)
            self.update_identity('UPDATE users SET account_status=? WHERE user_id=?',
                                 (status, self.identity_ids['admin']))
            self.assert_error(self.call('GET'), 403, 'Account is inactive or suspended')
            self.update_identity('UPDATE users SET account_status=? WHERE user_id=?',
                                 ('Active', self.identity_ids['admin']))

    def test_local_owner_constraints_and_service1_actor_schema(self):
        self.assertEqual(self.call('POST', json={**ASSET, 'owner_id': self.identity_ids['admin']}).status_code, 400)
        asset_id = self.create()
        self.assertEqual(self.call('PUT', f'/assets/{asset_id}',
                                  json={'owner_id': self.identity_ids['admin']}).status_code, 400)
        self.assertEqual(self.call('GET', f'/assets/{asset_id}').json['data']['owner_id'], 1)
        with self.app.app_context():
            db = get_db()
            self.assertEqual(db.execute('PRAGMA foreign_key_list(asset_history)').fetchall(), [])
            self.assertEqual(db.execute('PRAGMA foreign_key_list(logs)').fetchall(), [])
            for table in ('assets', 'auth_sessions'):
                self.assertTrue(any(row['table'] == 'users'
                                    for row in db.execute('PRAGMA foreign_key_list(' + table + ')')))
            with self.assertRaises(sqlite3.IntegrityError):
                db.execute('DELETE FROM users WHERE id=?', (1,))

    def test_ipv6_and_not_found_and_failed_update(self):
        asset_id = self.create(ip_address='2001:db8::1')
        self.assertEqual(self.call('GET', '/assets/search?ip_address=2001:0db8::1').json['count'], 1)
        self.assertEqual(self.call('GET', '/assets/999999').status_code, 404)
        self.assertEqual(self.call('GET', '/assets/not-an-id').status_code, 404)
        self.assertEqual(self.call('PUT', f'/assets/{asset_id}', json={'status': 'Broken'}).status_code, 400)
        self.assertEqual(self.call('GET', f'/assets/{asset_id}').json['data']['status'], 'Active')


class FakeAudit:
    def __init__(self):
        self.events = []

    def record(self, db, action, description, severity='Warning', user_id=None):
        self.events.append((action, severity, user_id))


class Service5AuditTests(unittest.TestCase):
    """The forwarder keeps events in audit_outbox until Service 5 accepts them."""
    def setUp(self):
        self.app = create_app({'TESTING': True})
        self.db = sqlite3.connect(':memory:')
        self.db.row_factory = sqlite3.Row
        self.audit = Service5Audit('Asset Management Service', 'http://identity.invalid', 'http://audit.invalid',
                                   'svc_test', 'test-only-password')
        self.token = jwt.encode({'exp': int(time.time()) + 3600}, 'x' * 32, algorithm='HS256')

    def tearDown(self):
        self.db.close()

    def outbox(self):
        return self.db.execute('SELECT count(*) FROM audit_outbox').fetchone()[0]

    def test_event_delivered_with_service_account(self):
        def fake_call(method, url, token=None, body=None, timeout=3):
            if url.endswith('/users/login'):
                return 200, {'data': {'token': self.token}}
            sent.append((url, token, body))
            return 201, {}
        sent = []
        with self.app.app_context(), patch('service5_audit.call', fake_call):
            self.audit.record(self.db, 'Unauthorized access attempts', 'GET /x', 'Warning', 7)
        self.assertEqual(self.outbox(), 0)
        self.assertEqual(sent, [('http://audit.invalid/logs', self.token, {
            'user_id': 7, 'action': 'Unauthorized access attempts', 'description': 'GET /x',
            'severity': 'Warning', 'related_service': 'Asset Management Service'})])

    def test_event_queued_while_service5_down_then_retried(self):
        with self.app.app_context():
            with patch('service5_audit.call', return_value=None):
                self.audit.record(self.db, 'Failed login', 'Local login rejected')
            self.assertEqual(self.outbox(), 1)
            replies = iter([(200, {'data': {'token': self.token}}), (201, {}), (201, {})])
            with patch('service5_audit.call', lambda *a, **k: next(replies)):
                self.audit.record(self.db, 'Failed login', 'Local login rejected')
        self.assertEqual(self.outbox(), 0)

    def test_no_service_account_keeps_events_queued(self):
        audit = Service5Audit('Asset Management Service', 'http://identity.invalid', 'http://audit.invalid', '', '')
        with self.app.app_context(), patch('service5_audit.call') as call:
            audit.record(self.db, 'Failed login', 'Local login rejected')
        call.assert_not_called()
        self.assertEqual(self.outbox(), 1)


if __name__ == '__main__':
    unittest.main()
