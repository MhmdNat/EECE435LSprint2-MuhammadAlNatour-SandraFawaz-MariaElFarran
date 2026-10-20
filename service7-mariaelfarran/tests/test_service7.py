import sqlite3,tempfile,unittest
from contextlib import closing
import os,secrets,time
import json
from io import BytesIO
from unittest.mock import patch
import jwt
from pathlib import Path
from werkzeug.security import generate_password_hash
from app import create_app,PREFIX
from database import get_db,initialize
from auth import digest
from service5_audit import Service5Audit
from vulnerabilities import APIError,AssetClient
R=dict(title='Lab vulnerability',description='Local test',cve_identifier='CVE-2026-10001',cvss_score=9.5,severity_level='Critical',affected_asset_id=1,discovery_source='Manual lab test')
class AssetStub:
    def verify(self,n):
        if n!=1: raise APIError('Affected asset does not exist')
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
        root = Path(__file__).resolve().parents[2]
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


class Tests(JWTChecks, unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();path=str(Path(self.tmp.name)/'test.db');db=sqlite3.connect(path)
        self.prepare_identity(self.tmp.name)
        self.protected_url = PREFIX + '/vulnerabilities'
        db.executescript((Path(__file__).resolve().parents[2] / 'service2-mariaelfarran/schema.sql').read_text(encoding='utf-8'))
        for n,role in enumerate(('admin','analyst','auditor','employee'),1): db.execute('INSERT INTO users VALUES(?,?,?,?,?,?)',(n,role,role,generate_password_hash('Test-password-only-42!'),role,'Active'))
        db.execute('INSERT INTO assets(asset_name,asset_type,ip_address,department,owner_id,criticality_level) '
                   'VALUES(?,?,?,?,?,?)', ('Local asset', 'Server', '127.0.0.1', 'Security', 1, 'High'))
        db.commit();db.close();self.app=create_app({'TESTING':True,'DATABASE':path,'ASSET_CLIENT':AssetStub()})
        with self.app.app_context(): initialize()
        self.client=self.app.test_client()
    def tearDown(self): self.tmp.cleanup()
    def call(self,method,path='',role='admin',**kw): return self.client.open(PREFIX+'/vulnerabilities'+path,method=method,headers={'Authorization':'Bearer '+self.tokens[role]} if role else {},**kw)
    def create(self):
        r=self.call('POST',json=R);self.assertEqual(r.status_code,201,r.json);return r.json['data']['id']
    def test_lifecycle(self):
        n=self.create();self.assertEqual(self.call('PUT',f'/{n}',json={'status':'Closed'}).status_code,400)
        for s in ('Under Investigation','In Progress','Resolved','Closed'):
            r=self.call('PUT',f'/{n}',role='analyst',json={'status':s});self.assertEqual(r.status_code,200,r.json)
        self.assertIsNotNone(r.json['data']['resolution_date']);self.assertEqual(self.call('PUT',f'/{n}',json={'status':'Open'}).status_code,400)
        self.assertEqual(self.call('PUT',f'/{n}',json={'resolution_date':'2099-01-01T00:00:00Z'}).status_code,400)
        history = self.call('GET', f'/{n}/history').json['data']
        self.assertEqual([row['actor_id'] for row in history],
                         [self.identity_ids['admin']] + [self.identity_ids['analyst']] * 4)
    def test_changes_and_denials_reach_service5(self):
        self.app.config['AUDIT'] = audit = FakeAudit()
        n = self.create()
        self.call('PUT', f'/{n}', role='analyst', json={'status': 'Under Investigation'})
        self.call('DELETE', f'/{n}', role='auditor')
        self.call('DELETE', f'/{n}')
        admin, analyst, auditor = (self.identity_ids[r] for r in ('admin', 'analyst', 'auditor'))
        self.assertEqual(audit.events, [('Vulnerability creation', 'Information', admin),
                                        ('Vulnerability update', 'Information', analyst),
                                        ('Unauthorized access attempts', 'Warning', auditor),
                                        ('Vulnerability deletion', 'Warning', admin)])
    def test_role_matrix(self):
        n=self.create()
        for role in self.tokens:
            for path in ('',f'/{n}','/search?status=Open',f'/{n}/history'):
                self.assertEqual(self.call('GET',path,role).status_code,403 if role == 'employee' else 200)
        for role in ('analyst','auditor','employee'):
            self.assertEqual(self.call('POST',role=role,json=R).status_code,403);self.assertEqual(self.call('DELETE',f'/{n}',role).status_code,403)
        self.assertEqual(self.call('PUT',f'/{n}',role='auditor',json={'description':'x'}).status_code,403)
        self.assertEqual(self.call('PUT',f'/{n}',role='employee',json={'description':'x'}).status_code,403)
        for role in ('admin', 'analyst'):
            self.assertEqual(self.call('PUT',f'/{n}',role=role,json={'description':'Updated'}).status_code,200)
        self.assertEqual(self.call('GET',role='employee').status_code,403);self.assertEqual(self.call('GET',role=None).status_code,401)
    def test_validation(self):
        for c in ({'cvss_score':11},{'cvss_score':True},{'cvss_score':'9'},{'severity_level':'Extreme'},{'cve_identifier':'bad'},{'affected_asset_id':999},{'status':'Resolved'},{'description':''}): self.assertEqual(self.call('POST',json={**R,**c}).status_code,400)
        n=self.create();self.assertEqual(self.call('POST',json=R).status_code,409)
        self.assertEqual(self.call('PUT',f'/{n}',json={'resolution_date':'2026-01-01T00:00:00Z'}).status_code,400)
    def test_search_delete_and_fk(self):
        n=self.create()
        for q in ('cve_identifier=CVE-2026-10001','severity_level=Critical','affected_asset_id=1','status=Open'): self.assertEqual(self.call('GET','/search?'+q).json['count'],1)
        for q in ('status=x','affected_asset_id=x','severity_level=x','cve_identifier=x','status=Open&status=Closed'): self.assertEqual(self.call('GET','/search?'+q).status_code,400)
        with self.app.app_context():
            with self.assertRaises(sqlite3.IntegrityError): get_db().execute('DELETE FROM assets WHERE id=1')
        self.assertEqual(self.call('DELETE',f'/{n}').status_code,200);self.assertEqual(self.call('GET',f'/{n}').status_code,404)
        self.assertEqual(len(self.call('GET',f'/{n}/history').json['data']),2)
        self.assertEqual([row['actor_id'] for row in self.call('GET',f'/{n}/history').json['data']],
                         [self.identity_ids['admin']] * 2)
        self.assertEqual(self.call('GET', role='employee').status_code, 403)
        with self.app.app_context():
            self.assertEqual(get_db().execute('PRAGMA foreign_key_list(vulnerability_history)').fetchall(), [])
            self.assertEqual(get_db().execute('PRAGMA foreign_key_list(logs)').fetchall(), [])
            self.assertTrue(any(row['table'] == 'assets'
                                for row in get_db().execute('PRAGMA foreign_key_list(vulnerabilities)')))
            with self.assertRaises(sqlite3.IntegrityError):
                get_db().execute("UPDATE logs SET description='changed'")

    def test_legacy_login_preserved_but_opaque_token_rejected(self):
        response = self.client.post(PREFIX + '/dev/login', json={'username': 'admin', 'password': 'Test-password-only-42!'})
        self.assertEqual(response.status_code, 200)
        local_token = response.json['data']['access_token']
        self.assert_error(self.client.get(self.protected_url, headers={'Authorization': 'Bearer ' + local_token}),
                          401, 'A valid Bearer token is required')
        with self.app.app_context():
            self.assertIsNotNone(get_db().execute('SELECT * FROM auth_sessions WHERE token_hash=?',
                                                  (digest(local_token),)).fetchone())
        for status in ('Inactive', 'Suspended'):
            with self.app.app_context():
                get_db().execute('UPDATE users SET account_status=? WHERE id=?', (status, 1))
                get_db().commit()
            response = self.client.post(PREFIX + '/dev/login', json={'username': 'admin', 'password': 'Test-password-only-42!'})
            self.assertEqual(response.status_code, 401)
            self.assertEqual(self.call('GET').status_code, 200)

    def test_asset_lookup_forwards_service1_jwt(self):
        self.app.config['ASSET_CLIENT'] = AssetClient()
        response_body = BytesIO(json.dumps({'data': {'id': 1}}).encode())
        with patch('vulnerabilities.urlopen', return_value=response_body) as open_request:
            self.create()
        outgoing = open_request.call_args.args[0]
        self.assertTrue(outgoing.get_header('Authorization') == 'Bearer ' + self.tokens['admin'])
        self.assertEqual(outgoing.full_url,
                         self.app.config['ASSET_BASE_URL'].rstrip('/') + '/mariaelfarran/assets/1')
        self.assertEqual(open_request.call_args.kwargs['timeout'], 5)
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
        self.audit = Service5Audit('Vulnerability Management Service', 'http://identity.invalid', 'http://audit.invalid',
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
            'severity': 'Warning', 'related_service': 'Vulnerability Management Service'})])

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
        audit = Service5Audit('Vulnerability Management Service', 'http://identity.invalid', 'http://audit.invalid', '', '')
        with self.app.app_context(), patch('service5_audit.call') as call:
            audit.record(self.db, 'Failed login', 'Local login rejected')
        call.assert_not_called()
        self.assertEqual(self.outbox(), 1)


if __name__=='__main__': unittest.main()
