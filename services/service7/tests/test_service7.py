"""Functional checks for Service 7 (Maria El Farran). Developer tests, not student screenshot evidence.

Services 1 and 5 are replaced by the team's test doubles in services/shared/testing.py.
"""
import json
import sqlite3
import tempfile
import unittest
from io import BytesIO
from pathlib import Path
from unittest.mock import patch
from app import create_app, PREFIX
from database import get_db, initialize
from vulnerabilities import APIError, AssetClient
from shared.testing import issue, test_config

R = dict(title='Lab vulnerability', description='Local test', cve_identifier='CVE-2026-10001', cvss_score=9.5,
         severity_level='Critical', affected_asset_id=1, discovery_source='Manual lab test')
USERS = {'admin': 'seed_admin', 'analyst': 'seed_analyst', 'employee': 'seed_employee', 'auditor': 'seed_auditor'}
IDS = {'admin': 1, 'analyst': 2, 'employee': 3, 'auditor': 4}


class AssetStub:
    def verify(self, n):
        if n != 1:
            raise APIError('Affected asset does not exist')


class Tests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        path = str(Path(self.tmp.name) / 'test.db')
        db = sqlite3.connect(path)
        db.executescript((Path(__file__).resolve().parents[2] / 'service2/schema.sql').read_text(encoding='utf-8'))
        db.execute('INSERT INTO assets(asset_name,asset_type,ip_address,department,owner_id,criticality_level) '
                   'VALUES(?,?,?,?,?,?)', ('Local asset', 'Server', '127.0.0.1', 'Security', 1, 'High'))
        db.commit()
        db.close()
        self.app = create_app({**test_config(path), 'ASSET_CLIENT': AssetStub()})
        with self.app.app_context():
            initialize()
        self.client = self.app.test_client()
        self.audit = self.app.config['AUDIT']
        identity = self.app.config['IDENTITY']
        self.tokens = {role: identity.token(username) for role, username in USERS.items()}

    def tearDown(self):
        self.tmp.cleanup()

    def call(self, method, path='', role='admin', **kw):
        headers = {'Authorization': 'Bearer ' + self.tokens[role]} if role else {}
        return self.client.open(PREFIX + '/vulnerabilities' + path, method=method, headers=headers, **kw)

    def create(self):
        r = self.call('POST', json=R)
        self.assertEqual(r.status_code, 201, r.json)
        return r.json['data']['id']

    def test_lifecycle(self):
        n = self.create()
        self.assertEqual(self.call('PUT', f'/{n}', json={'status': 'Closed'}).status_code, 400)
        for s in ('Under Investigation', 'In Progress', 'Resolved', 'Closed'):
            r = self.call('PUT', f'/{n}', role='analyst', json={'status': s})
            self.assertEqual(r.status_code, 200, r.json)
        self.assertIsNotNone(r.json['data']['resolution_date'])
        self.assertEqual(self.call('PUT', f'/{n}', json={'status': 'Open'}).status_code, 400)
        self.assertEqual(self.call('PUT', f'/{n}', json={'resolution_date': '2099-01-01T00:00:00Z'}).status_code, 400)
        history = self.call('GET', f'/{n}/history').json['data']
        self.assertEqual([row['actor_id'] for row in history], [IDS['admin']] + [IDS['analyst']] * 4)

    def test_changes_and_denials_reach_service5(self):
        n = self.create()
        self.call('PUT', f'/{n}', role='analyst', json={'status': 'Under Investigation'})
        self.call('DELETE', f'/{n}', role='auditor')
        self.call('DELETE', f'/{n}')
        self.assertEqual([(e['action'], e['severity'], e['user_id']) for e in self.audit.events],
                         [('Vulnerability creation', 'Information', IDS['admin']),
                          ('Vulnerability update', 'Information', IDS['analyst']),
                          ('Unauthorized access attempts', 'Warning', IDS['auditor']),
                          ('Vulnerability deletion', 'Warning', IDS['admin'])])

    def test_high_and_critical_vulnerabilities_alert_analysts(self):
        sent = self.app.config['NOTIFICATIONS'].sent
        self.assertEqual(self.call('POST', json=R).json['alerts_sent'], 2)
        self.assertEqual({(n['user_id'], n['notification_type']) for n in sent},
                         {(2, 'Vulnerability Alert'), (5, 'Vulnerability Alert')})
        low = {**R, 'cve_identifier': 'CVE-2026-10002', 'severity_level': 'Low', 'cvss_score': 2.0}
        self.assertEqual(self.call('POST', json=low).json['alerts_sent'], 0)

    def test_role_matrix(self):
        n = self.create()
        for role in self.tokens:
            for path in ('', f'/{n}', '/search?status=Open', f'/{n}/history'):
                self.assertEqual(self.call('GET', path, role).status_code, 403 if role == 'employee' else 200)
        for role in ('analyst', 'auditor', 'employee'):
            self.assertEqual(self.call('POST', role=role, json=R).status_code, 403)
            self.assertEqual(self.call('DELETE', f'/{n}', role).status_code, 403)
        self.assertEqual(self.call('PUT', f'/{n}', role='auditor', json={'description': 'x'}).status_code, 403)
        self.assertEqual(self.call('PUT', f'/{n}', role='employee', json={'description': 'x'}).status_code, 403)
        for role in ('admin', 'analyst'):
            self.assertEqual(self.call('PUT', f'/{n}', role=role, json={'description': 'Updated'}).status_code, 200)
        self.assertEqual(self.call('GET', role='employee').status_code, 403)
        self.assertEqual(self.call('GET', role=None).status_code, 401)

    def test_authentication_through_service1(self):
        self.assertEqual(self.client.get(PREFIX + '/vulnerabilities',
                                         headers={'Authorization': 'Bearer fake'}).status_code, 401)
        self.tokens['admin'] = issue(1, 'seed_admin', 'Security Administrator', minutes=-1)
        self.assertEqual(self.call('GET').status_code, 401)
        suspended = issue(6, 'seed_suspended', 'Security Analyst')
        self.assertEqual(self.client.get(PREFIX + '/vulnerabilities',
                                         headers={'Authorization': 'Bearer ' + suspended}).status_code, 403)

    def test_validation(self):
        for c in ({'cvss_score': 11}, {'cvss_score': True}, {'cvss_score': '9'}, {'severity_level': 'Extreme'},
                  {'cve_identifier': 'bad'}, {'affected_asset_id': 999}, {'status': 'Resolved'}, {'description': ''}):
            self.assertEqual(self.call('POST', json={**R, **c}).status_code, 400)
        n = self.create()
        self.assertEqual(self.call('POST', json=R).status_code, 409)
        self.assertEqual(self.call('PUT', f'/{n}', json={'resolution_date': '2026-01-01T00:00:00Z'}).status_code, 400)

    def test_search_delete_and_fk(self):
        n = self.create()
        for q in ('cve_identifier=CVE-2026-10001', 'severity_level=Critical', 'affected_asset_id=1', 'status=Open'):
            self.assertEqual(self.call('GET', '/search?' + q).json['count'], 1)
        for q in ('status=x', 'affected_asset_id=x', 'severity_level=x', 'cve_identifier=x', 'status=Open&status=Closed'):
            self.assertEqual(self.call('GET', '/search?' + q).status_code, 400)
        with self.app.app_context():
            with self.assertRaises(sqlite3.IntegrityError):
                get_db().execute('DELETE FROM assets WHERE id=1')
        self.assertEqual(self.call('DELETE', f'/{n}').status_code, 200)
        self.assertEqual(self.call('GET', f'/{n}').status_code, 404)
        self.assertEqual([row['actor_id'] for row in self.call('GET', f'/{n}/history').json['data']], [IDS['admin']] * 2)
        with self.app.app_context():
            self.assertEqual(get_db().execute('PRAGMA foreign_key_list(vulnerability_history)').fetchall(), [])
            self.assertTrue(any(row['table'] == 'assets'
                                for row in get_db().execute('PRAGMA foreign_key_list(vulnerabilities)')))

    def test_legacy_local_login_removed(self):
        self.assertEqual(self.client.post(PREFIX + '/dev/login', json={'username': 'a', 'password': 'b'}).status_code, 404)

    def test_asset_lookup_forwards_service1_jwt(self):
        self.app.config['ASSET_CLIENT'] = AssetClient()
        response_body = BytesIO(json.dumps({'data': {'id': 1}}).encode())
        with patch('vulnerabilities.urlopen', return_value=response_body) as open_request:
            self.create()
        outgoing = open_request.call_args.args[0]
        self.assertEqual(outgoing.get_header('Authorization'), 'Bearer ' + self.tokens['admin'])
        self.assertEqual(outgoing.full_url, self.app.config['ASSET_BASE_URL'].rstrip('/') + '/mariaelfarran/assets/1')
        self.assertEqual(open_request.call_args.kwargs['timeout'], 5)


if __name__ == '__main__':
    unittest.main()
