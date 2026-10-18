"""Service 4 threat checks (Muhammad Al Natour). Developer tests, not student screenshot evidence."""
from pathlib import Path
import sqlite3
import tempfile
import unittest
from app import PREFIX, create_app
from auth import seed_demo_users
from database import get_db, initialize

PASSWORD = 'Temporary-test-password-42!'
THREAT = dict(threat_type='IP Address', threat_value='185.220.101.4', description='Tor exit node used in brute force',
              severity='High', source='AbuseIPDB')
USERS = {'admin': 'muhammad_admin', 'analyst': 'demo_analyst', 'employee': 'demo_employee', 'auditor': 'demo_auditor'}
SHA256 = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'


class ThreatTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.app = create_app({'TESTING': True, 'DATABASE': str(Path(self.directory.name) / 'test.db')})
        self.client = self.app.test_client()
        with self.app.app_context():
            initialize()
            seed_demo_users(PASSWORD)
        self.tokens = {}
        for role, username in USERS.items():
            response = self.client.post(PREFIX + '/dev/login', json={'username': username, 'password': PASSWORD})
            self.assertEqual(response.status_code, 200)
            self.tokens[role] = response.json['data']['access_token']

    def tearDown(self):
        self.directory.cleanup()

    def call(self, method, route='/threats', role='admin', **kwargs):
        headers = {'Authorization': 'Bearer ' + self.tokens[role]} if role else {}
        return self.client.open(PREFIX + route, method=method, headers=headers, **kwargs)

    def create(self, **changes):
        response = self.call('POST', json={**THREAT, **changes})
        self.assertEqual(response.status_code, 201, response.json)
        return response.json['data']['id']

    def test_crud_and_audit(self):
        threat_id = self.create()
        self.assertEqual(self.call('GET').json['count'], 1)
        response = self.call('PUT', f'/threats/{threat_id}', json={'severity': 'Critical', 'source': 'Internal SOC'})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json['data']['severity'], 'Critical')
        self.assertEqual(response.json['data']['threat_value'], '185.220.101.4')
        self.assertEqual(self.call('DELETE', f'/threats/{threat_id}').status_code, 200)
        self.assertEqual(self.call('GET', f'/threats/{threat_id}').status_code, 404)
        with self.app.app_context():
            actions = [row[0] for row in get_db().execute(
                "SELECT action FROM logs WHERE action LIKE 'THREAT_%' ORDER BY id")]
            self.assertEqual(actions, ['THREAT_CREATED', 'THREAT_UPDATED', 'THREAT_DELETED'])
            with self.assertRaises(sqlite3.IntegrityError):
                get_db().execute("UPDATE logs SET description='changed'")

    def test_type_specific_validation_and_normalisation(self):
        domain = self.create(threat_type='Domain', threat_value='EVIL-Login.COM.')
        digest = self.create(threat_type='File Hash', threat_value=SHA256.upper())
        self.create(threat_type='IP Address', threat_value='2001:0db8::0001')
        self.create(threat_type='Malware Signature', threat_value='Trojan.GenericKD.4721')
        self.assertEqual(self.call('GET', f'/threats/{domain}').json['data']['threat_value'], 'evil-login.com')
        self.assertEqual(self.call('GET', f'/threats/{digest}').json['data']['threat_value'], SHA256)
        bad = [('IP Address', '999.1.1.1'), ('IP Address', 'evil.com'), ('Domain', 'not a domain'),
               ('Domain', '-bad-.com'), ('Domain', '192.168.1.1'), ('File Hash', 'abc'), ('File Hash', 'z' * 64)]
        for threat_type, value in bad:
            with self.subTest(threat_type=threat_type, value=value):
                self.assertEqual(self.call('POST', json={**THREAT, 'threat_type': threat_type,
                                                         'threat_value': value}).status_code, 400)

    def test_duplicates_are_rejected_after_normalisation(self):
        self.create(threat_type='Domain', threat_value='evil-login.com')
        response = self.call('POST', json={**THREAT, 'threat_type': 'Domain', 'threat_value': 'EVIL-LOGIN.com'})
        self.assertEqual(response.status_code, 409)
        self.create(threat_type='Other', threat_value='evil-login.com')  # same value, different type is allowed
        self.create(threat_value='10.0.0.1')
        self.assertEqual(self.call('POST', json={**THREAT, 'threat_value': '10.0.0.1'}).status_code, 409)

    def test_field_validation_and_bodies(self):
        cases = [{'threat_type': 'URL'}, {'severity': 'Extreme'}, {'description': ''}, {'source': '   '},
                 {'threat_value': 12345}, {'created_by': 2}]
        for changes in cases:
            with self.subTest(changes=changes):
                self.assertEqual(self.call('POST', json={**THREAT, **changes}).status_code, 400)
        for body in ({}, [], 'text', {'threat_type': 'Domain'}):
            self.assertEqual(self.call('POST', json=body).status_code, 400)
        self.assertEqual(self.call('POST', data='{', content_type='application/json').status_code, 400)
        threat_id = self.create()
        for body in ({'threat_value': '1.1.1.1'}, {'threat_type': 'Domain'}, {'severity': 'Bad'}, {}):
            self.assertEqual(self.call('PUT', f'/threats/{threat_id}', json=body).status_code, 400)
        self.assertEqual(self.call('PUT', '/threats/999', json={'severity': 'Low'}).status_code, 404)
        self.assertEqual(self.call('GET', f'/threats/{threat_id}').json['data']['severity'], 'High')

    def test_search_filters_and_injection(self):
        self.create()
        self.create(threat_type='Domain', threat_value='phish-bank.net', severity='Critical', source='PhishTank')
        self.create(threat_type='Domain', threat_value='fake-bank.org', severity='Medium', source='PhishTank')
        for query, expected in (('threat_type=Domain', 2), ('threat_value=bank', 2), ('severity=Critical', 1),
                                ('source=phishtank', 2), ('threat_type=Domain&severity=Medium', 1),
                                ('threat_value=185.220', 1), ('threat_value=nothing', 0)):
            with self.subTest(query=query):
                response = self.call('GET', '/threats/search?' + query, 'analyst')
                self.assertEqual(response.status_code, 200)
                self.assertEqual(response.json['count'], expected)
        response = self.call('GET', '/threats/search', query_string={'threat_value': "' OR 1=1 --"})
        self.assertEqual(response.json['count'], 0)
        self.assertEqual(self.call('GET', '/threats/search', query_string={'source': '%'}).json['count'], 0)
        for query in ('threat_type=URL', 'severity=Extreme', 'description=x', 'source=', 'source=a&source=b'):
            self.assertEqual(self.call('GET', '/threats/search?' + query).status_code, 400)

    def test_role_matrix(self):
        threat_id = self.create()
        reads = ('/threats', f'/threats/{threat_id}', '/threats/search?severity=High')
        for route in reads:
            for role in self.tokens:
                with self.subTest(route=route, role=role):
                    self.assertEqual(self.call('GET', route, role).status_code, 403 if role == 'employee' else 200)
        for role in ('analyst', 'employee', 'auditor'):
            self.assertEqual(self.call('POST', role=role, json={**THREAT, 'threat_value': '8.8.4.4'}).status_code, 403)
            self.assertEqual(self.call('PUT', f'/threats/{threat_id}', role, json={'severity': 'Low'}).status_code, 403)
            self.assertEqual(self.call('DELETE', f'/threats/{threat_id}', role).status_code, 403)
        self.assertEqual(self.call('GET', f'/threats/{threat_id}').status_code, 200)

    def test_authentication_errors(self):
        self.assertEqual(self.call('GET', role=None).status_code, 401)
        self.assertEqual(self.client.get(PREFIX + '/threats', headers={'Authorization': 'Bearer fake'}).status_code, 401)
        response = self.client.post(PREFIX + '/dev/login', json={'username': 'muhammad_admin', 'password': 'wrong'})
        self.assertEqual(response.status_code, 401)
        self.assertEqual(response.json['status'], 'error')


if __name__ == '__main__':
    unittest.main()
