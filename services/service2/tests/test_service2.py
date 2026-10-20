"""Functional checks for Service 2 (Maria El Farran). Developer tests, not student screenshot evidence.

Services 1 and 5 are replaced by the team's test doubles in services/shared/testing.py.
"""
from pathlib import Path
import sqlite3
import tempfile
import unittest
from app import PREFIX, create_app
from database import get_db, initialize
from shared.testing import issue, test_config

ASSET = dict(asset_name='Finance Server', asset_type='Server', ip_address='192.168.1.10',
             department='Finance', owner_id=1, criticality_level='Critical', status='Active')
USERS = {'admin': 'seed_admin', 'analyst': 'seed_analyst', 'employee': 'seed_employee', 'auditor': 'seed_auditor'}


class Service2Tests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.app = create_app(test_config(str(Path(self.directory.name) / 'test.db')))
        self.client = self.app.test_client()
        self.audit = self.app.config['AUDIT']
        with self.app.app_context():
            initialize()
        identity = self.app.config['IDENTITY']
        self.tokens = {role: identity.token(username) for role, username in USERS.items()}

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
        self.assertEqual([row['user_id'] for row in history], [1, 1, 1])

    def test_changes_and_denials_reach_service5(self):
        asset_id = self.create()
        self.call('PUT', f'/assets/{asset_id}', json={'status': 'Inactive'})
        self.call('DELETE', f'/assets/{asset_id}', role='analyst')
        self.call('DELETE', f'/assets/{asset_id}')
        self.assertEqual([(e['action'], e['severity'], e['user_id']) for e in self.audit.events],
                         [('Asset creation', 'Information', 1), ('Asset update', 'Information', 1),
                          ('Unauthorized access attempts', 'Warning', 2), ('Asset deletion', 'Warning', 1)])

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
        self.assertTrue(self.audit.actions('Unauthorized access attempts'))

    def test_authentication_through_service1(self):
        self.assertEqual(self.call('GET', role=None).status_code, 401)
        response = self.client.get(PREFIX + '/assets', headers={'Authorization': 'Bearer fake-token'})
        self.assertEqual(response.status_code, 401)
        self.assertEqual(response.json, {'status': 'error', 'message': 'Invalid or expired token'})
        self.tokens['admin'] = issue(1, 'seed_admin', 'Security Administrator', minutes=-1)
        self.assertEqual(self.call('GET').status_code, 401)
        suspended = issue(6, 'seed_suspended', 'Security Analyst')
        response = self.client.get(PREFIX + '/assets/search', headers={'Authorization': 'Bearer ' + suspended})
        self.assertEqual(response.status_code, 403)
        self.assertEqual(len(self.audit.actions('Unauthorized access attempts')), 4)

    def test_role_comes_from_service1_not_the_token(self):
        # A token claiming admin for the analyst account only gets analyst rights: Service 1 decides the role.
        forged = issue(2, 'seed_analyst', 'Security Administrator')
        response = self.client.post(PREFIX + '/assets', json=ASSET, headers={'Authorization': 'Bearer ' + forged})
        self.assertEqual(response.status_code, 403)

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

    def test_owner_is_a_service1_user(self):
        self.assertEqual(self.call('POST', json={**ASSET, 'owner_id': 999}).json['message'],
                         'Owner does not exist in Service 1')
        asset_id = self.create(owner_id=4)
        self.assertEqual(self.call('GET', f'/assets/{asset_id}').json['data']['owner_id'], 4)
        with self.app.app_context():
            self.assertEqual(get_db().execute('PRAGMA foreign_key_list(assets)').fetchall(), [])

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

    def test_legacy_local_login_removed(self):
        self.assertEqual(self.client.post(PREFIX + '/dev/login', json={'username': 'x', 'password': 'y'}).status_code, 404)
        with self.app.app_context():
            tables = {row[0] for row in get_db().execute("SELECT name FROM sqlite_master WHERE type='table'")}
        self.assertFalse(tables & {'users', 'auth_sessions', 'logs'})

    def test_ipv6_and_not_found_and_failed_update(self):
        asset_id = self.create(ip_address='2001:db8::1')
        self.assertEqual(self.call('GET', '/assets/search?ip_address=2001:0db8::1').json['count'], 1)
        self.assertEqual(self.call('GET', '/assets/999999').status_code, 404)
        self.assertEqual(self.call('GET', '/assets/not-an-id').status_code, 404)
        self.assertEqual(self.call('PUT', f'/assets/{asset_id}', json={'status': 'Broken'}).status_code, 400)
        self.assertEqual(self.call('GET', f'/assets/{asset_id}').json['data']['status'], 'Active')

    def test_service1_unavailable_returns_503(self):
        self.app.config['IDENTITY']._get = lambda path: (500, {})
        self.assertEqual(self.call('GET').status_code, 503)


if __name__ == '__main__':
    unittest.main()
