"""Functional checks (Muhammad Al Natour). Developer tests, not student screenshot evidence."""
from pathlib import Path
import tempfile
import unittest
from app import PREFIX, create_app
from database import initialize
from shared.testing import issue, test_config

INCIDENT = dict(title='Phishing email to finance', description='Credential harvesting link reported',
                category='Phishing', severity='High', affected_asset_id=1)
USERS = {'admin': 'seed_admin', 'analyst': 'seed_analyst', 'employee': 'seed_employee',
         'auditor': 'seed_auditor', 'analyst2': 'seed_analyst2'}


class Service3Tests(unittest.TestCase):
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

    def call(self, method, route='/incidents', role='admin', **kwargs):
        headers = {'Authorization': 'Bearer ' + self.tokens[role]} if role else {}
        return self.client.open(PREFIX + route, method=method, headers=headers, **kwargs)

    def create(self, role='employee', **changes):
        response = self.call('POST', role=role, json={**INCIDENT, **changes})
        self.assertEqual(response.status_code, 201, response.json)
        return response.json['data']['id']

    def status(self, incident_id, value, role='analyst'):
        return self.call('PUT', f'/incidents/{incident_id}/status', role, json={'status': value})

    def test_incident_shows_suggested_playbooks(self):
        incident_id = self.create()
        data = self.call('GET', f'/incidents/{incident_id}').json['data']
        self.assertEqual(data['suggested_playbooks'], [{'id': 1, 'name': 'Phishing Response', 'action_count': 3}])
        other = self.create(category='Malware', severity='Low')
        self.assertEqual(self.call('GET', f'/incidents/{other}').json['data']['suggested_playbooks'], [])

    def test_full_lifecycle_with_notes_and_history(self):
        incident_id = self.create()
        self.assertEqual(self.call('PUT', f'/incidents/{incident_id}/assign', json={'analyst_id': 2}).status_code, 200)
        for value in ('Under Investigation', 'Mitigated', 'Resolved'):
            self.assertEqual(self.status(incident_id, value).status_code, 200, value)
        note = self.call('POST', f'/incidents/{incident_id}/notes', 'analyst', json={'content': 'Sender blocked'})
        self.assertEqual(note.status_code, 201)
        self.assertEqual(self.status(incident_id, 'Closed', 'admin').status_code, 200)
        data = self.call('GET', f'/incidents/{incident_id}', 'employee').json['data']
        self.assertEqual(data['status'], 'Closed')
        self.assertIsNotNone(data['resolved_at'])
        self.assertEqual(data['investigation_notes'][0]['analyst_id'], 2)
        self.assertEqual([row['to_status'] for row in data['status_history']],
                         ['Open', 'Under Investigation', 'Mitigated', 'Resolved', 'Closed'])

    def test_invalid_transitions_are_rejected(self):
        incident_id = self.create()
        self.assertEqual(self.status(incident_id, 'Under Investigation', 'admin').status_code, 409)  # unassigned
        self.call('PUT', f'/incidents/{incident_id}/assign', json={'analyst_id': 2})
        self.assertEqual(self.status(incident_id, 'Closed').status_code, 409)  # skips steps
        self.assertEqual(self.status(incident_id, 'Open').status_code, 409)  # same status
        self.assertEqual(self.status(incident_id, 'Done').status_code, 400)  # unknown value
        for value in ('Under Investigation', 'Mitigated', 'Resolved'):
            self.status(incident_id, value)
        self.assertEqual(self.status(incident_id, 'Mitigated').status_code, 409)  # backwards
        self.assertEqual(self.status(incident_id, 'Closed').status_code, 403)  # analyst cannot close
        self.status(incident_id, 'Closed', 'admin')
        self.assertEqual(self.call('POST', f'/incidents/{incident_id}/notes', 'analyst',
                                   json={'content': 'late'}).status_code, 409)
        self.assertEqual(self.call('PUT', f'/incidents/{incident_id}/assign', json={'analyst_id': 5}).status_code, 409)

    def test_assignment_validation(self):
        incident_id = self.create()
        self.assertEqual(self.call('PUT', f'/incidents/{incident_id}/assign', json={'analyst_id': 3}).status_code, 400)
        self.assertEqual(self.call('PUT', f'/incidents/{incident_id}/assign', json={'analyst_id': 999}).status_code, 404)
        self.assertEqual(self.call('PUT', f'/incidents/{incident_id}/assign', json={'analyst_id': '2'}).status_code, 400)
        self.assertEqual(self.call('PUT', '/incidents/999/assign', json={'analyst_id': 2}).status_code, 404)
        self.assertEqual(self.call('PUT', f'/incidents/{incident_id}/assign', 'analyst',
                                   json={'analyst_id': 2}).status_code, 403)
        self.call('PUT', f'/incidents/{incident_id}/assign', json={'analyst_id': 2})
        self.assertEqual(len(self.audit.actions('Incident assignment')), 1)

    def test_role_matrix_and_record_visibility(self):
        mine = self.create()
        admins = self.create(role='admin')
        self.call('PUT', f'/incidents/{mine}/assign', json={'analyst_id': 2})
        for role in self.tokens:
            expected = 200 if role in ('admin', 'auditor') else 403
            self.assertEqual(self.call('GET', role=role).status_code, expected, role)
        for role in ('analyst', 'auditor'):
            self.assertEqual(self.call('POST', role=role, json=INCIDENT).status_code, 403)
        self.assertEqual(self.call('GET', f'/incidents/{mine}', 'employee').status_code, 200)
        self.assertEqual(self.call('GET', f'/incidents/{admins}', 'employee').status_code, 403)
        self.assertEqual(self.call('GET', f'/incidents/{mine}', 'analyst').status_code, 200)
        self.assertEqual(self.call('GET', f'/incidents/{mine}', 'analyst2').status_code, 403)
        self.assertEqual(self.status(mine, 'Under Investigation', 'analyst2').status_code, 403)
        self.assertEqual(self.status(mine, 'Under Investigation', 'employee').status_code, 403)
        self.assertEqual(self.call('POST', f'/incidents/{mine}/notes', 'auditor', json={'content': 'x'}).status_code, 403)
        denied = self.audit.actions('Unauthorized access attempts')
        self.assertGreaterEqual(len(denied), 8)
        self.assertTrue(all(event['user_id'] for event in denied))

    def test_create_validation(self):
        cases = [{'title': ''}, {'title': '   '}, {'severity': 'Extreme'}, {'category': 'Spam'},
                 {'affected_asset_id': 0}, {'affected_asset_id': '1'}, {'affected_asset_id': True},
                 {'description': None}, {'reporter_id': 2}, {'status': 'Closed'}]
        for changes in cases:
            with self.subTest(changes=changes):
                self.assertEqual(self.call('POST', json={**INCIDENT, **changes}).status_code, 400)
        for body in ({}, [], 'text', {'title': 'Only title'}):
            self.assertEqual(self.call('POST', json=body).status_code, 400)
        self.assertEqual(self.call('POST', data='{', content_type='application/json').status_code, 400)
        self.assertEqual(self.call('POST', data='text').status_code, 415)
        injection = self.create(title="x'); DROP TABLE incidents; --")
        self.assertEqual(self.call('GET', f'/incidents/{injection}').json['data']['title'],
                         "x'); DROP TABLE incidents; --")

    def test_affected_asset_must_exist_in_service2(self):
        response = self.call('POST', json={**INCIDENT, 'affected_asset_id': 99})
        self.assertEqual((response.status_code, response.json['message']), (400, 'Affected asset does not exist'))
        self.app.config['ASSETS'].available = False
        self.assertEqual(self.call('POST', json=INCIDENT).status_code, 503)
        self.assertEqual(self.call('GET').json['count'], 0)  # nothing stored when the asset cannot be checked

    def test_assignment_notifies_the_analyst(self):
        incident_id = self.create()
        response = self.call('PUT', f'/incidents/{incident_id}/assign', json={'analyst_id': 2})
        self.assertEqual((response.status_code, response.json['notification']), (200, 'sent'))
        sent = self.app.config['NOTIFICATIONS'].sent
        self.assertEqual([(n['user_id'], n['notification_type'], n['severity']) for n in sent],
                         [(2, 'Incident Assignment', 'High')])
        self.app.config['NOTIFICATIONS'].available = False
        response = self.call('PUT', f'/incidents/{incident_id}/assign', json={'analyst_id': 5})
        self.assertEqual((response.status_code, response.json['notification']), (200, 'queued'))
        self.assertEqual(response.json['data']['assigned_analyst_id'], 5)  # assignment kept although Service 8 is down

    def test_authentication_and_not_found(self):
        self.assertEqual(self.call('GET', role=None).status_code, 401)
        self.assertEqual(self.client.get(PREFIX + '/incidents', headers={'Authorization': 'Bearer fake'}).status_code, 401)
        forged = issue(1, 'seed_admin', 'Security Administrator').rsplit('.', 1)[0] + '.forged'
        self.assertEqual(self.client.get(PREFIX + '/incidents', headers={'Authorization': 'Bearer ' + forged}).status_code, 401)
        expired = issue(1, 'seed_admin', 'Security Administrator', minutes=-5)
        self.assertEqual(self.client.get(PREFIX + '/incidents', headers={'Authorization': 'Bearer ' + expired}).status_code, 401)
        suspended = self.app.config['IDENTITY'].token('seed_suspended')
        response = self.client.get(PREFIX + '/incidents', headers={'Authorization': 'Bearer ' + suspended})
        self.assertEqual((response.status_code, response.json['status']), (403, 'error'))
        self.assertEqual(self.call('GET', '/incidents/999').status_code, 404)
        self.assertEqual(self.call('GET', '/incidents/abc').status_code, 404)
        self.assertEqual(self.call('DELETE', '/incidents').status_code, 405)


if __name__ == '__main__':
    unittest.main()
