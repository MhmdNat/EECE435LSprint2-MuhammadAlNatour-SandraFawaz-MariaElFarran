"""Service 9 playbook checks (Muhammad Al Natour). Developer tests, not student screenshot evidence."""
from pathlib import Path
import sqlite3
import tempfile
import unittest
from app import PREFIX, create_app
from database import get_db, initialize
from shared.testing import issue, test_config

PLAYBOOK = dict(name='Phishing Response', description='Contain and eradicate a phishing campaign',
                incident_category='Phishing', severity='High')
USERS = {'admin': 'seed_admin', 'analyst': 'seed_analyst', 'employee': 'seed_employee',
         'auditor': 'seed_auditor', 'analyst2': 'seed_analyst2'}


class PlaybookTests(unittest.TestCase):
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

    def call(self, method, route='/playbooks', role='admin', **kwargs):
        headers = {'Authorization': 'Bearer ' + self.tokens[role]} if role else {}
        return self.client.open(PREFIX + route, method=method, headers=headers, **kwargs)

    def create(self, **changes):
        response = self.call('POST', json={**PLAYBOOK, **changes})
        self.assertEqual(response.status_code, 201, response.json)
        return response.json['data']['id']

    def add(self, playbook_id, step, role='admin', **extra):
        response = self.call('POST', f'/playbooks/{playbook_id}/actions', role,
                             json={'action_description': f'Step {step}', 'step_number': step, **extra})
        self.assertEqual(response.status_code, 201, response.json)
        return response.json['data']['id']

    def status(self, action_id, role='analyst', **body):
        return self.call('PUT', f'/actions/{action_id}/status', role, json=body)

    def test_ordered_workflow_and_progress(self):
        playbook_id = self.create()
        third, first, second = (self.add(playbook_id, step) for step in (3, 1, 2))
        details = self.call('GET', f'/playbooks/{playbook_id}', 'auditor').json['data']
        self.assertEqual([a['step_number'] for a in details['response_actions']], [1, 2, 3])
        self.assertEqual(details['progress'], {'total_actions': 3, 'completed_actions': 0, 'next_step': 1})
        self.assertEqual(self.status(second, status='In Progress').status_code, 409)  # step 1 not done
        for action_id in (first, second, third):
            started = self.status(action_id, status='In Progress')
            self.assertEqual(started.status_code, 200)
            self.assertEqual(started.json['data']['assigned_user_id'], 2)  # caller becomes owner
            done = self.status(action_id, status='Completed')
            self.assertIsNotNone(done.json['data']['completed_at'])
        progress = self.call('GET', f'/playbooks/{playbook_id}').json['data']['progress']
        self.assertEqual(progress, {'total_actions': 3, 'completed_actions': 3, 'next_step': None})

    def test_status_transition_rules(self):
        playbook_id = self.create()
        action_id = self.add(playbook_id, 1)
        self.assertEqual(self.status(action_id, status='Completed').status_code, 409)  # skips In Progress
        self.assertEqual(self.status(action_id, status='Pending').status_code, 409)  # same status
        self.assertEqual(self.status(action_id, status='Done').status_code, 400)
        self.assertEqual(self.status(action_id, completed_at='2026-01-01T00:00:00Z').status_code, 400)
        self.status(action_id, status='In Progress')
        self.assertEqual(self.status(action_id, status='Completed', completed_at='2999-01-01T00:00:00Z').status_code, 400)
        self.assertEqual(self.status(action_id, status='Completed', completed_at='2000-01-01T00:00:00Z').status_code, 400)
        self.assertEqual(self.status(action_id, status='Completed', completed_at='yesterday').status_code, 400)
        self.assertEqual(self.status(action_id, status='Completed').status_code, 200)
        self.assertEqual(self.status(action_id, 'admin', status='In Progress').status_code, 409)  # final
        self.assertEqual(self.status(999, status='In Progress').status_code, 404)

    def test_assignment_rules(self):
        playbook_id = self.create()
        action_id = self.add(playbook_id, 1, assigned_user_id=5)
        self.assertEqual(self.status(action_id, status='In Progress').status_code, 403)  # assigned to analyst2
        self.assertEqual(self.status(action_id, 'analyst2', status='In Progress').status_code, 200)
        other = self.add(playbook_id, 2)
        self.assertEqual(self.status(other, assigned_user_id=5).status_code, 403)  # analyst assigns someone else
        self.assertEqual(self.status(other, 'admin', assigned_user_id=3).status_code, 400)  # employee
        self.assertEqual(self.status(other, 'admin', assigned_user_id=999).status_code, 404)
        response = self.status(other, 'admin', assigned_user_id=2)
        self.assertEqual((response.status_code, response.json['data']['assigned_user_id']), (200, 2))
        self.assertEqual(self.call('POST', f'/playbooks/{playbook_id}/actions',
                                   json={'action_description': 'x', 'step_number': 3,
                                         'assigned_user_id': 4}).status_code, 400)  # auditor

    def test_history_survives_playbook_deletion(self):
        playbook_id = self.create()
        action_id = self.add(playbook_id, 1)
        self.status(action_id, status='In Progress')
        self.status(action_id, status='Completed')
        self.assertEqual(self.call('DELETE', f'/playbooks/{playbook_id}', 'analyst').status_code, 403)
        self.assertEqual(self.call('DELETE', f'/playbooks/{playbook_id}').status_code, 200)
        self.assertEqual(self.call('GET', f'/playbooks/{playbook_id}').status_code, 404)
        history = self.call('GET', f'/actions/{action_id}/history', 'auditor').json['data']
        self.assertEqual([row['to_status'] for row in history], ['Pending', 'In Progress', 'Completed'])
        self.assertEqual(self.call('GET', '/actions/999/history').status_code, 404)
        with self.app.app_context():
            with self.assertRaises(sqlite3.IntegrityError):
                get_db().execute('UPDATE action_history SET changed_by = 0')
        self.assertEqual(len(self.audit.actions('Playbook deletion')), 1)

    def test_validation_and_duplicates(self):
        cases = [{'name': ''}, {'incident_category': 'Spam'}, {'severity': 'Extreme'}, {'description': None},
                 {'created_by': 2}]
        for changes in cases:
            with self.subTest(changes=changes):
                self.assertEqual(self.call('POST', json={**PLAYBOOK, **changes}).status_code, 400)
        for body in ({}, [], 'text', {'name': 'Only name'}):
            self.assertEqual(self.call('POST', json=body).status_code, 400)
        playbook_id = self.create()
        self.assertEqual(self.call('POST', json={**PLAYBOOK, 'name': 'PHISHING RESPONSE'}).status_code, 409)
        self.add(playbook_id, 1)
        route = f'/playbooks/{playbook_id}/actions'
        self.assertEqual(self.call('POST', route, json={'action_description': 'dup', 'step_number': 1}).status_code, 409)
        for body in ({'action_description': 'x', 'step_number': 0}, {'action_description': 'x', 'step_number': '2'},
                     {'action_description': '', 'step_number': 2}, {'step_number': 2}, {'action_description': 'x'}):
            self.assertEqual(self.call('POST', route, json=body).status_code, 400)
        self.assertEqual(self.call('POST', '/playbooks/999/actions',
                                   json={'action_description': 'x', 'step_number': 1}).status_code, 404)

    def test_filters_role_matrix_and_auth(self):
        self.create()
        self.create(name='Ransomware Response', incident_category='Malware', severity='Critical')
        self.assertEqual(self.call('GET', '/playbooks?incident_category=Malware&severity=Critical').json['count'], 1)
        for query in ('severity=Extreme', 'name=x', 'severity=High&severity=Low'):
            self.assertEqual(self.call('GET', '/playbooks?' + query).status_code, 400)
        for role in self.tokens:
            expected = 403 if role == 'employee' else 200
            self.assertEqual(self.call('GET', role=role).status_code, expected, role)
            self.assertEqual(self.call('GET', '/playbooks/1', role).status_code, expected, role)
        for role in ('analyst', 'employee', 'auditor'):
            self.assertEqual(self.call('POST', role=role, json={**PLAYBOOK, 'name': role}).status_code, 403)
        for role in ('employee', 'auditor'):
            self.assertEqual(self.call('POST', '/playbooks/1/actions', role,
                                       json={'action_description': 'x', 'step_number': 9}).status_code, 403)
        self.assertEqual(self.call('GET', role=None).status_code, 401)
        forged = issue(1, 'seed_admin', 'Security Administrator').rsplit('.', 1)[0] + '.forged'
        self.assertEqual(self.client.get(PREFIX + '/playbooks', headers={'Authorization': 'Bearer ' + forged}).status_code, 401)
        expired = issue(1, 'seed_admin', 'Security Administrator', minutes=-5)
        self.assertEqual(self.client.get(PREFIX + '/playbooks', headers={'Authorization': 'Bearer ' + expired}).status_code, 401)
        suspended = self.app.config['IDENTITY'].token('seed_suspended')
        response = self.client.get(PREFIX + '/playbooks', headers={'Authorization': 'Bearer ' + suspended})
        self.assertEqual((response.status_code, response.json['status']), (403, 'error'))


if __name__ == '__main__':
    unittest.main()
