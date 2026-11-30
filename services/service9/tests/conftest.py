"""Shared pytest fixtures for Service 9 (Muhammad Al Natour): temp DB and fake dependent services."""
from pathlib import Path
import sys
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from app import PREFIX, create_app  # noqa: E402
from database import initialize  # noqa: E402
from shared import testing  # noqa: E402

PLAYBOOK = dict(name='Phishing Response', description='Contain and eradicate a phishing campaign',
                incident_category='Phishing', severity='High')
USERS = {'admin': 'seed_admin', 'analyst': 'seed_analyst', 'employee': 'seed_employee',
         'auditor': 'seed_auditor', 'analyst2': 'seed_analyst2'}


@pytest.fixture
def app(tmp_path):
    app = create_app(testing.test_config(str(tmp_path / 'test.db')))
    with app.app_context():
        initialize()
    return app


@pytest.fixture
def app_ctx(app):
    """An app context so repository functions can be called directly, without HTTP."""
    with app.app_context():
        yield app


@pytest.fixture
def audit(app):
    return app.config['AUDIT']


@pytest.fixture
def tokens(app):
    return {role: app.config['IDENTITY'].token(username) for role, username in USERS.items()}


@pytest.fixture
def headers(tokens):
    return {role: {'Authorization': 'Bearer ' + token} for role, token in tokens.items()}


@pytest.fixture
def client(app):
    return app.test_client()


@pytest.fixture
def call(client, headers):
    """call(method, route, role, **kwargs) -> response; role=None sends no token."""
    def _call(method, route='/playbooks', role='admin', **kwargs):
        return client.open(PREFIX + route, method=method, headers=headers[role] if role else {}, **kwargs)
    return _call


@pytest.fixture
def create(call):
    def _create(**changes):
        response = call('POST', json={**PLAYBOOK, **changes})
        assert response.status_code == 201, response.json
        return response.json['data']['id']
    return _create


@pytest.fixture
def add(call):
    def _add(playbook_id, step, role='admin', **extra):
        response = call('POST', f'/playbooks/{playbook_id}/actions', role,
                        json={'action_description': f'Step {step}', 'step_number': step, **extra})
        assert response.status_code == 201, response.json
        return response.json['data']['id']
    return _add


@pytest.fixture
def status(call):
    def _status(action_id, role='analyst', **body):
        return call('PUT', f'/actions/{action_id}/status', role, json=body)
    return _status


@pytest.fixture
def playbook_id(create):
    return create()


@pytest.fixture
def action_id(playbook_id, add):
    """Step 1 of a fresh playbook, unassigned and Pending."""
    return add(playbook_id, 1)
