"""Shared pytest fixtures for Service 3 (Muhammad Al Natour): temp DB and fake dependent services."""
from pathlib import Path
import sys
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from app import PREFIX, create_app  # noqa: E402
from database import initialize  # noqa: E402
from shared import testing  # noqa: E402

INCIDENT = dict(title='Phishing email to finance', description='Credential harvesting link reported',
                category='Phishing', severity='High', affected_asset_id=1)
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
def call(app, headers):
    """call(method, route, role, **kwargs) -> response; role=None sends no token."""
    client = app.test_client()

    def _call(method, route='/incidents', role='admin', **kwargs):
        return client.open(PREFIX + route, method=method, headers=headers[role] if role else {}, **kwargs)
    return _call


@pytest.fixture
def create(call):
    def _create(role='employee', **changes):
        response = call('POST', role=role, json={**INCIDENT, **changes})
        assert response.status_code == 201, response.json
        return response.json['data']['id']
    return _create


@pytest.fixture
def set_status(call):
    def _set(incident_id, value, role='analyst'):
        return call('PUT', f'/incidents/{incident_id}/status', role, json={'status': value})
    return _set


@pytest.fixture
def assigned(call, create):
    """An incident reported by the employee and assigned to seed_analyst (id 2)."""
    incident_id = create()
    assert call('PUT', f'/incidents/{incident_id}/assign', json={'analyst_id': 2}).status_code == 200
    return incident_id
