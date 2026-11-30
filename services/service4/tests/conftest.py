"""Shared pytest fixtures for Service 4 (Muhammad Al Natour): temp DB and fake dependent services."""
from pathlib import Path
import sys
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from app import PREFIX, create_app  # noqa: E402
from database import initialize  # noqa: E402
from shared import testing  # noqa: E402

THREAT = dict(threat_type='IP Address', threat_value='185.220.101.4', description='Tor exit node used in brute force',
              severity='High', source='AbuseIPDB')
USERS = {'admin': 'seed_admin', 'analyst': 'seed_analyst', 'employee': 'seed_employee',
         'auditor': 'seed_auditor', 'analyst2': 'seed_analyst2'}
SHA256 = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'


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
def notifications(app):
    return app.config['NOTIFICATIONS']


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

    def _call(method, route='/threats', role='admin', **kwargs):
        return client.open(PREFIX + route, method=method, headers=headers[role] if role else {}, **kwargs)
    return _call


@pytest.fixture
def create(call):
    def _create(**changes):
        response = call('POST', json={**THREAT, **changes})
        assert response.status_code == 201, response.json
        return response.json['data']['id']
    return _create
