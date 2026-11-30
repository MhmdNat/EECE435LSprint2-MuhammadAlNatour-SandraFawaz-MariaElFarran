"""Tests for scripts/bootstrap.py. All HTTP and subprocess calls are faked; no service is started.

Run from the repository root: python -m pytest scripts/tests -v
"""
import sys
from pathlib import Path
from urllib import error

import pytest

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import run_all  # noqa: E402
from scripts import bootstrap  # noqa: E402

FAKE_PASSWORD = 'fake-test-password-123'  # obviously fake, never a real credential
IDENTITY = 'http://identity.test:5001'


class FakeCall:
    """Stands in for bootstrap.call: returns queued (status, body) pairs and records each request."""

    def __init__(self, *responses):
        self.responses = list(responses)
        self.requests = []

    def __call__(self, method, url, token=None, body=None):
        self.requests.append({'method': method, 'url': url, 'token': token, 'body': body})
        return self.responses.pop(0)


LOGIN_OK = (200, {'status': 'success', 'data': {'token': 'fake.jwt.token'}})


# 1. Missing or short SEED_PASSWORD ------------------------------------------------------------

@pytest.mark.parametrize('value', [None, '', 'short', ' ' * 12, 'elevenchars'])
def test_main_rejects_missing_or_short_seed_password(monkeypatch, value):
    if value is None:
        monkeypatch.delenv('SEED_PASSWORD', raising=False)
    else:
        monkeypatch.setenv('SEED_PASSWORD', value)
    monkeypatch.setattr(bootstrap, 'seed_test_users', lambda env: pytest.fail('must not seed'))
    monkeypatch.setattr(bootstrap, 'call', lambda *a, **k: pytest.fail('must not call Service 1'))
    with pytest.raises(SystemExit) as exit_info:
        bootstrap.main()
    assert 'SEED_PASSWORD' in str(exit_info.value.code)


def test_seed_failure_exits_with_setup_message(monkeypatch):
    class Result:
        returncode, stdout, stderr = 1, '', 'disk is read-only'
    monkeypatch.setattr(bootstrap.subprocess, 'run', lambda *a, **k: Result())
    with pytest.raises(SystemExit, match=r'(?s)Setup failed.*disk is read-only'):
        bootstrap.seed_test_users({'SEED_PASSWORD': FAKE_PASSWORD})


# 2. Registration: 201 / 409 / other code, and login failure ----------------------------------

@pytest.mark.parametrize('status, message', [
    (201, 'service account registered'),
    (409, 'service account already exists'),
    (500, 'service account not registered (HTTP 500)'),
])
def test_register_service_account_reports_status(monkeypatch, capsys, status, message):
    fake = FakeCall(LOGIN_OK, (status, {}))
    monkeypatch.setattr(bootstrap, 'call', fake)
    assert bootstrap.register_service_account(FAKE_PASSWORD, IDENTITY + '/') == status
    assert message in capsys.readouterr().out
    login, register = fake.requests
    assert login['url'] == IDENTITY + '/users/login'
    assert login['body'] == {'identifier': 'seed_admin', 'password': FAKE_PASSWORD}
    assert register['url'] == IDENTITY + '/users/register'
    assert register['token'] == 'fake.jwt.token'
    assert register['body']['username'] == 'svc_muhammadalnatour'
    assert register['body']['role'] == 'Security Administrator'
    assert register['body']['password'] == FAKE_PASSWORD


def test_register_uses_separate_service_password_when_given(monkeypatch):
    fake = FakeCall(LOGIN_OK, (201, {}))
    monkeypatch.setattr(bootstrap, 'call', fake)
    bootstrap.register_service_account(FAKE_PASSWORD, IDENTITY, service_password='other-fake-password-456')
    assert fake.requests[0]['body']['password'] == FAKE_PASSWORD
    assert fake.requests[1]['body']['password'] == 'other-fake-password-456'


def test_register_stops_when_seed_admin_cannot_log_in(monkeypatch, capsys):
    fake = FakeCall((401, {'status': 'error', 'message': 'Invalid credentials'}))
    monkeypatch.setattr(bootstrap, 'call', fake)
    assert bootstrap.register_service_account(FAKE_PASSWORD, IDENTITY) == 401
    assert len(fake.requests) == 1
    assert 'seed_admin could not log in' in capsys.readouterr().out


@pytest.mark.parametrize('status, exit_code', [(201, 0), (409, 0), (500, 1)])
def test_main_seeds_waits_and_registers(monkeypatch, status, exit_code):
    monkeypatch.setenv('SEED_PASSWORD', FAKE_PASSWORD)
    monkeypatch.delenv('SERVICE_PASSWORD', raising=False)
    monkeypatch.setenv('IDENTITY_URL', IDENTITY)
    seeded, waited = [], []
    monkeypatch.setattr(bootstrap, 'seed_test_users', lambda env: seeded.append(env['SEED_PASSWORD']) or '')
    monkeypatch.setattr(bootstrap, 'wait_for', lambda url, timeout: waited.append(url) or True)
    fake = FakeCall(LOGIN_OK, (status, {}))
    monkeypatch.setattr(bootstrap, 'call', fake)
    assert bootstrap.main() == exit_code
    assert seeded == [FAKE_PASSWORD]
    assert waited == [IDENTITY]
    assert fake.requests[1]['body']['password'] == FAKE_PASSWORD


# 3. wait_for timeout ---------------------------------------------------------------------------

def test_wait_for_times_out_when_service_unreachable(monkeypatch):
    attempts = []

    def unreachable(url, timeout):
        attempts.append(url)
        raise error.URLError('connection refused')
    monkeypatch.setattr(bootstrap.request, 'urlopen', unreachable)
    assert bootstrap.wait_for(IDENTITY, timeout=0.2, interval=0.05) is False
    assert len(attempts) >= 2


def test_wait_for_returns_once_service_answers(monkeypatch):
    replies = [error.URLError('refused'), error.HTTPError(IDENTITY, 404, 'Not Found', {}, None)]

    def flaky(url, timeout):
        raise replies.pop(0)
    monkeypatch.setattr(bootstrap.request, 'urlopen', flaky)
    assert bootstrap.wait_for(IDENTITY, timeout=5, interval=0.01) is True


def test_main_exits_when_service1_never_answers(monkeypatch):
    monkeypatch.setenv('SEED_PASSWORD', FAKE_PASSWORD)
    monkeypatch.setattr(bootstrap, 'seed_test_users', lambda env: '')
    monkeypatch.setattr(bootstrap, 'wait_for', lambda url, timeout: False)
    monkeypatch.setattr(bootstrap, 'call', lambda *a, **k: pytest.fail('must not call Service 1'))
    with pytest.raises(SystemExit, match='did not answer'):
        bootstrap.main()


# 4. run_all.py uses the same code --------------------------------------------------------------

def test_run_all_uses_bootstrap_functions():
    assert run_all.register_service_account is bootstrap.register_service_account
    assert run_all.seed_test_users is bootstrap.seed_test_users
    assert run_all.SERVICE_ACCOUNT == bootstrap.SERVICE_ACCOUNT == 'svc_muhammadalnatour'


def test_run_all_initialize_seeds_through_bootstrap(monkeypatch):
    seeded, commands = [], []
    monkeypatch.setattr(run_all, 'seed_test_users', lambda env: seeded.append(env))

    class Result:
        returncode, stdout, stderr = 0, '', ''
    monkeypatch.setattr(run_all.subprocess, 'run', lambda args, **k: commands.append(args[1:]) or Result())
    env = {'SEED_PASSWORD': FAKE_PASSWORD}
    run_all.initialize(env)
    assert seeded == [env]
    assert ['-m', 'service1.database', '--seed-test-users'] not in commands
    assert ['-m', 'service5.database'] in commands
