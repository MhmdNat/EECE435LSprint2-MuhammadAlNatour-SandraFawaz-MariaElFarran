"""Req 5 status-code evidence for Service 9 (Muhammad Al Natour): 400, 401, 403, 404, 500, 503 and the error body."""
import logging
import sqlite3
import pytest
from app import PREFIX
from conftest import PLAYBOOK
from playbooks import PlaybookRepository

DETAIL = 'no such table: secret_table in /srv/private/app.sqlite3'
HUGE_ID = '99999999999999999999'  # larger than SQLite's 64-bit integer range


def assert_error(response, code):
    assert response.status_code == code
    assert response.json['status'] == 'error'
    assert isinstance(response.json['message'], str) and response.json['message']
    assert set(response.json) == {'status', 'message'}


def test_400_malformed_json(call):
    assert_error(call('POST', '/playbooks', data='{not json', content_type='application/json'), 400)


def test_400_empty_object(call):
    assert_error(call('POST', '/playbooks', json={}), 400)


def test_401_missing_token(call):
    assert_error(call('GET', '/playbooks', role=None), 401)


def test_401_invalid_token(app):
    response = app.test_client().get(PREFIX + '/playbooks', headers={'Authorization': 'Bearer not-a-real-token'})
    assert_error(response, 401)


def test_403_role_not_allowed(call):
    assert_error(call('GET', '/playbooks', 'employee'), 403)


def test_404_unknown_id(call):
    assert_error(call('GET', '/playbooks/999999'), 404)


@pytest.mark.parametrize('route', ['/playbooks/' + HUGE_ID, '/actions/' + HUGE_ID + '/history'])
def test_404_id_beyond_sqlite_integer_range(call, route):
    assert_error(call('GET', route), 404)


def test_500_is_generic_and_leaks_nothing(call, monkeypatch, caplog):
    def broken(*args, **kwargs):
        raise sqlite3.OperationalError(DETAIL)
    monkeypatch.setattr(PlaybookRepository, 'list', broken)
    with caplog.at_level(logging.ERROR):
        response = call('GET', '/playbooks')
    assert response.status_code == 500
    assert response.json == {'status': 'error', 'message': 'Internal server error'}
    body = response.get_data(as_text=True)
    for leak in ('Traceback', 'sqlite3', 'secret_table', '/srv/private', 'File "', '.py'):
        assert leak not in body
    assert 'secret_table' in caplog.text  # the detail is logged server-side only


def test_503_dependency_unavailable(app, call):
    app.config['AUDIT'].available = False
    assert_error(call('POST', '/playbooks', json=PLAYBOOK), 503)
