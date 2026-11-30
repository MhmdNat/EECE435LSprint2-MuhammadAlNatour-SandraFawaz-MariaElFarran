"""Pytest suite for Service 9 (Muhammad Al Natour). Developer tests, not student screenshot evidence."""
import sqlite3
import pytest
from app import PREFIX
from conftest import PLAYBOOK
from database import get_db
from playbooks import (ACTION_FLOW, ActionRepository, PlaybookRepository, assignable_user, choice, completion_time,
                       positive_int, require_object, text)
from shared.errors import APIError
from shared.testing import issue

ADMIN = {'id': 1, 'role': 'admin'}
ANALYST = {'id': 2, 'role': 'analyst'}


# ---------- success paths ----------
def test_create_playbook_returns_201_location_and_audit(call, audit):
    response = call('POST', json=PLAYBOOK)
    assert response.status_code == 201
    data = response.json['data']
    assert response.headers['Location'] == f"{PREFIX}/playbooks/{data['id']}"
    assert (data['name'], data['severity'], data['created_by']) == ('Phishing Response', 'High', 1)
    assert len(audit.actions('Playbook creation')) == 1


def test_list_and_filter_playbooks(call, create):
    create()
    create(name='Ransomware Response', incident_category='Malware', severity='Critical')
    body = call('GET', role='auditor').json
    assert (body['status'], body['count'], len(body['data'])) == ('success', 2, 2)
    assert call('GET', '/playbooks?incident_category=Malware').json['count'] == 1
    assert call('GET', '/playbooks?severity=High').json['data'][0]['name'] == 'Phishing Response'
    assert call('GET', '/playbooks?incident_category=Malware&severity=Critical').json['count'] == 1
    assert call('GET', '/playbooks?incident_category=Malware&severity=Low').json['count'] == 0


def test_list_reports_action_count(call, playbook_id, add):
    add(playbook_id, 1)
    add(playbook_id, 2)
    assert call('GET').json['data'][0]['action_count'] == 2


def test_ordered_workflow_and_progress(call, playbook_id, add, status):
    third, first, second = (add(playbook_id, step) for step in (3, 1, 2))
    details = call('GET', f'/playbooks/{playbook_id}', 'auditor').json['data']
    assert [a['step_number'] for a in details['response_actions']] == [1, 2, 3]
    assert details['progress'] == {'total_actions': 3, 'completed_actions': 0, 'next_step': 1}
    assert status(second, status='In Progress').status_code == 409  # step 1 not done
    for action_id in (first, second, third):
        started = status(action_id, status='In Progress')
        assert started.status_code == 200
        assert started.json['data']['assigned_user_id'] == 2  # caller becomes owner
        assert status(action_id, status='Completed').json['data']['completed_at'] is not None
    progress = call('GET', f'/playbooks/{playbook_id}').json['data']['progress']
    assert progress == {'total_actions': 3, 'completed_actions': 3, 'next_step': None}


def test_add_action_returns_201_and_history_row(call, playbook_id, audit):
    response = call('POST', f'/playbooks/{playbook_id}/actions', 'analyst',
                    json={'action_description': 'Isolate host', 'step_number': 1, 'assigned_user_id': 2})
    assert response.status_code == 201
    data = response.json['data']
    assert (data['status'], data['assigned_user_id'], data['completed_at']) == ('Pending', 2, None)
    history = call('GET', f"/actions/{data['id']}/history", 'auditor').json
    assert (history['count'], history['data'][0]['from_status'], history['data'][0]['to_status']) == (1, None, 'Pending')
    assert len(audit.actions('Response action creation')) == 1


def test_start_and_complete_action_is_audited(status, audit, action_id):
    assert status(action_id, status='In Progress').json['data']['status'] == 'In Progress'
    done = status(action_id, status='Completed')
    assert (done.status_code, done.json['data']['status']) == (200, 'Completed')
    assert done.json['data']['completed_at'] >= done.json['data']['created_at']
    assert len(audit.actions('Response action update')) == 2


def test_history_tracks_every_transition(call, status, action_id):
    status(action_id, status='In Progress')
    status(action_id, status='Completed')
    history = call('GET', f'/actions/{action_id}/history', 'auditor').json['data']
    assert [row['to_status'] for row in history] == ['Pending', 'In Progress', 'Completed']
    assert [row['from_status'] for row in history] == [None, 'Pending', 'In Progress']


def test_admin_assigns_action_to_analyst(status, action_id):
    response = status(action_id, 'admin', assigned_user_id=2)
    assert (response.status_code, response.json['data']['assigned_user_id']) == (200, 2)


def test_analyst_can_assign_action_to_self(status, action_id):
    assert status(action_id, assigned_user_id=2).json['data']['assigned_user_id'] == 2


def test_delete_playbook_preserves_history(call, status, audit, playbook_id, action_id):
    status(action_id, status='In Progress')
    status(action_id, status='Completed')
    response = call('DELETE', f'/playbooks/{playbook_id}')
    assert (response.status_code, response.json['deleted_id']) == (200, playbook_id)
    assert call('GET', f'/playbooks/{playbook_id}').status_code == 404
    assert status(action_id, 'admin', status='Pending').status_code == 404  # actions cascade away
    history = call('GET', f'/actions/{action_id}/history', 'auditor').json['data']
    assert [row['to_status'] for row in history] == ['Pending', 'In Progress', 'Completed']
    assert len(audit.actions('Playbook deletion')) == 1


# ---------- validation (400) ----------
@pytest.mark.parametrize('changes', [{'name': ''}, {'name': '   '}, {'incident_category': 'Spam'},
                                     {'severity': 'Extreme'}, {'severity': 'high'}, {'description': None},
                                     {'description': ''}, {'created_by': 2}, {'name': 5}])
def test_create_playbook_rejects_invalid_fields(call, changes):
    assert call('POST', json={**PLAYBOOK, **changes}).status_code == 400


@pytest.mark.parametrize('body', [{}, [], 'text', {'name': 'Only name'}])
def test_create_playbook_rejects_bad_bodies(call, body):
    assert call('POST', json=body).status_code == 400


@pytest.mark.parametrize('field', list(PLAYBOOK))
def test_create_playbook_missing_field_is_named(call, field):
    response = call('POST', json={key: value for key, value in PLAYBOOK.items() if key != field})
    assert response.status_code == 400
    assert field in response.json['message']


@pytest.mark.parametrize('method,route', [('POST', '/playbooks'), ('POST', '/playbooks/{playbook}/actions'),
                                          ('PUT', '/actions/{action}/status')])
def test_malformed_json_is_400(call, action_id, playbook_id, method, route):
    route = route.format(playbook=playbook_id, action=action_id)
    response = call(method, route, data='{not json', content_type='application/json')
    assert (response.status_code, response.json['status']) == (400, 'error')


@pytest.mark.parametrize('body', [{'action_description': 'x', 'step_number': 0},
                                  {'action_description': 'x', 'step_number': -1},
                                  {'action_description': 'x', 'step_number': '2'},
                                  {'action_description': 'x', 'step_number': True},
                                  {'action_description': 'x', 'step_number': 1.5},
                                  {'action_description': '', 'step_number': 2},
                                  {'action_description': 'x' * 1001, 'step_number': 2},
                                  {'step_number': 2}, {'action_description': 'x'}, {},
                                  {'action_description': 'x', 'step_number': 2, 'status': 'Completed'},
                                  {'action_description': 'x', 'step_number': 2, 'assigned_user_id': 3},
                                  {'action_description': 'x', 'step_number': 2, 'assigned_user_id': 4},
                                  {'action_description': 'x', 'step_number': 2, 'assigned_user_id': 6}])
def test_add_action_rejects_invalid_body(call, playbook_id, body):
    assert call('POST', f'/playbooks/{playbook_id}/actions', json=body).status_code == 400


def test_add_action_with_unknown_assignee_is_404(call, playbook_id):
    response = call('POST', f'/playbooks/{playbook_id}/actions',
                    json={'action_description': 'x', 'step_number': 1, 'assigned_user_id': 999})
    assert response.status_code == 404


@pytest.mark.parametrize('query', ['severity=Extreme', 'incident_category=Spam', 'name=x',
                                   'severity=High&severity=Low'])
def test_list_rejects_bad_filters(call, query):
    assert call('GET', '/playbooks?' + query).status_code == 400


@pytest.mark.parametrize('body', [{'status': 'Done'}, {'status': None}, {'completed_at': '2026-01-01T00:00:00Z'},
                                  {'status': 'In Progress', 'completed_at': '2026-01-01T00:00:00Z'},
                                  {'owner': 1}, {}, {'assigned_user_id': 3}, {'assigned_user_id': 'x'}])
def test_update_status_rejects_invalid_body(status, action_id, body):
    assert status(action_id, 'admin', **body).status_code == 400


def test_update_status_rejects_non_object_body(call, action_id):
    assert call('PUT', f'/actions/{action_id}/status', json=[]).status_code == 400


@pytest.mark.parametrize('value', ['2999-01-01T00:00:00Z', '2000-01-01T00:00:00Z', 'yesterday', 12345])
def test_completed_at_must_be_valid_past_and_after_creation(status, action_id, value):
    status(action_id, status='In Progress')
    assert status(action_id, status='Completed', completed_at=value).status_code == 400
    assert status(action_id, status='Completed').status_code == 200  # still completable afterwards


# ---------- conflicts (409) ----------
def test_duplicate_playbook_name_is_409_case_insensitive(call, playbook_id):
    assert call('POST', json={**PLAYBOOK, 'name': 'PHISHING RESPONSE'}).status_code == 409


def test_duplicate_step_number_is_409(call, playbook_id, action_id):
    response = call('POST', f'/playbooks/{playbook_id}/actions', json={'action_description': 'dup', 'step_number': 1})
    assert response.status_code == 409


def test_same_step_number_allowed_in_other_playbook(create, add, action_id):
    assert add(create(name='Another'), 1) != action_id


def test_out_of_order_start_is_409(status, playbook_id, add):
    add(playbook_id, 1)
    response = status(add(playbook_id, 2), status='In Progress')
    assert response.status_code == 409
    assert 'Step 1 must be completed' in response.json['message']


@pytest.mark.parametrize('target', ['Completed', 'Pending'])
def test_status_cannot_skip_or_repeat(status, action_id, target):
    assert status(action_id, status=target).status_code == 409


def test_completed_action_is_final(status, action_id):
    status(action_id, status='In Progress')
    status(action_id, status='Completed')
    for role in ('analyst', 'admin'):
        response = status(action_id, role, status='In Progress')
        assert response.status_code == 409
        assert 'final' in response.json['message']
    assert status(action_id, 'admin', assigned_user_id=2).status_code == 409


# ---------- authentication (401) ----------
@pytest.mark.parametrize('method,route', [('GET', '/playbooks'), ('POST', '/playbooks'), ('GET', '/playbooks/1'),
                                          ('DELETE', '/playbooks/1'), ('POST', '/playbooks/1/actions'),
                                          ('PUT', '/actions/1/status'), ('GET', '/actions/1/history')])
def test_missing_token_is_401(call, audit, method, route):
    response = call(method, route, role=None)
    assert (response.status_code, response.json['status']) == (401, 'error')
    assert audit.actions('Unauthorized access attempts')


@pytest.mark.parametrize('value', ['Basic abc', 'Bearer', 'token-only'])
def test_malformed_authorization_header_is_401(client, value):
    assert client.get(PREFIX + '/playbooks', headers={'Authorization': value}).status_code == 401


@pytest.mark.parametrize('kind', ['forged', 'expired', 'garbage'])
def test_invalid_tokens_are_401(client, kind):
    token = {'forged': issue(1, 'seed_admin', 'Security Administrator').rsplit('.', 1)[0] + '.forged',
             'expired': issue(1, 'seed_admin', 'Security Administrator', minutes=-5),
             'garbage': 'garbage'}[kind]
    assert client.get(PREFIX + '/playbooks', headers={'Authorization': 'Bearer ' + token}).status_code == 401


def test_suspended_account_is_403(app, client):
    token = app.config['IDENTITY'].token('seed_suspended')
    response = client.get(PREFIX + '/playbooks', headers={'Authorization': 'Bearer ' + token})
    assert (response.status_code, response.json['status']) == (403, 'error')


# ---------- role matrix (403) ----------
@pytest.mark.parametrize('role,expected', [('admin', 200), ('analyst', 200), ('auditor', 200), ('analyst2', 200),
                                           ('employee', 403)])
def test_read_role_matrix(call, playbook_id, action_id, role, expected):
    assert call('GET', role=role).status_code == expected
    assert call('GET', f'/playbooks/{playbook_id}', role).status_code == expected
    assert call('GET', f'/actions/{action_id}/history', role).status_code == expected


@pytest.mark.parametrize('role', ['analyst', 'employee', 'auditor', 'analyst2'])
def test_only_admin_creates_and_deletes_playbooks(call, playbook_id, role):
    assert call('POST', role=role, json={**PLAYBOOK, 'name': role}).status_code == 403
    assert call('DELETE', f'/playbooks/{playbook_id}', role).status_code == 403


@pytest.mark.parametrize('role,expected', [('admin', 201), ('analyst', 201), ('analyst2', 201), ('employee', 403),
                                           ('auditor', 403)])
def test_add_action_role_matrix(call, playbook_id, role, expected):
    response = call('POST', f'/playbooks/{playbook_id}/actions', role,
                    json={'action_description': 'x', 'step_number': 9})
    assert response.status_code == expected


@pytest.mark.parametrize('role', ['employee', 'auditor'])
def test_update_status_denied_roles(status, action_id, role):
    assert status(action_id, role, status='In Progress').status_code == 403


def test_other_analyst_cannot_update_assigned_action(status, audit, playbook_id, add):
    action = add(playbook_id, 1, assigned_user_id=5)  # seed_analyst2
    assert status(action, status='In Progress').status_code == 403
    assert audit.actions('Unauthorized access attempts')
    assert status(action, 'analyst2', status='In Progress').status_code == 200


def test_admin_may_reassign_an_action_owned_by_an_analyst(status, playbook_id, add):
    action = add(playbook_id, 1, assigned_user_id=5)
    assert status(action, 'admin', assigned_user_id=2).json['data']['assigned_user_id'] == 2


def test_analyst_cannot_assign_to_someone_else(status, action_id):
    assert status(action_id, assigned_user_id=5).status_code == 403


# ---------- not found (404) ----------
def test_unknown_playbook_is_404(call):
    assert call('GET', '/playbooks/999').status_code == 404
    assert call('DELETE', '/playbooks/999').status_code == 404
    assert call('POST', '/playbooks/999/actions', json={'action_description': 'x', 'step_number': 1}).status_code == 404


def test_unknown_action_is_404(call, status):
    assert status(999, status='In Progress').status_code == 404
    assert call('GET', '/actions/999/history').status_code == 404


@pytest.mark.parametrize('route', ['/playbooks/abc', '/nothing', '/actions/1'])
def test_unknown_route_is_404_json(call, route):
    response = call('GET', route)
    assert (response.status_code, response.json['status']) == (404, 'error')


def test_wrong_method_is_405(call):
    assert call('PATCH', '/playbooks').status_code == 405


# ---------- boundary values ----------
def test_text_length_boundaries(call):
    assert call('POST', json={**PLAYBOOK, 'name': 'n' * 120, 'description': 'd' * 2000}).status_code == 201
    assert call('POST', json={**PLAYBOOK, 'name': 'n' * 121}).status_code == 400
    assert call('POST', json={**PLAYBOOK, 'description': 'd' * 2001}).status_code == 400


def test_step_number_boundaries(call, playbook_id):
    route = f'/playbooks/{playbook_id}/actions'
    assert call('POST', route, json={'action_description': 'a' * 1000, 'step_number': 1}).status_code == 201
    assert call('POST', route, json={'action_description': 'x', 'step_number': 2 ** 31}).status_code == 201
    assert call('POST', route, json={'action_description': 'x', 'step_number': 0}).status_code == 400


def test_oversized_body_is_413(call):
    assert call('POST', json={**PLAYBOOK, 'description': 'x' * (17 * 1024)}).status_code == 413


@pytest.mark.parametrize('category', ['Malware', 'Unauthorized Access', 'Phishing', 'Data Leakage',
                                      'Account Compromise', 'Denial of Service', 'Other'])
def test_every_category_accepted(call, category):
    assert call('POST', json={**PLAYBOOK, 'incident_category': category}).status_code == 201


@pytest.mark.parametrize('severity', ['Low', 'Medium', 'High', 'Critical'])
def test_every_severity_accepted(call, create, severity):
    create(severity=severity)
    assert call('GET', '/playbooks?severity=' + severity).json['count'] == 1


# ---------- dependency failures ----------
def test_audit_outage_is_503(call, audit):
    audit.available = False
    assert call('POST', json=PLAYBOOK).status_code == 503
    assert call('GET', role=None).status_code == 503


# ---------- domain / repository logic (pytest.raises) ----------
def test_require_object_rejects_bad_bodies():
    for bad in (None, [], {}, 'x'):
        with pytest.raises(APIError, match='non-empty JSON object'):
            require_object(bad, ('a',))
    with pytest.raises(APIError, match='Unknown fields: b') as info:
        require_object({'a': 1, 'b': 2}, ('a',))
    assert info.value.code == 400
    assert require_object({'a': 1}, ('a',)) == {'a': 1}


@pytest.mark.parametrize('value', ['', '  ', None, 5, 'x' * 11])
def test_text_validation(value):
    with pytest.raises(APIError, match='name must be'):
        text(value, 'name', 10)


def test_text_strips_and_accepts_limit():
    assert text(' ' + 'x' * 8 + ' ', 'name', 10) == 'x' * 8


@pytest.mark.parametrize('value', [0, -1, '1', 1.0, True, None])
def test_positive_int_rejects(value):
    with pytest.raises(APIError, match='positive integer'):
        positive_int(value, 'step_number')


def test_choice_rejects_unknown_value():
    with pytest.raises(APIError, match='status must be one of'):
        choice('Done', 'status', ACTION_FLOW)
    assert choice('Pending', 'status', ACTION_FLOW) == 'Pending'


@pytest.mark.parametrize('value', [None, 5, 'yesterday', '2999-01-01T00:00:00Z'])
def test_completion_time_rejects(value):
    with pytest.raises(APIError):
        completion_time(value)


def test_completion_time_normalises_to_utc():
    assert completion_time('2026-01-01T02:00:00+02:00') == '2026-01-01T00:00:00.000Z'
    assert completion_time('2026-01-01T00:00:00') == '2026-01-01T00:00:00.000Z'


def test_assignable_user_rules(app_ctx):
    assert assignable_user(2) == 2
    with pytest.raises(APIError, match='not found') as info:
        assignable_user(999)
    assert info.value.code == 404
    for user_id in (3, 4, 6):  # employee, auditor, suspended analyst
        with pytest.raises(APIError, match='active administrators or analysts'):
            assignable_user(user_id)


def test_playbook_repository_errors(app_ctx):
    repo = PlaybookRepository()
    with pytest.raises(APIError, match='not found') as info:
        repo.get(404)
    assert info.value.code == 404
    with pytest.raises(APIError, match='Unsupported filter'):
        repo.list({'name': 'x'})
    with pytest.raises(APIError, match='Missing required fields'):
        repo.create({'name': 'x'}, 1)
    created = repo.create(PLAYBOOK, 1)
    with pytest.raises(APIError, match='already exists') as info:
        repo.create({**PLAYBOOK, 'name': 'phishing response'}, 1)
    assert info.value.code == 409
    assert repo.delete(created['id'])['name'] == PLAYBOOK['name']
    with pytest.raises(APIError, match='not found'):
        repo.delete(created['id'])


def test_action_repository_errors(app_ctx):
    playbook = PlaybookRepository().create(PLAYBOOK, 1)
    repo = ActionRepository()
    action = repo.add(playbook['id'], {'action_description': 'one', 'step_number': 1}, ADMIN)
    with pytest.raises(APIError, match='Step 1 already exists') as info:
        repo.add(playbook['id'], {'action_description': 'dup', 'step_number': 1}, ADMIN)
    assert info.value.code == 409
    with pytest.raises(APIError, match='Missing required fields'):
        repo.add(playbook['id'], {'step_number': 2}, ADMIN)
    with pytest.raises(APIError, match='not found'):
        repo.get(999)
    with pytest.raises(APIError, match='not found'):
        repo.history(999)
    with pytest.raises(APIError, match='Invalid status transition'):
        repo.update_status(action['id'], {'status': 'Completed'}, ANALYST)
    updated, before = repo.update_status(action['id'], {'status': 'In Progress'}, ANALYST)
    assert (before['status'], updated['status'], updated['assigned_user_id']) == ('Pending', 'In Progress', 2)
    with pytest.raises(APIError, match='already In Progress'):
        repo.update_status(action['id'], {'status': 'In Progress'}, ANALYST)
    with pytest.raises(APIError, match='assigned to another user') as info:
        repo.update_status(action['id'], {'status': 'Completed'}, {'id': 5, 'role': 'analyst'})
    assert info.value.code == 403


def test_history_table_is_append_only(action_id, app_ctx):
    with pytest.raises(sqlite3.IntegrityError, match='cannot be modified'):
        get_db().execute('UPDATE action_history SET changed_by = 0')


def test_foreign_keys_enforced(app_ctx):
    with pytest.raises(sqlite3.IntegrityError):
        get_db().execute("INSERT INTO response_actions(playbook_id, action_description, step_number) "
                         "VALUES (999, 'x', 1)")
