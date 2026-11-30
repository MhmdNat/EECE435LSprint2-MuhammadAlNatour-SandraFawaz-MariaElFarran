"""Pytest suite for Service 3 (Muhammad Al Natour). Developer tests, not student screenshot evidence."""
import sqlite3
import pytest
from app import PREFIX
from conftest import INCIDENT
from database import get_db
from incidents import (CATEGORIES, LIFECYCLE, SEVERITIES, IncidentInput, IncidentRepository, check_visibility,
                       positive_int, require_object, text)
from shared.errors import APIError
from shared.testing import issue

ROLES = ['admin', 'analyst', 'employee', 'auditor', 'analyst2']


# ---------- success paths ----------
def test_create_incident_returns_201_location_and_audit(call, audit):
    response = call('POST', role='employee', json=INCIDENT)
    assert response.status_code == 201
    data = response.json['data']
    assert response.headers['Location'] == f"{PREFIX}/incidents/{data['id']}"
    assert (data['status'], data['reporter_id'], data['assigned_analyst_id']) == ('Open', 3, None)
    assert len(audit.actions('Incident creation')) == 1


def test_list_incidents(call, create):
    create()
    create(role='admin')
    body = call('GET', role='auditor').json
    assert (body['status'], body['count'], len(body['data'])) == ('success', 2, 2)


def test_incident_shows_suggested_playbooks(call, create):
    data = call('GET', f'/incidents/{create()}').json['data']
    assert data['suggested_playbooks'] == [{'id': 1, 'name': 'Phishing Response', 'action_count': 3}]
    other = create(category='Malware', severity='Low')
    assert call('GET', f'/incidents/{other}').json['data']['suggested_playbooks'] == []


def test_full_lifecycle_with_notes_and_history(call, set_status, assigned):
    for value in ('Under Investigation', 'Mitigated', 'Resolved'):
        assert set_status(assigned, value).status_code == 200, value
    note = call('POST', f'/incidents/{assigned}/notes', 'analyst', json={'content': 'Sender blocked'})
    assert note.status_code == 201
    assert set_status(assigned, 'Closed', 'admin').status_code == 200
    data = call('GET', f'/incidents/{assigned}', 'employee').json['data']
    assert data['status'] == 'Closed'
    assert data['resolved_at'] is not None
    assert data['investigation_notes'][0]['analyst_id'] == 2
    assert [row['to_status'] for row in data['status_history']] == list(LIFECYCLE)


def test_assignment_notifies_the_analyst(app, call, create):
    incident_id = create()
    response = call('PUT', f'/incidents/{incident_id}/assign', json={'analyst_id': 2})
    assert (response.status_code, response.json['notification']) == (200, 'sent')
    sent = app.config['NOTIFICATIONS'].sent
    assert [(n['user_id'], n['notification_type'], n['severity']) for n in sent] == [(2, 'Incident Assignment', 'High')]


def test_assignment_survives_notification_outage(app, call, create, audit):
    incident_id = create()
    app.config['NOTIFICATIONS'].available = False
    response = call('PUT', f'/incidents/{incident_id}/assign', json={'analyst_id': 5})
    assert (response.status_code, response.json['notification']) == (200, 'queued')
    assert response.json['data']['assigned_analyst_id'] == 5
    assert len(audit.actions('Incident assignment')) == 1


def test_status_change_is_audited(set_status, assigned, audit):
    set_status(assigned, 'Under Investigation')
    assert len(audit.actions('Incident status change')) == 1


def test_playbook_outage_returns_empty_suggestions(app, call, create):
    app.config['PLAYBOOKS'].available = False
    assert call('GET', f'/incidents/{create()}').json['data']['suggested_playbooks'] == []


# ---------- 400 validation ----------
@pytest.mark.parametrize('changes', [
    {'title': ''}, {'title': '   '}, {'title': 5}, {'severity': 'Extreme'}, {'severity': 'low'}, {'category': 'Spam'},
    {'affected_asset_id': 0}, {'affected_asset_id': -1}, {'affected_asset_id': '1'}, {'affected_asset_id': True},
    {'affected_asset_id': 1.5}, {'description': None}, {'description': ' '}, {'reporter_id': 2}, {'status': 'Closed'}])
def test_create_rejects_invalid_fields(call, changes):
    response = call('POST', json={**INCIDENT, **changes})
    assert response.status_code == 400
    assert response.json['status'] == 'error'


@pytest.mark.parametrize('missing', list(INCIDENT))
def test_create_rejects_missing_field(call, missing):
    body = {key: value for key, value in INCIDENT.items() if key != missing}
    response = call('POST', json=body)
    assert response.status_code == 400
    assert missing in response.json['message']


@pytest.mark.parametrize('body', [{}, [], 'text', 12, {'title': 'Only title'}])
def test_create_rejects_bad_body_shapes(call, body):
    assert call('POST', json=body).status_code == 400


@pytest.mark.parametrize('method,suffix', [('POST', ''), ('PUT', '/assign'), ('PUT', '/status'), ('POST', '/notes')])
def test_malformed_json_is_400(call, assigned, method, suffix):
    route = '/incidents' + (f'/{assigned}{suffix}' if suffix else '')
    response = call(method, route, data='{', content_type='application/json')
    assert response.status_code == 400
    assert response.json['status'] == 'error'


def test_wrong_content_type_is_415(call):
    assert call('POST', data='text').status_code == 415


def test_sql_injection_text_is_stored_literally(call, create):
    title = "x'); DROP TABLE incidents; --"
    incident_id = create(title=title)
    assert call('GET', f'/incidents/{incident_id}').json['data']['title'] == title


@pytest.mark.parametrize('body', [{}, {'analyst_id': '2'}, {'analyst_id': 0}, {'analyst_id': True},
                                  {'analyst_id': 2, 'extra': 1}, {'analyst': 2}])
def test_assign_rejects_bad_body(call, create, body):
    assert call('PUT', f'/incidents/{create()}/assign', json=body).status_code == 400


@pytest.mark.parametrize('analyst_id', [3, 6])  # employee, suspended analyst
def test_assign_rejects_non_analyst_and_suspended(call, create, analyst_id):
    assert call('PUT', f'/incidents/{create()}/assign', json={'analyst_id': analyst_id}).status_code == 400


@pytest.mark.parametrize('body', [{}, {'status': 'Done'}, {'status': None}, {'status': 'Open', 'x': 1},
                                  {'state': 'Open'}])
def test_status_rejects_bad_body(call, assigned, body):
    assert call('PUT', f'/incidents/{assigned}/status', json=body).status_code == 400


@pytest.mark.parametrize('body', [{}, {'content': ''}, {'content': '  '}, {'content': 5}, {'content': 'x', 'y': 1}])
def test_note_rejects_bad_body(call, assigned, body):
    assert call('POST', f'/incidents/{assigned}/notes', 'analyst', json=body).status_code == 400


# ---------- 409 lifecycle rules ----------
def test_invalid_transitions_are_rejected(call, create, set_status):
    incident_id = create()
    assert set_status(incident_id, 'Under Investigation', 'admin').status_code == 409  # unassigned
    call('PUT', f'/incidents/{incident_id}/assign', json={'analyst_id': 2})
    assert set_status(incident_id, 'Closed').status_code == 409  # skips steps
    assert set_status(incident_id, 'Open').status_code == 409  # same status
    for value in ('Under Investigation', 'Mitigated', 'Resolved'):
        set_status(incident_id, value)
    assert set_status(incident_id, 'Mitigated').status_code == 409  # backwards
    assert set_status(incident_id, 'Closed').status_code == 403  # analyst cannot close
    assert set_status(incident_id, 'Closed', 'admin').status_code == 200
    assert set_status(incident_id, 'Resolved', 'admin').status_code == 409  # nothing after Closed
    assert call('POST', f'/incidents/{incident_id}/notes', 'analyst', json={'content': 'late'}).status_code == 409
    assert call('PUT', f'/incidents/{incident_id}/assign', json={'analyst_id': 5}).status_code == 409


# ---------- 401 / 403 / 404 / 405 ----------
@pytest.mark.parametrize('method,route', [('GET', '/incidents'), ('POST', '/incidents'), ('GET', '/incidents/1'),
                                          ('PUT', '/incidents/1/assign'), ('PUT', '/incidents/1/status'),
                                          ('POST', '/incidents/1/notes')])
def test_missing_token_is_401(call, method, route):
    response = call(method, route, role=None, json=INCIDENT)
    assert response.status_code == 401
    assert response.json['status'] == 'error'


def test_invalid_tokens_are_401(app):
    client = app.test_client()
    forged = issue(1, 'seed_admin', 'Security Administrator').rsplit('.', 1)[0] + '.forged'
    expired = issue(1, 'seed_admin', 'Security Administrator', minutes=-5)
    for token in ('fake', forged, expired):
        response = client.get(PREFIX + '/incidents', headers={'Authorization': 'Bearer ' + token})
        assert response.status_code == 401, token
    assert client.get(PREFIX + '/incidents', headers={'Authorization': 'Basic abc'}).status_code == 401


def test_suspended_user_is_403(app):
    token = app.config['IDENTITY'].token('seed_suspended')
    response = app.test_client().get(PREFIX + '/incidents', headers={'Authorization': 'Bearer ' + token})
    assert (response.status_code, response.json['status']) == (403, 'error')


@pytest.mark.parametrize('role,expected', [(r, 200 if r in ('admin', 'auditor') else 403) for r in ROLES])
def test_list_role_matrix(call, role, expected):
    assert call('GET', role=role).status_code == expected


@pytest.mark.parametrize('role', ['analyst', 'auditor', 'analyst2'])
def test_create_forbidden_roles(call, role):
    assert call('POST', role=role, json=INCIDENT).status_code == 403


@pytest.mark.parametrize('role', ['analyst', 'employee', 'auditor'])
def test_assign_forbidden_roles(call, create, role):
    assert call('PUT', f'/incidents/{create()}/assign', role, json={'analyst_id': 2}).status_code == 403


@pytest.mark.parametrize('role', ['employee', 'auditor', 'analyst2'])
def test_status_and_notes_forbidden_roles(call, set_status, assigned, role):
    assert set_status(assigned, 'Under Investigation', role).status_code == 403
    assert call('POST', f'/incidents/{assigned}/notes', role, json={'content': 'x'}).status_code == 403


def test_record_visibility_and_denied_access_is_audited(call, create, assigned, audit):
    other = create(role='admin')
    assert call('GET', f'/incidents/{assigned}', 'employee').status_code == 200
    assert call('GET', f'/incidents/{other}', 'employee').status_code == 403
    assert call('GET', f'/incidents/{assigned}', 'analyst').status_code == 200
    assert call('GET', f'/incidents/{assigned}', 'analyst2').status_code == 403
    assert call('GET', f'/incidents/{assigned}', 'auditor').status_code == 200
    denied = audit.actions('Unauthorized access attempts')
    assert len(denied) == 2
    assert all(event['user_id'] for event in denied)


@pytest.mark.parametrize('method,route,body', [
    ('GET', '/incidents/999', None), ('PUT', '/incidents/999/assign', {'analyst_id': 2}),
    ('PUT', '/incidents/999/status', {'status': 'Open'}), ('POST', '/incidents/999/notes', {'content': 'x'})])
def test_unknown_incident_is_404(call, method, route, body):
    response = call(method, route, json=body)
    assert response.status_code == 404
    assert response.json == {'status': 'error', 'message': 'Incident not found'}


def test_unknown_analyst_is_404(call, create):
    assert call('PUT', f'/incidents/{create()}/assign', json={'analyst_id': 999}).status_code == 404


def test_unknown_route_and_method(call):
    assert call('GET', '/incidents/abc').status_code == 404
    assert call('DELETE', '/incidents').status_code == 405


# ---------- boundary values ----------
@pytest.mark.parametrize('field,limit', [('title', 200), ('description', 5000)])
def test_text_length_boundaries(call, field, limit):
    assert call('POST', json={**INCIDENT, field: 'a' * limit}).status_code == 201
    assert call('POST', json={**INCIDENT, field: 'a' * (limit + 1)}).status_code == 400


def test_title_is_stripped_and_single_char_allowed(call):
    assert call('POST', json={**INCIDENT, 'title': '  a  '}).json['data']['title'] == 'a'


def test_note_length_boundaries(call, assigned):
    route = f'/incidents/{assigned}/notes'
    assert call('POST', route, 'analyst', json={'content': 'n' * 5000}).status_code == 201
    assert call('POST', route, 'analyst', json={'content': 'n' * 5001}).status_code == 400


@pytest.mark.parametrize('incident_id', [0, -1, 10 ** 6])
def test_out_of_range_incident_ids_are_404(call, incident_id):
    assert call('GET', f'/incidents/{incident_id}').status_code == 404


def test_oversized_body_is_413(call):
    assert call('POST', json={**INCIDENT, 'description': 'a' * (17 * 1024)}).status_code == 413


# ---------- dependent services ----------
def test_asset_must_exist_in_service2(call):
    response = call('POST', json={**INCIDENT, 'affected_asset_id': 99})
    assert (response.status_code, response.json['message']) == (400, 'Affected asset does not exist')


def test_asset_service_down_is_503_and_nothing_stored(app, call):
    app.config['ASSETS'].available = False
    response = call('POST', json=INCIDENT)
    assert response.status_code == 503
    assert response.json['status'] == 'error'
    assert call('GET').json['count'] == 0


def test_audit_service_down_is_503(app, call):
    app.config['AUDIT'].available = False
    assert call('POST', json=INCIDENT).status_code == 503


# ---------- domain / repository logic (pytest.raises, no HTTP) ----------
@pytest.mark.parametrize('body,fragment', [
    (None, 'non-empty JSON object'), ({}, 'non-empty JSON object'), ([], 'non-empty JSON object'),
    ({**INCIDENT, 'bogus': 1}, 'Unknown fields: bogus'), ({'title': 'x'}, 'Missing required fields'),
    ({**INCIDENT, 'severity': 'Extreme'}, 'severity must be one of'),
    ({**INCIDENT, 'category': 'Spam'}, 'category must be one of')])
def test_incident_input_parse_raises(body, fragment):
    with pytest.raises(APIError, match=fragment) as error:
        IncidentInput.parse(body)
    assert error.value.code == 400


@pytest.mark.parametrize('category', CATEGORIES)
@pytest.mark.parametrize('severity', SEVERITIES)
def test_incident_input_parse_accepts_every_choice(category, severity):
    values = IncidentInput.parse({**INCIDENT, 'category': category, 'severity': severity}).values
    assert (values['category'], values['severity']) == (category, severity)


def test_helper_validators():
    with pytest.raises(APIError):
        require_object('x')
    with pytest.raises(APIError, match='positive integer'):
        positive_int(True, 'n')
    with pytest.raises(APIError, match='at most 3'):
        text('abcd', 'f', 3)
    assert positive_int(1, 'n') == 1
    assert text(' ab ', 'f', 4) == 'ab'


def test_repository_get_missing_raises_404(app_ctx):
    with pytest.raises(APIError, match='Incident not found') as error:
        IncidentRepository().get(0)
    assert error.value.code == 404


def test_repository_status_rules_raise(app_ctx):
    repo = IncidentRepository()
    admin = {'id': 1, 'role': 'admin'}
    incident = repo.create(IncidentInput.parse(INCIDENT).values, 3)
    with pytest.raises(APIError, match='Assign an analyst') as error:
        repo.change_status(incident['id'], {'status': 'Under Investigation'}, admin)
    assert error.value.code == 409
    with pytest.raises(APIError, match='already Open'):
        repo.change_status(incident['id'], {'status': 'Open'}, admin)
    with pytest.raises(APIError, match='status must be one of'):
        repo.change_status(incident['id'], {'status': 'Nope'}, admin)
    with pytest.raises(APIError, match='Only status'):
        repo.change_status(incident['id'], {'status': 'Open', 'x': 1}, admin)


def test_repository_assign_rules_raise(app_ctx):
    repo = IncidentRepository()
    incident = repo.create(IncidentInput.parse(INCIDENT).values, 3)
    with pytest.raises(APIError, match='Analyst not found') as error:
        repo.assign(incident['id'], {'analyst_id': 999})
    assert error.value.code == 404
    with pytest.raises(APIError, match='Security Analyst role'):
        repo.assign(incident['id'], {'analyst_id': 3})
    with pytest.raises(APIError, match='active analysts'):
        repo.assign(incident['id'], {'analyst_id': 6})
    updated, previous = repo.assign(incident['id'], {'analyst_id': 2})
    assert (updated['assigned_analyst_id'], previous) == (2, None)


def test_repository_create_details_and_notes(app_ctx):
    repo = IncidentRepository()
    incident = repo.create(IncidentInput.parse(INCIDENT).values, 3)
    repo.add_note(incident['id'], {'content': 'note'}, 2)
    details = repo.details(incident['id'])
    assert len(details['investigation_notes']) == 1
    assert [row['to_status'] for row in details['status_history']] == ['Open']
    assert repo.list() == [repo.get(incident['id'])]
    with pytest.raises(APIError, match='only content'):
        repo.add_note(incident['id'], {'content': 'x', 'y': 1}, 2)
    with pytest.raises(APIError) as error:
        repo.add_note(12345, {'content': 'x'}, 2)
    assert error.value.code == 404


def test_check_visibility_rules():
    incident = {'reporter_id': 3, 'assigned_analyst_id': 2}
    check_visibility(incident, {'id': 3, 'role': 'employee'})
    check_visibility(incident, {'id': 2, 'role': 'analyst'})
    check_visibility(incident, {'id': 4, 'role': 'auditor'})
    for user in ({'id': 9, 'role': 'employee'}, {'id': 5, 'role': 'analyst'}):
        with pytest.raises(APIError) as error:
            check_visibility(incident, user)
        assert error.value.code == 403


def test_database_foreign_keys_are_enforced(app_ctx):
    with pytest.raises(sqlite3.IntegrityError):
        get_db().execute("INSERT INTO investigation_notes(incident_id,analyst_id,content) VALUES(999,2,'x')")
