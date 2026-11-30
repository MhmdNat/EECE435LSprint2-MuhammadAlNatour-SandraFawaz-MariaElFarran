"""Pytest suite for Service 4 (Muhammad Al Natour). Developer tests, not student screenshot evidence."""
import pytest
from app import PREFIX
from conftest import SHA256, THREAT
from shared.errors import APIError
from shared.testing import issue
from threats import (SEARCHABLE, SEVERITIES, TYPES, UPDATABLE, ThreatInput, ThreatRepository, choice,
                     normalise_value, text)

ROLES = ['admin', 'analyst', 'employee', 'auditor', 'analyst2']
READERS = {'admin', 'analyst', 'auditor', 'analyst2'}


# ---------- success paths ----------
def test_create_threat_returns_201_location_and_audit(call, audit):
    response = call('POST', json=THREAT)
    assert response.status_code == 201
    data = response.json['data']
    assert response.headers['Location'] == f"{PREFIX}/threats/{data['id']}"
    assert (data['threat_value'], data['created_by'], data['severity']) == ('185.220.101.4', 1, 'High')
    assert len(audit.actions('Threat creation')) == 1


def test_get_threat(call, create):
    body = call('GET', f'/threats/{create()}', 'auditor').json
    assert body['status'] == 'success'
    assert {key: body['data'][key] for key in THREAT} == THREAT


def test_list_threats(call, create):
    assert call('GET', role='auditor').json['count'] == 0
    create()
    create(threat_value='10.0.0.1')
    body = call('GET', role='analyst').json
    assert (body['status'], body['count'], len(body['data'])) == ('success', 2, 2)
    assert [t['id'] for t in body['data']] == sorted(t['id'] for t in body['data'])


def test_update_threat_changes_fields_and_audits(call, create, audit):
    threat_id = create()
    before = call('GET', f'/threats/{threat_id}').json['data']
    response = call('PUT', f'/threats/{threat_id}', json={'severity': 'Critical', 'source': 'Internal SOC',
                                                         'description': 'Escalated'})
    assert response.status_code == 200
    data = response.json['data']
    assert (data['severity'], data['source'], data['description']) == ('Critical', 'Internal SOC', 'Escalated')
    assert (data['threat_type'], data['threat_value'], data['created_by']) == (
        before['threat_type'], before['threat_value'], before['created_by'])
    assert len(audit.actions('Threat update')) == 1


def test_update_without_changes_still_succeeds(call, create, audit):
    threat_id = create()
    assert call('PUT', f'/threats/{threat_id}', json={'severity': 'High'}).status_code == 200
    assert 'no changes' in audit.actions('Threat update')[0]['description']


def test_delete_threat(call, create, audit):
    threat_id = create()
    response = call('DELETE', f'/threats/{threat_id}')
    assert (response.status_code, response.json['deleted_id']) == (200, threat_id)
    assert call('GET', f'/threats/{threat_id}').status_code == 404
    assert call('GET').json['count'] == 0
    assert len(audit.actions('Threat deletion')) == 1


def test_crud_audit_trail_is_attributed_to_admin(call, create, audit):
    threat_id = create()
    call('PUT', f'/threats/{threat_id}', json={'severity': 'Critical'})
    call('DELETE', f'/threats/{threat_id}')
    actions = [event['action'] for event in audit.events if event['action'].startswith('Threat ')]
    assert actions == ['Threat creation', 'Threat update', 'Threat deletion']
    assert all(event['user_id'] == 1 for event in audit.events)


def test_high_and_critical_threats_alert_analysts(call, notifications):
    response = call('POST', json=THREAT)
    assert response.json['alerts_sent'] == 2
    assert {(n['user_id'], n['notification_type'], n['severity']) for n in notifications.sent} == {
        (2, 'Threat Alert', 'High'), (5, 'Threat Alert', 'High')}
    call('POST', json={**THREAT, 'threat_value': '10.0.0.8', 'severity': 'Critical'})
    assert len(notifications.sent) == 4


@pytest.mark.parametrize('severity', ['Low', 'Medium'])
def test_low_and_medium_threats_do_not_alert(call, notifications, severity):
    response = call('POST', json={**THREAT, 'severity': severity})
    assert response.json['alerts_sent'] == 0
    assert notifications.sent == []


def test_threat_survives_notification_outage(call, notifications):
    notifications.available = False
    response = call('POST', json=THREAT)
    assert response.status_code == 201
    assert response.json['alerts_sent'] == 2
    assert call('GET').json['count'] == 1


# ---------- normalisation ----------
@pytest.mark.parametrize('threat_type,value,expected', [
    ('Domain', 'EVIL-Login.COM.', 'evil-login.com'),
    ('File Hash', SHA256.upper(), SHA256),
    ('IP Address', '2001:0db8::0001', '2001:db8::1'),
    ('IP Address', '10.0.0.1', '10.0.0.1'),
    ('Malware Signature', 'Trojan.GenericKD.4721', 'Trojan.GenericKD.4721'),
    ('Other', 'Anything Goes', 'Anything Goes')])
def test_values_are_stored_in_canonical_form(call, create, threat_type, value, expected):
    threat_id = create(threat_type=threat_type, threat_value=value)
    assert call('GET', f'/threats/{threat_id}').json['data']['threat_value'] == expected


def test_text_fields_are_trimmed(call, create):
    data = call('GET', f"/threats/{create(source='  Feed  ', description=' note ')}").json['data']
    assert (data['source'], data['description']) == ('Feed', 'note')


# ---------- 400 validation ----------
@pytest.mark.parametrize('threat_type,value', [
    ('IP Address', '999.1.1.1'), ('IP Address', 'evil.com'), ('IP Address', '1.2.3'), ('IP Address', '1.2.3.4/24'),
    ('Domain', 'not a domain'), ('Domain', '-bad-.com'), ('Domain', '192.168.1.1'), ('Domain', 'nodots'),
    ('Domain', 'a.b'), ('Domain', 'bad_char.com'),
    ('File Hash', 'abc'), ('File Hash', 'z' * 64), ('File Hash', 'a' * 33), ('File Hash', 'a' * 65)])
def test_create_rejects_invalid_value_for_type(call, threat_type, value):
    response = call('POST', json={**THREAT, 'threat_type': threat_type, 'threat_value': value})
    assert response.status_code == 400
    assert response.json['status'] == 'error'


@pytest.mark.parametrize('changes', [
    {'threat_type': 'URL'}, {'threat_type': 'ip address'}, {'severity': 'Extreme'}, {'severity': 'high'},
    {'description': ''}, {'description': '   '}, {'description': None}, {'source': '   '}, {'source': 5},
    {'threat_value': 12345}, {'threat_value': ''}, {'created_by': 2}, {'id': 9}])
def test_create_rejects_invalid_fields(call, changes):
    response = call('POST', json={**THREAT, **changes})
    assert response.status_code == 400
    assert response.json['status'] == 'error'


@pytest.mark.parametrize('missing', list(THREAT))
def test_create_rejects_missing_field(call, missing):
    body = {key: value for key, value in THREAT.items() if key != missing}
    response = call('POST', json=body)
    assert response.status_code == 400
    assert missing in response.json['message']


@pytest.mark.parametrize('body', [{}, [], 'text', 12, {'threat_type': 'Domain'}])
def test_create_rejects_bad_body_shapes(call, body):
    assert call('POST', json=body).status_code == 400


@pytest.mark.parametrize('method,route', [('POST', '/threats'), ('PUT', '/threats/1')])
def test_malformed_json_is_400(call, create, method, route):
    create()
    response = call(method, route, data='{', content_type='application/json')
    assert response.status_code == 400
    assert response.json['status'] == 'error'


def test_wrong_content_type_is_415(call):
    assert call('POST', data='text').status_code == 415


def test_oversized_body_is_413(call):
    response = call('POST', json={**THREAT, 'description': 'x' * (17 * 1024)})
    assert response.status_code == 413
    assert response.json['status'] == 'error'


@pytest.mark.parametrize('body', [{'threat_value': '1.1.1.1'}, {'threat_type': 'Domain'}, {'created_by': 9},
                                  {'id': 4}, {'severity': 'Bad'}, {'source': ''}, {}, [], {'severity': 'Low', 'x': 1}])
def test_update_rejects_invalid_and_read_only_fields(call, create, body):
    threat_id = create()
    response = call('PUT', f'/threats/{threat_id}', json=body)
    assert response.status_code == 400
    assert call('GET', f'/threats/{threat_id}').json['data']['severity'] == 'High'


def test_read_only_update_message_explains_rule(call, create):
    response = call('PUT', f'/threats/{create()}', json={'threat_value': '1.1.1.1'})
    assert 'cannot be changed' in response.json['message']


def test_sql_injection_text_is_stored_literally(call, create):
    description = "x'); DROP TABLE threats; --"
    threat_id = create(description=description)
    assert call('GET', f'/threats/{threat_id}').json['data']['description'] == description
    assert call('GET').json['count'] == 1


# ---------- boundary values ----------
@pytest.mark.parametrize('field,limit', [('description', 2000), ('source', 120), ('threat_value', 255)])
def test_length_limits_are_inclusive(call, field, limit):
    body = {**THREAT, 'threat_type': 'Other', 'threat_value': 'v'}
    assert call('POST', json={**body, field: 'a' * limit}).status_code == 201
    other = {**body, 'threat_value': 'w'}
    assert call('POST', json={**other, field: 'a' * (limit + 1)}).status_code == 400


@pytest.mark.parametrize('label,status', [('a' * 63, 201), ('a' * 64, 400)])
def test_domain_label_length_boundary(call, label, status):
    body = {**THREAT, 'threat_type': 'Domain', 'threat_value': f'{label}.com'}
    assert call('POST', json=body).status_code == status


@pytest.mark.parametrize('length,status', [(32, 201), (40, 201), (64, 201), (31, 400), (41, 400), (63, 400)])
def test_hash_length_boundary(call, length, status):
    body = {**THREAT, 'threat_type': 'File Hash', 'threat_value': 'a' * length}
    assert call('POST', json=body).status_code == status


@pytest.mark.parametrize('value,status', [('0.0.0.0', 201), ('255.255.255.255', 201), ('256.0.0.1', 400),
                                          ('::1', 201), ('::g', 400)])
def test_ip_boundary(call, value, status):
    assert call('POST', json={**THREAT, 'threat_value': value}).status_code == status


@pytest.mark.parametrize('severity', SEVERITIES)
def test_every_severity_is_accepted(call, severity):
    assert call('POST', json={**THREAT, 'severity': severity}).status_code == 201


@pytest.mark.parametrize('threat_type,value', [('IP Address', '1.1.1.1'), ('Domain', 'a-b.com'),
                                               ('File Hash', SHA256), ('Malware Signature', 'sig'), ('Other', 'x')])
def test_every_type_is_accepted(call, threat_type, value):
    assert call('POST', json={**THREAT, 'threat_type': threat_type, 'threat_value': value}).status_code == 201


# ---------- 409 duplicates ----------
def test_duplicates_are_rejected_after_normalisation(call, create):
    create(threat_type='Domain', threat_value='evil-login.com')
    response = call('POST', json={**THREAT, 'threat_type': 'Domain', 'threat_value': 'EVIL-LOGIN.com.'})
    assert response.status_code == 409
    assert 'already exists' in response.json['message']
    assert call('GET').json['count'] == 1


def test_duplicate_ip_in_different_notation_is_409(call, create):
    create(threat_value='2001:db8::1')
    assert call('POST', json={**THREAT, 'threat_value': '2001:0DB8:0:0:0:0:0:1'}).status_code == 409


def test_same_value_with_different_type_is_allowed(call, create):
    create(threat_type='Domain', threat_value='evil-login.com')
    create(threat_type='Other', threat_value='evil-login.com')
    assert call('GET').json['count'] == 2


def test_duplicate_create_does_not_alert_or_audit(call, create, audit, notifications):
    create()
    sent, events = len(notifications.sent), len(audit.actions('Threat creation'))
    assert call('POST', json=THREAT).status_code == 409
    assert (len(notifications.sent), len(audit.actions('Threat creation'))) == (sent, events)


# ---------- search ----------
@pytest.fixture
def seeded(create):
    create()
    create(threat_type='Domain', threat_value='phish-bank.net', severity='Critical', source='PhishTank')
    create(threat_type='Domain', threat_value='fake-bank.org', severity='Medium', source='PhishTank')


@pytest.mark.parametrize('query,expected', [
    ('threat_type=Domain', 2), ('threat_value=bank', 2), ('threat_value=BANK', 2), ('severity=Critical', 1),
    ('source=phishtank', 2), ('threat_type=Domain&severity=Medium', 1), ('threat_value=185.220', 1),
    ('threat_value=nothing', 0), ('severity=Low', 0), ('threat_type=Domain&source=abuse', 0), ('', 3)])
def test_search_filters(call, seeded, query, expected):
    response = call('GET', '/threats/search?' + query, 'analyst')
    assert response.status_code == 200
    assert response.json['count'] == expected == len(response.json['data'])


@pytest.mark.parametrize('value', ["' OR 1=1 --", '%', '_', "x'; DROP TABLE threats;--"])
def test_search_treats_input_literally(call, seeded, value):
    assert call('GET', '/threats/search', query_string={'source': value}).json['count'] == 0
    assert call('GET').json['count'] == 3


@pytest.mark.parametrize('query', ['threat_type=URL', 'severity=Extreme', 'description=x', 'created_by=1', 'id=1',
                                   'source=', 'source=%20%20', 'source=a&source=b', 'source=' + 'a' * 256])
def test_search_rejects_bad_queries(call, query):
    response = call('GET', '/threats/search?' + query)
    assert response.status_code == 400
    assert response.json['status'] == 'error'


def test_search_value_length_boundary(call, seeded):
    assert call('GET', '/threats/search?source=' + 'a' * 255).status_code == 200


# ---------- 401 / 403 / 404 / 405 ----------
PROTECTED = [('GET', '/threats', None), ('GET', '/threats/1', None), ('GET', '/threats/search?severity=High', None),
             ('POST', '/threats', THREAT), ('PUT', '/threats/1', {'severity': 'Low'}), ('DELETE', '/threats/1', None)]


@pytest.mark.parametrize('method,route,body', PROTECTED)
def test_missing_token_is_401(app, audit, method, route, body):
    response = app.test_client().open(PREFIX + route, method=method, json=body)
    assert response.status_code == 401
    assert response.json['status'] == 'error'
    assert audit.actions('Unauthorized access attempts')


def _bad_tokens():
    forged = issue(1, 'seed_admin', 'Security Administrator').rsplit('.', 1)[0] + '.forged'
    return {'garbage': 'Bearer fake', 'forged': 'Bearer ' + forged,
            'expired': 'Bearer ' + issue(1, 'seed_admin', 'Security Administrator', minutes=-5),
            'wrong_scheme': 'Basic abc', 'no_token': 'Bearer', 'extra_part': 'Bearer a b'}


@pytest.mark.parametrize('kind', list(_bad_tokens()))
def test_invalid_token_is_401(app, kind):
    response = app.test_client().get(PREFIX + '/threats', headers={'Authorization': _bad_tokens()[kind]})
    assert response.status_code == 401
    assert response.json['status'] == 'error'


def test_token_for_unknown_user_is_rejected(app):
    token = issue(99, 'ghost', 'Security Administrator')
    response = app.test_client().get(PREFIX + '/threats', headers={'Authorization': 'Bearer ' + token})
    assert response.status_code in (401, 403)


def test_suspended_account_is_403(app):
    token = app.config['IDENTITY'].token('seed_suspended')
    response = app.test_client().get(PREFIX + '/threats', headers={'Authorization': 'Bearer ' + token})
    assert (response.status_code, response.json['status']) == (403, 'error')


@pytest.mark.parametrize('role', ROLES)
@pytest.mark.parametrize('route', ['/threats', '/threats/{id}', '/threats/search?severity=High'])
def test_read_role_matrix(call, create, route, role):
    threat_id = create()
    response = call('GET', route.format(id=threat_id), role)
    assert response.status_code == (200 if role in READERS else 403)


@pytest.mark.parametrize('role', [r for r in ROLES if r != 'admin'])
def test_write_endpoints_are_admin_only(call, create, audit, role):
    threat_id = create()
    assert call('POST', role=role, json={**THREAT, 'threat_value': '8.8.4.4'}).status_code == 403
    assert call('PUT', f'/threats/{threat_id}', role, json={'severity': 'Low'}).status_code == 403
    assert call('DELETE', f'/threats/{threat_id}', role).status_code == 403
    assert call('GET', f'/threats/{threat_id}').json['data']['severity'] == 'High'
    assert call('GET').json['count'] == 1
    assert audit.actions('Unauthorized access attempts')


def test_forbidden_checked_before_validation_and_existence(call):
    assert call('POST', role='analyst', json={}).status_code == 403
    assert call('PUT', '/threats/999', 'auditor', json={'severity': 'Low'}).status_code == 403
    assert call('DELETE', '/threats/999', 'employee').status_code == 403


@pytest.mark.parametrize('method,route,body', [
    ('GET', '/threats/999', None), ('PUT', '/threats/999', {'severity': 'Low'}), ('DELETE', '/threats/999', None),
    ('GET', '/threats/0', None), ('GET', '/threats/-1', None)])
def test_unknown_threat_is_404(call, method, route, body):
    response = call(method, route, json=body)
    assert response.status_code == 404
    assert response.json['status'] == 'error'


def test_delete_twice_is_404(call, create):
    threat_id = create()
    assert call('DELETE', f'/threats/{threat_id}').status_code == 200
    assert call('DELETE', f'/threats/{threat_id}').status_code == 404


@pytest.mark.parametrize('route', ['/threats/abc', '/nothing', '/threats/1/extra'])
def test_unknown_route_is_404(call, route):
    assert call('GET', route).status_code == 404


def test_unknown_route_outside_prefix_is_404(app):
    assert app.test_client().get('/threats').status_code == 404


@pytest.mark.parametrize('method,route', [('DELETE', '/threats'), ('PUT', '/threats'), ('POST', '/threats/1'),
                                          ('POST', '/threats/search')])
def test_unsupported_method_is_405(call, method, route):
    assert call(method, route).status_code == 405


# ---------- 503 dependency outages ----------
def test_audit_service_down_is_503(app, call):
    app.config['AUDIT'].available = False
    assert call('POST', json=THREAT).status_code == 503


def test_audit_down_turns_unauthenticated_request_into_503(app):
    app.config['AUDIT'].available = False
    response = app.test_client().get(PREFIX + '/threats')
    assert response.status_code == 503
    assert response.json['status'] == 'error'


def test_reads_work_while_audit_is_down(app, call, create):
    threat_id = create()
    app.config['AUDIT'].available = False
    assert call('GET', f'/threats/{threat_id}').status_code == 200
    assert call('GET', '/threats/search?severity=High').status_code == 200


# ---------- domain / repository logic (pytest.raises, no HTTP) ----------
@pytest.mark.parametrize('body,fragment', [
    ({}, 'non-empty JSON object'), ([], 'non-empty JSON object'), ('x', 'non-empty JSON object'),
    ({'threat_type': 'Domain'}, 'Missing required fields'),
    ({**THREAT, 'extra': 1}, 'Unknown or read-only fields: extra'),
    ({**THREAT, 'threat_type': 'URL'}, 'threat_type must be one of'),
    ({**THREAT, 'severity': 'Extreme'}, 'severity must be one of'),
    ({**THREAT, 'source': ''}, 'source must be a non-empty string'),
    ({**THREAT, 'threat_value': 'nope'}, 'valid IPv4 or IPv6')])
def test_threat_input_parse_raises(body, fragment):
    with pytest.raises(APIError, match=fragment) as error:
        ThreatInput.parse(body)
    assert error.value.code == 400


def test_threat_input_partial_rules():
    assert ThreatInput.parse({'severity': 'Low'}, partial=True).values == {'severity': 'Low'}
    with pytest.raises(APIError, match='cannot be changed'):
        ThreatInput.parse({'threat_value': '1.1.1.1'}, partial=True)
    with pytest.raises(APIError, match='non-empty JSON object'):
        ThreatInput.parse({}, partial=True)


def test_threat_input_parse_returns_normalised_values():
    values = ThreatInput.parse({**THREAT, 'threat_type': 'Domain', 'threat_value': ' EXAMPLE.com. '}).values
    assert values['threat_value'] == 'example.com'


@pytest.mark.parametrize('threat_type,value,fragment', [
    ('IP Address', 'x', 'valid IPv4 or IPv6'), ('Domain', 'x', 'valid domain'), ('File Hash', 'x', 'hex MD5')])
def test_normalise_value_raises(threat_type, value, fragment):
    with pytest.raises(APIError, match=fragment):
        normalise_value(threat_type, value)


def test_normalise_value_passes_other_types_through():
    assert normalise_value('Other', 'Raw Value') == 'Raw Value'
    assert normalise_value('Malware Signature', 'X') == 'X'


def test_text_and_choice_helpers_raise():
    assert text(' hi ', 'f', 5) == 'hi'
    assert text('a' * 5, 'f', 5) == 'aaaaa'
    for bad in ('', '   ', None, 3, 'a' * 6):
        with pytest.raises(APIError, match='at most 5'):
            text(bad, 'f', 5)
    assert choice('Low', 'severity', SEVERITIES) == 'Low'
    with pytest.raises(APIError, match='severity must be one of'):
        choice('low', 'severity', SEVERITIES)


def test_repository_get_missing_raises_404(app_ctx):
    with pytest.raises(APIError, match='not found') as error:
        ThreatRepository().get(1)
    assert error.value.code == 404


def test_repository_update_and_delete_missing_raise_404(app_ctx):
    repository = ThreatRepository()
    with pytest.raises(APIError) as error:
        repository.update(5, {'severity': 'Low'})
    assert error.value.code == 404
    with pytest.raises(APIError) as error:
        repository.delete(5)
    assert error.value.code == 404


def test_repository_create_duplicate_raises_409(app_ctx):
    repository = ThreatRepository()
    values = ThreatInput.parse(THREAT).values
    created = repository.create(values, 1)
    with pytest.raises(APIError, match=f"id {created['id']}") as error:
        repository.create(values, 1)
    assert error.value.code == 409


def test_repository_search_raises_on_bad_filters(app_ctx):
    repository = ThreatRepository()
    with pytest.raises(APIError, match='Unsupported search field'):
        repository.search({'description': 'x'})
    with pytest.raises(APIError, match='1 to 255'):
        repository.search({'source': ' '})
    with pytest.raises(APIError, match='1 to 255'):
        repository.search({'source': 'a' * 256})
    with pytest.raises(APIError, match='threat_type must be one of'):
        repository.search({'threat_type': 'URL'})
    with pytest.raises(APIError, match='severity must be one of'):
        repository.search({'severity': 'Nope'})


def test_repository_round_trip(app_ctx):
    repository = ThreatRepository()
    created = repository.create(ThreatInput.parse(THREAT).values, 7)
    assert created['created_by'] == 7
    before, after = repository.update(created['id'], {'severity': 'Low'})
    assert (before['severity'], after['severity']) == ('High', 'Low')
    assert [t['id'] for t in repository.search({'severity': 'Low'})] == [created['id']]
    assert repository.delete(created['id'])['id'] == created['id']
    assert repository.search({}) == []


def test_constants_are_consistent():
    assert set(UPDATABLE) <= set(SEARCHABLE) | {'description'}
    assert 'threat_value' not in UPDATABLE and 'threat_type' not in UPDATABLE
    assert len(TYPES) == 5 and len(SEVERITIES) == 4
