"""Builds MuhammadAlNatour.postman_collection.json. Usage: python build_collection.py MuhammadAlNatour.postman_collection.json"""
import json
import sys

AUTHOR = 'Muhammad Al Natour'
P = '{{s3_url}}/muhammadalnatour'


def req(name, method, path, desc, status, token=None, body=None, raw=None, tests=()):
    exec_lines = [f"pm.test('HTTP {status}', () => pm.response.to.have.status({status}));",
                  "pm.test('Consistent response envelope', () => pm.expect(pm.response.json()).to.have.property('status'));"]
    if status >= 400:
        exec_lines.append("pm.test('Error format', () => { const j = pm.response.json(); "
                          "pm.expect(j.status).to.eql('error'); pm.expect(j.message).to.be.a('string'); });")
    exec_lines += list(tests)
    request = {'method': method, 'header': [], 'url': P + path,
               'description': f'{desc} Expected HTTP status: {status}. Developed by {AUTHOR}.',
               'auth': {'type': 'bearer', 'bearer': [{'key': 'token', 'value': token, 'type': 'string'}]}
               if token else {'type': 'noauth'}}
    if body is not None or raw is not None:
        request['header'].append({'key': 'Content-Type', 'value': 'application/json'})
        request['body'] = {'mode': 'raw', 'raw': raw if raw is not None else json.dumps(body, indent=2),
                           'options': {'raw': {'language': 'json'}}}
    return {'name': name, 'request': request,
            'event': [{'listen': 'test', 'script': {'type': 'text/javascript', 'exec': exec_lines}}]}


def login(n, role, username):
    return req(f'{n} Login {role}', 'POST', '/dev/login',
               'Local development identity adapter. Set demo_password in a local Postman environment; '
               'the token is saved automatically.', 200,
               raw='{\n  "username": "' + username + '",\n  "password": "{{demo_password}}"\n}',
               tests=[f"if (pm.response.code === 200) pm.environment.set('s3_token_{role}', pm.response.json().data.access_token);"])


INCIDENT = {'title': 'Phishing email targeting finance', 'description': 'Employee received a credential-harvesting link',
            'category': 'Phishing', 'severity': 'High', 'affected_asset_id': 1}
CRITICAL = {'title': 'Ransomware on file server', 'description': 'Files encrypted on the shared drive',
            'category': 'Malware', 'severity': 'Critical', 'affected_asset_id': 2}


def step(n, value, role='analyst', note=''):
    return req(f'{n} Status -> {value} ({role})', 'PUT', '/incidents/{{s3_incident_id}}/status',
               f'Advances the lifecycle one step to {value}.{note}', 200, '{{s3_token_' + role + '}}',
               {'status': value}, tests=[f"pm.test('Status is {value}', () => pm.expect(pm.response.json().data.status).to.eql('{value}'));"])


auth = [login('01', 'admin', 'muhammad_admin'), login('02', 'analyst', 'demo_analyst'),
        login('03', 'employee', 'demo_employee'), login('04', 'auditor', 'demo_auditor'),
        login('05', 'analyst2', 'demo_analyst2'),
        req('06 Login with wrong password', 'POST', '/dev/login', 'Failed authentication: wrong password.', 401,
            body={'username': 'muhammad_admin', 'password': 'wrong-password'})]

lifecycle = [
    req('10 Employee reports incident (High)', 'POST', '/incidents',
        'Regular employee reports a phishing incident. Reporter is taken from the token, not the body.', 201,
        '{{s3_token_employee}}', INCIDENT,
        tests=["if (pm.response.code === 201) pm.environment.set('s3_incident_id', pm.response.json().data.id);",
               "pm.test('Starts Open and unassigned', () => { const d = pm.response.json().data; "
               "pm.expect(d.status).to.eql('Open'); pm.expect(d.assigned_analyst_id).to.eql(null); });"]),
    req('11 Admin creates incident (Critical)', 'POST', '/incidents', 'Administrator creates a critical malware incident.',
        201, '{{s3_token_admin}}', CRITICAL,
        tests=["if (pm.response.code === 201) pm.environment.set('s3_incident_id_2', pm.response.json().data.id);"]),
    req('12 Admin retrieves all incidents', 'GET', '/incidents', 'Lists every incident with status and assigned analyst.',
        200, '{{s3_token_admin}}', tests=["pm.test('Has count and data', () => pm.expect(pm.response.json().count).to.be.at.least(2));"]),
    req('13 Auditor retrieves specific incident', 'GET', '/incidents/{{s3_incident_id}}',
        'Read-only auditor retrieves full incident details including notes and status history.', 200, '{{s3_token_auditor}}'),
    req('14 Admin assigns incident to analyst', 'PUT', '/incidents/{{s3_incident_id}}/assign',
        'Assigns the incident to demo_analyst (user 2). The assignee must hold the Security Analyst role. Recorded in audit logs.',
        200, '{{s3_token_admin}}', {'analyst_id': 2},
        tests=["pm.test('Assigned to analyst 2', () => pm.expect(pm.response.json().data.assigned_analyst_id).to.eql(2));"]),
    step('15', 'Under Investigation'),
    req('16 Analyst adds investigation note', 'POST', '/incidents/{{s3_incident_id}}/notes',
        'Assigned analyst records investigation details linked to this incident.', 201, '{{s3_token_analyst}}',
        {'content': 'Analysed email headers; sender domain blocked at the mail gateway.'}),
    step('17', 'Mitigated'),
    step('18', 'Resolved', note=' Sets resolved_at.'),
    step('19', 'Closed', 'admin', ' Only a Security Administrator may close.'),
    req('20 Employee tracks own incident', 'GET', '/incidents/{{s3_incident_id}}',
        'Reporter tracks the final status, notes and status history of their incident.', 200, '{{s3_token_employee}}',
        tests=["pm.test('Closed with notes and full history', () => { const d = pm.response.json().data; "
               "pm.expect(d.status).to.eql('Closed'); pm.expect(d.investigation_notes.length).to.be.at.least(1); "
               "pm.expect(d.status_history.length).to.eql(5); });"]),
]

errors = [
    req('30 No token', 'GET', '/incidents', 'Authentication error: missing Authorization header.', 401),
    req('31 Invalid token', 'GET', '/incidents', 'Authentication error: unknown bearer token.', 401, 'not-a-real-token'),
    req('32 Missing required fields', 'POST', '/incidents', 'Validation error: description, category, severity and affected_asset_id missing.',
        400, '{{s3_token_employee}}', {'title': 'Only a title'}),
    req('33 Invalid severity value', 'POST', '/incidents', 'Validation error: severity must be Low, Medium, High or Critical.',
        400, '{{s3_token_employee}}', {**INCIDENT, 'severity': 'Extreme'}),
    req('34 Malformed JSON body', 'POST', '/incidents', 'Validation error: body is not valid JSON.', 400,
        '{{s3_token_employee}}', raw='{"title": "broken"'),
    req('35 Incident not found', 'GET', '/incidents/999999', 'Resource error: incident ID does not exist.', 404, '{{s3_token_admin}}'),
    req('36 Auditor tries to create incident', 'POST', '/incidents', 'Permission error: auditors are read-only.', 403,
        '{{s3_token_auditor}}', INCIDENT),
    req('37 Analyst tries to list all incidents', 'GET', '/incidents', 'Permission error: analysts may only view assigned incidents.',
        403, '{{s3_token_analyst}}'),
    req("38 Employee views another user's incident", 'GET', '/incidents/{{s3_incident_id_2}}',
        'Permission error: employees can only view incidents they reported.', 403, '{{s3_token_employee}}'),
    req('39 Analyst tries to assign incident', 'PUT', '/incidents/{{s3_incident_id_2}}/assign',
        'Permission error: only administrators assign incidents.', 403, '{{s3_token_analyst}}', {'analyst_id': 2}),
    req('40 Assign to non-analyst user', 'PUT', '/incidents/{{s3_incident_id_2}}/assign',
        'Validation error: user 3 is a Regular Employee, not a Security Analyst.', 400, '{{s3_token_admin}}', {'analyst_id': 3}),
    req('41 Invalid transition Open -> Closed', 'PUT', '/incidents/{{s3_incident_id_2}}/status',
        'Lifecycle error: an incident cannot skip investigation steps.', 409, '{{s3_token_admin}}', {'status': 'Closed'}),
    req('42 Unassigned analyst updates status', 'PUT', '/incidents/{{s3_incident_id}}/status',
        'Permission error: demo_analyst2 is not assigned to this incident.', 403, '{{s3_token_analyst2}}', {'status': 'Closed'}),
    req('43 Note on closed incident', 'POST', '/incidents/{{s3_incident_id}}/notes',
        'Conflict: closed incidents no longer accept investigation notes.', 409, '{{s3_token_analyst}}', {'content': 'Late note'}),
]

collection = {
    'info': {'name': f'{AUTHOR} - Services 3, 4, 9',
             'schema': 'https://schema.getpostman.com/json/collection/v2.1.0/collection.json',
             'description': 'One folder per independent service; each service runs on its own port with its own '
                            'database and tokens. Run each service folder top to bottom against your local servers. '
                            'Local auth adapter only; integrate with team identity/audit services later.'},
    'variable': [{'key': 's3_url', 'value': 'http://127.0.0.1:5003', 'type': 'string'}],
    'item': [{'name': 'Service 3 - Incident Management (port 5003)',
              'item': [{'name': '1 Authentication', 'item': auth},
                       {'name': '2 Incident lifecycle', 'item': lifecycle},
                       {'name': '3 Error handling', 'item': errors}]}],
}
with open(sys.argv[1], 'w', encoding='utf-8', newline='\n') as handle:
    json.dump(collection, handle, indent=2)
    handle.write('\n')
