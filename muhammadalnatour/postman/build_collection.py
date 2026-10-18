"""Builds MuhammadAlNatour.postman_collection.json. Usage: python build_collection.py MuhammadAlNatour.postman_collection.json"""
import json
import sys

AUTHOR = 'Muhammad Al Natour'
PREFIX = '/muhammadalnatour'


def req(name, method, path, desc, status, token=None, body=None, raw=None, tests=(), base='{{s3_url}}', pre=()):
    exec_lines = [f"pm.test('HTTP {status}', () => pm.response.to.have.status({status}));",
                  "pm.test('Consistent response envelope', () => pm.expect(pm.response.json()).to.have.property('status'));"]
    if status >= 400:
        exec_lines.append("pm.test('Error format', () => { const j = pm.response.json(); "
                          "pm.expect(j.status).to.eql('error'); pm.expect(j.message).to.be.a('string'); });")
    exec_lines += list(tests)
    request = {'method': method, 'header': [], 'url': base + PREFIX + path,
               'description': f'{desc} Expected HTTP status: {status}. Developed by {AUTHOR}.',
               'auth': {'type': 'bearer', 'bearer': [{'key': 'token', 'value': token, 'type': 'string'}]}
               if token else {'type': 'noauth'}}
    if body is not None or raw is not None:
        request['header'].append({'key': 'Content-Type', 'value': 'application/json'})
        request['body'] = {'mode': 'raw', 'raw': raw if raw is not None else json.dumps(body, indent=2),
                           'options': {'raw': {'language': 'json'}}}
    events = [{'listen': 'test', 'script': {'type': 'text/javascript', 'exec': exec_lines}}]
    if pre:
        events.insert(0, {'listen': 'prerequest', 'script': {'type': 'text/javascript', 'exec': list(pre)}})
    return {'name': name, 'request': request, 'event': events}


def login(n, role, username, service='s3'):
    return req(f'{n} Login {role}', 'POST', '/dev/login',
               'Local development identity adapter. Set demo_password in a local Postman environment; '
               'the token is saved automatically.', 200,
               raw='{\n  "username": "' + username + '",\n  "password": "{{demo_password}}"\n}',
               base='{{' + service + '_url}}',
               tests=[f"if (pm.response.code === 200) pm.environment.set('{service}_token_{role}', pm.response.json().data.access_token);"])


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

# ---------------- Service 4: Threat Intelligence ----------------
S4 = '{{s4_url}}'


def s4(name, method, path, desc, status, role=None, body=None, **kwargs):
    token = '{{s4_token_' + role + '}}' if role else kwargs.pop('token', None)
    return req(name, method, path, desc, status, token, body, base=S4, **kwargs)


def save(var):
    return f"if (pm.response.code === 201) pm.environment.set('{var}', pm.response.json().data.id);"


IP_THREAT = {'threat_type': 'IP Address', 'threat_value': '{{$randomIP}}',
             'description': 'Tor exit node seen brute-forcing VPN logins', 'severity': 'High', 'source': 'AbuseIPDB'}
NEW_HASH = ["let h = ''; for (let i = 0; i < 64; i++) h += '0123456789abcdef'[Math.floor(Math.random() * 16)];",
            "pm.variables.set('s4_new_hash', h);"]

s4_auth = [login('01', 'admin', 'muhammad_admin', 's4'), login('02', 'analyst', 'demo_analyst', 's4'),
           login('03', 'employee', 'demo_employee', 's4'), login('04', 'auditor', 'demo_auditor', 's4')]

s4_main = [
    s4('10 Add IP Address threat (High)', 'POST', '/threats', 'Adds a malicious IP indicator. Format is validated as IPv4/IPv6.',
       201, 'admin', IP_THREAT,
       tests=[save('s4_threat_ip'), "if (pm.response.code === 201) pm.environment.set('s4_ip', pm.response.json().data.threat_value);"]),
    s4('11 Add Domain threat (Critical, normalised)', 'POST', '/threats',
       'Adds a phishing domain. Mixed case and trailing dot are normalised to lower case before storing.',
       201, 'admin', {'threat_type': 'Domain', 'threat_value': 'Phish-Bank-{{$timestamp}}.NET.',
                      'description': 'Credential phishing site imitating a bank', 'severity': 'Critical',
                      'source': 'PhishTank'},
       tests=[save('s4_threat_domain'),
              "pm.test('Domain stored lower-case', () => pm.expect(pm.response.json().data.threat_value).to.match(/^phish-bank-\\d+\\.net$/));"]),
    s4('12 Add File Hash threat (Medium)', 'POST', '/threats', 'Adds a SHA-256 malware hash (generated per run).', 201, 'admin',
       {'threat_type': 'File Hash', 'threat_value': '{{s4_new_hash}}', 'description': 'Dropper attached to phishing email',
        'severity': 'Medium', 'source': 'VirusTotal'}, pre=NEW_HASH, tests=[save('s4_threat_hash')]),
    s4('13 Analyst retrieves all threats', 'GET', '/threats', 'Lists all indicators with severity, source and date added.',
       200, 'analyst', tests=["pm.test('Has count', () => pm.expect(pm.response.json().count).to.be.at.least(3));"]),
    s4('14 Auditor retrieves specific threat', 'GET', '/threats/{{s4_threat_ip}}', 'Read-only auditor views one indicator.',
       200, 'auditor'),
    s4('15 Search by threat type', 'GET', '/threats/search?threat_type=Domain', 'Exact match on threat type.', 200, 'analyst',
       tests=["pm.test('Only domains', () => pm.response.json().data.forEach(t => pm.expect(t.threat_type).to.eql('Domain')));"]),
    s4('16 Search by severity and value', 'GET', '/threats/search?severity=Critical&threat_value=phish-bank',
       'Filters combine with AND; threat_value is a case-insensitive substring match.', 200, 'analyst',
       tests=["pm.test('At least one result', () => pm.expect(pm.response.json().count).to.be.at.least(1));"]),
    s4('17 Search by source', 'GET', '/threats/search?source=virustotal', 'Case-insensitive substring match on source.', 200, 'admin'),
    s4('18 Update threat information', 'PUT', '/threats/{{s4_threat_ip}}',
       'Updates description, severity and source. Type and value are immutable.', 200, 'admin',
       {'description': 'Confirmed C2 server after incident investigation', 'severity': 'Critical', 'source': 'Internal SOC'},
       tests=["pm.test('Severity now Critical', () => pm.expect(pm.response.json().data.severity).to.eql('Critical'));"]),
    s4('19 Delete threat indicator', 'DELETE', '/threats/{{s4_threat_hash}}', 'Administrator removes an indicator.', 200, 'admin'),
    s4('20 Deleted threat is gone', 'GET', '/threats/{{s4_threat_hash}}', 'Confirms deletion.', 404, 'admin'),
]

s4_errors = [
    s4('30 No token', 'GET', '/threats', 'Authentication error: missing Authorization header.', 401),
    s4('31 Employee lists threats', 'GET', '/threats', 'Permission error: employees have no threat intelligence access.', 403, 'employee'),
    s4('32 Analyst deletes threat', 'DELETE', '/threats/{{s4_threat_ip}}', 'Permission error: only administrators delete.', 403, 'analyst'),
    s4('33 Duplicate indicator', 'POST', '/threats', 'Same type and value as request 10.', 409, 'admin',
       {**IP_THREAT, 'threat_value': '{{s4_ip}}'}),
    s4('34 Invalid IP format', 'POST', '/threats', 'Validation error: not an IP address.', 400, 'admin',
       {**IP_THREAT, 'threat_value': '999.10.10.10'}),
    s4('35 Invalid domain format', 'POST', '/threats', 'Validation error: not a domain name.', 400, 'admin',
       {**IP_THREAT, 'threat_type': 'Domain', 'threat_value': 'not a domain!'}),
    s4('36 Invalid hash format', 'POST', '/threats', 'Validation error: hash must be 32/40/64 hex characters.', 400, 'admin',
       {**IP_THREAT, 'threat_type': 'File Hash', 'threat_value': 'abc123'}),
    s4('37 Invalid severity', 'POST', '/threats', 'Validation error: severity must be Low/Medium/High/Critical.', 400, 'admin',
       {**IP_THREAT, 'severity': 'Extreme'}),
    s4('38 Missing required fields', 'POST', '/threats', 'Validation error: only threat_type supplied.', 400, 'admin',
       {'threat_type': 'Domain'}),
    s4('39 Update read-only field', 'PUT', '/threats/{{s4_threat_ip}}', 'Validation error: threat_value cannot be changed.',
       400, 'admin', {'threat_value': '1.1.1.1'}),
    s4('40 Threat not found', 'GET', '/threats/999999', 'Resource error: indicator ID does not exist.', 404, 'admin'),
    s4('41 Unsupported search field', 'GET', '/threats/search?description=tor', 'Validation error: field is not searchable.',
       400, 'analyst'),
]

collection = {
    'info': {'name': f'{AUTHOR} - Services 3, 4, 9',
             'schema': 'https://schema.getpostman.com/json/collection/v2.1.0/collection.json',
             'description': 'One folder per independent service; each service runs on its own port with its own '
                            'database and tokens. Run each service folder top to bottom against your local servers. '
                            'Local auth adapter only; integrate with team identity/audit services later.'},
    'variable': [{'key': 's3_url', 'value': 'http://127.0.0.1:5003', 'type': 'string'},
                 {'key': 's4_url', 'value': 'http://127.0.0.1:5004', 'type': 'string'}],
    'item': [{'name': 'Service 3 - Incident Management (port 5003)',
              'item': [{'name': '1 Authentication', 'item': auth},
                       {'name': '2 Incident lifecycle', 'item': lifecycle},
                       {'name': '3 Error handling', 'item': errors}]},
             {'name': 'Service 4 - Threat Intelligence (port 5004)',
              'item': [{'name': '1 Authentication', 'item': s4_auth},
                       {'name': '2 Threat indicators', 'item': s4_main},
                       {'name': '3 Error handling', 'item': s4_errors}]}],
}
with open(sys.argv[1], 'w', encoding='utf-8', newline='\n') as handle:
    json.dump(collection, handle, indent=2)
    handle.write('\n')
