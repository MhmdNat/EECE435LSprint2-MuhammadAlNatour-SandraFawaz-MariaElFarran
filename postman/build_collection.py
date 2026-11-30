"""Builds MuhammadAlNatour.postman_collection.json. Usage: python build_collection.py MuhammadAlNatour.postman_collection.json"""
import json
import re
import sys

AUTHOR = 'Muhammad Al Natour'
PREFIX = '/muhammadalnatour'


def req(name, method, path, desc, status, token=None, body=None, raw=None, tests=(), base='{{s3_url}}', pre=(),
        prefix=PREFIX, envelope=True):
    exec_lines = [f"pm.test('HTTP {status}', () => pm.response.to.have.status({status}));"] if status else []
    if envelope:
        exec_lines.append("pm.test('Consistent response envelope', () => pm.expect(pm.response.json()).to.have.property('status'));")
    if status and status >= 400:
        exec_lines.append("pm.test('Error format', () => { const j = pm.response.json(); "
                          "pm.expect(j.status).to.eql('error'); pm.expect(j.message).to.be.a('string'); });")
    exec_lines += list(tests)
    expected = f' Expected HTTP status: {status}.' if status else ''
    request = {'method': method, 'header': [], 'url': base + prefix + path,
               'description': f'{desc}{expected} Developed by {AUTHOR}.',
               'auth': {'type': 'bearer', 'bearer': [{'key': 'token', 'value': token, 'type': 'string'}]}
               if token else {'type': 'noauth'}}
    if body is not None or raw is not None:
        request['header'].append({'key': 'Content-Type', 'value': 'application/json'})
        if raw is None:
            raw = re.sub(r'"(\{\{(?:user_id|s2_asset)_\w+\}\})"', r'\1', json.dumps(body, indent=2))
        request['body'] = {'mode': 'raw', 'raw': raw,
                           'options': {'raw': {'language': 'json'}}}
    events = [{'listen': 'test', 'script': {'type': 'text/javascript', 'exec': exec_lines}}]
    if pre:
        events.insert(0, {'listen': 'prerequest', 'script': {'type': 'text/javascript', 'exec': list(pre)}})
    return {'name': name, 'request': request, 'event': events}


def s1(name, method, path, desc, status, body=None, tests=(), token=None):
    return req(name, method, path, desc, status, token, body, base='{{s1_url}}', prefix='', envelope=False, tests=tests)


def login(n, role, username):
    return s1(f'{n} Login {role} ({username})', 'POST', '/users/login',
              'Service 1 (Sandra Fawaz) issues the JWT used by all of my services; token and user ID are saved.', 200,
              {'identifier': username, 'password': '{{demo_password}}'},
              tests=[f"if (pm.response.code === 200) {{ pm.environment.set('token_{role}', pm.response.json().data.token); "
                     f"pm.environment.set('user_id_{role}', pm.response.json().data.user.user_id); }}"])


def register(n, desc, username, role):
    return req(f'{n} Register {username} (setup)', 'POST', '/users/register', desc + ' 201 on first run, 409 if it already exists.',
               None, '{{token_admin}}', {'full_name': username.replace('_', ' ').title(), 'username': username,
                                         'email': username + '@example.com', 'password': '{{demo_password}}',
                                         'department': 'Security', 'role': role},
               base='{{s1_url}}', prefix='', envelope=False,
               tests=["pm.test('Created or already present', () => pm.expect([201, 409]).to.include(pm.response.code));"])


def audit_check(name, service, actions):
    expected = ', '.join(f"'{action}'" for action in actions)
    return req(name, 'GET', '/logs/search?related_service=' + service.replace(' ', '%20'),
               f'Service 5 (Sandra Fawaz) holds the audit events my service sent through its service account.', 200,
               '{{token_admin}}', base='{{s5_url}}', prefix='', envelope=False,
               tests=[f"pm.test('Events delivered to Service 5', () => {{ const seen = pm.response.json().data.map(l => l.action); "
                      f"[{expected}].forEach(a => pm.expect(seen).to.include(a)); }});"])


def asset(n, name, asset_type, ip, criticality, var):
    return req(f'{n} Create asset in Service 2: {name}', 'POST', '/assets',
               'Creates a real asset in Service 2 (Maria El Farran); Service 3 checks affected_asset_id against it.', 201,
               '{{token_admin}}', {'asset_name': name, 'asset_type': asset_type, 'ip_address': ip, 'department': 'IT',
                                      'owner_id': 1, 'criticality_level': criticality},
               base='{{s2_url}}', prefix='/mariaelfarran',
               tests=[f"if (pm.response.code === 201) pm.environment.set('{var}', pm.response.json().data.id);"])


setup = [
    login('01', 'admin', 'seed_admin'),
    register('02', 'Second analyst, used to show "not assigned to you" errors.', 'seed_analyst2', 'Security Analyst'),
    register('03', 'Service account my services use to call Services 1 and 5 (set as SERVICE_USERNAME).',
             'svc_muhammadalnatour', 'Security Administrator'),
    login('04', 'analyst', 'seed_analyst'), login('05', 'employee', 'seed_employee'),
    login('06', 'auditor', 'seed_auditor'), login('07', 'analyst2', 'seed_analyst2'),
    s1('08 Login with wrong password', 'POST', '/users/login', 'Failed authentication in Service 1.', 401,
       {'identifier': 'seed_admin', 'password': 'wrong-password'}),
    asset('10', 'Mail gateway', 'Server', '10.20.0.5', 'High', 's2_asset_1'),
    asset('11', 'Finance file server', 'Server', '10.20.0.9', 'Critical', 's2_asset_2'),
]


INCIDENT = {'title': 'Phishing email targeting finance', 'description': 'Employee received a credential-harvesting link',
            'category': 'Phishing', 'severity': 'High', 'affected_asset_id': '{{s2_asset_1}}'}
CRITICAL = {'title': 'Ransomware on file server', 'description': 'Files encrypted on the shared drive',
            'category': 'Malware', 'severity': 'Critical', 'affected_asset_id': '{{s2_asset_2}}'}


def step(n, value, role='analyst', note=''):
    return req(f'{n} Status -> {value} ({role})', 'PUT', '/incidents/{{s3_incident_id}}/status',
               f'Advances the lifecycle one step to {value}.{note}', 200, '{{token_' + role + '}}',
               {'status': value}, tests=[f"pm.test('Status is {value}', () => pm.expect(pm.response.json().data.status).to.eql('{value}'));"])



lifecycle = [
    req('10 Employee reports incident (High)', 'POST', '/incidents',
        'Regular employee reports a phishing incident. Reporter is taken from the token, not the body.', 201,
        '{{token_employee}}', INCIDENT,
        tests=["if (pm.response.code === 201) pm.environment.set('s3_incident_id', pm.response.json().data.id);",
               "pm.test('Starts Open and unassigned', () => { const d = pm.response.json().data; "
               "pm.expect(d.status).to.eql('Open'); pm.expect(d.assigned_analyst_id).to.eql(null); });"]),
    req('11 Admin creates incident (Critical)', 'POST', '/incidents', 'Administrator creates a critical malware incident.',
        201, '{{token_admin}}', CRITICAL,
        tests=["if (pm.response.code === 201) pm.environment.set('s3_incident_id_2', pm.response.json().data.id);"]),
    req('12 Admin retrieves all incidents', 'GET', '/incidents', 'Lists every incident with status and assigned analyst.',
        200, '{{token_admin}}', tests=["pm.test('Has count and data', () => pm.expect(pm.response.json().count).to.be.at.least(2));"]),
    req('13 Auditor retrieves specific incident', 'GET', '/incidents/{{s3_incident_id}}',
        'Read-only auditor retrieves full incident details including notes and status history.', 200, '{{token_auditor}}'),
    req('14 Admin assigns incident to analyst', 'PUT', '/incidents/{{s3_incident_id}}/assign',
        'Assigns the incident to seed_analyst. The assignee must hold the Security Analyst role. Recorded in audit logs, '
        'and Service 8 (Sandra Fawaz) notifies the analyst.',
        200, '{{token_admin}}', {'analyst_id': '{{user_id_analyst}}'},
        tests=["pm.test('Assigned to seed_analyst', () => pm.expect(pm.response.json().data.assigned_analyst_id).to.eql(Number(pm.environment.get('user_id_analyst'))));",
               "pm.test('Analyst notified through Service 8', () => pm.expect(pm.response.json().notification).to.eql('sent'));"]),
    step('15', 'Under Investigation'),
    req('16 Analyst adds investigation note', 'POST', '/incidents/{{s3_incident_id}}/notes',
        'Assigned analyst records investigation details linked to this incident.', 201, '{{token_analyst}}',
        {'content': 'Analysed email headers; sender domain blocked at the mail gateway.'}),
    step('17', 'Mitigated'),
    step('18', 'Resolved', note=' Sets resolved_at.'),
    step('19', 'Closed', 'admin', ' Only a Security Administrator may close.'),
    req('20 Employee tracks own incident', 'GET', '/incidents/{{s3_incident_id}}',
        'Reporter tracks the final status, notes and status history of their incident.', 200, '{{token_employee}}',
        tests=["pm.test('Closed with notes and full history', () => { const d = pm.response.json().data; "
               "pm.expect(d.status).to.eql('Closed'); pm.expect(d.investigation_notes.length).to.be.at.least(1); "
               "pm.expect(d.status_history.length).to.eql(5); });"]),
]

errors = [
    req('30 No token', 'GET', '/incidents', 'Authentication error: missing Authorization header.', 401),
    req('31 Invalid token', 'GET', '/incidents', 'Authentication error: unknown bearer token.', 401, 'not-a-real-token'),
    req('32 Missing required fields', 'POST', '/incidents', 'Validation error: description, category, severity and affected_asset_id missing.',
        400, '{{token_employee}}', {'title': 'Only a title'}),
    req('33 Invalid severity value', 'POST', '/incidents', 'Validation error: severity must be Low, Medium, High or Critical.',
        400, '{{token_employee}}', {**INCIDENT, 'severity': 'Extreme'}),
    req('34 Malformed JSON body', 'POST', '/incidents', 'Validation error: body is not valid JSON.', 400,
        '{{token_employee}}', raw='{"title": "broken"'),
    req('35 Incident not found', 'GET', '/incidents/999999', 'Resource error: incident ID does not exist.', 404, '{{token_admin}}'),
    req('36 Auditor tries to create incident', 'POST', '/incidents', 'Permission error: auditors are read-only.', 403,
        '{{token_auditor}}', INCIDENT),
    req('37 Analyst tries to list all incidents', 'GET', '/incidents', 'Permission error: analysts may only view assigned incidents.',
        403, '{{token_analyst}}'),
    req("38 Employee views another user's incident", 'GET', '/incidents/{{s3_incident_id_2}}',
        'Permission error: employees can only view incidents they reported.', 403, '{{token_employee}}'),
    req('39 Analyst tries to assign incident', 'PUT', '/incidents/{{s3_incident_id_2}}/assign',
        'Permission error: only administrators assign incidents.', 403, '{{token_analyst}}', {'analyst_id': '{{user_id_analyst}}'}),
    req('40 Assign to non-analyst user', 'PUT', '/incidents/{{s3_incident_id_2}}/assign',
        'Validation error: seed_employee is a Regular Employee, not a Security Analyst.', 400, '{{token_admin}}', {'analyst_id': '{{user_id_employee}}'}),
    req('41 Invalid transition Open -> Closed', 'PUT', '/incidents/{{s3_incident_id_2}}/status',
        'Lifecycle error: an incident cannot skip investigation steps.', 409, '{{token_admin}}', {'status': 'Closed'}),
    req('42 Unassigned analyst updates status', 'PUT', '/incidents/{{s3_incident_id}}/status',
        'Permission error: seed_analyst2 is not assigned to this incident.', 403, '{{token_analyst2}}', {'status': 'Closed'}),
    req('43 Note on closed incident', 'POST', '/incidents/{{s3_incident_id}}/notes',
        'Conflict: closed incidents no longer accept investigation notes.', 409, '{{token_analyst}}', {'content': 'Late note'}),
    req('44 Affected asset does not exist', 'POST', '/incidents',
        'Validation error: affected_asset_id is checked against Service 2 (Maria El Farran) and 999999 does not exist.',
        400, '{{token_employee}}', {**INCIDENT, 'affected_asset_id': 999999},
        tests=["pm.test('Explains the missing asset', () => pm.expect(pm.response.json().message).to.eql('Affected asset does not exist'));"]),
    req('45 Analyst received assignment notification', 'GET', '/notifications/user/{{user_id_analyst}}',
        'Service 8 (Sandra Fawaz) holds the Incident Assignment notification Service 3 sent when request 14 assigned the incident.',
        200, '{{token_analyst}}', base='{{s8_url}}', prefix='', envelope=False,
        tests=["pm.test('Incident Assignment notification present', () => pm.expect(pm.response.json().data.map(n => n.notification_type)).to.include('Incident Assignment'));"]),
    audit_check('46 Audit trail delivered to Service 5', 'Incident Management Service',
                ['Incident creation', 'Incident assignment', 'Incident status change', 'Unauthorized access attempts']),
]

# ---------------- Service 4: Threat Intelligence ----------------
S4 = '{{s4_url}}'


def s4(name, method, path, desc, status, role=None, body=None, **kwargs):
    token = '{{token_' + role + '}}' if role else kwargs.pop('token', None)
    return req(name, method, path, desc, status, token, body, base=S4, **kwargs)


def save(var):
    return f"if (pm.response.code === 201) pm.environment.set('{var}', pm.response.json().data.id);"


IP_THREAT = {'threat_type': 'IP Address', 'threat_value': '{{$randomIP}}',
             'description': 'Tor exit node seen brute-forcing VPN logins', 'severity': 'High', 'source': 'AbuseIPDB'}
NEW_HASH = ["let h = ''; for (let i = 0; i < 64; i++) h += '0123456789abcdef'[Math.floor(Math.random() * 16)];",
            "pm.variables.set('s4_new_hash', h);"]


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
    audit_check('42 Audit trail delivered to Service 5', 'Threat Intelligence Service',
                ['Threat creation', 'Threat update', 'Threat deletion', 'Unauthorized access attempts']),
]

# ---------------- Service 9: Security Playbooks ----------------
S9 = '{{s9_url}}'


def s9(name, method, path, desc, status, role=None, body=None, **kwargs):
    token = '{{token_' + role + '}}' if role else None
    return req(name, method, path, desc, status, token, body, base=S9, **kwargs)


def keep(var, field='id'):
    return f"if (pm.response.code === 201) pm.environment.set('{var}', pm.response.json().data.{field});"


def step_body(step, text):
    return {'action_description': text, 'step_number': step}


def action_status(value):
    return f"pm.test('Status is {value}', () => pm.expect(pm.response.json().data.status).to.eql('{value}'));"



s9_main = [
    s9('10 Create playbook (Phishing, High)', 'POST', '/playbooks',
       'Administrator creates a response playbook for a category and severity. Name gets a timestamp so reruns stay unique.',
       201, 'admin', {'name': 'Phishing Response {{$timestamp}}', 'description': 'Contain, eradicate and recover from a phishing campaign',
                      'incident_category': 'Phishing', 'severity': 'High'},
       tests=[keep('s9_playbook_id'), keep('s9_playbook_name', 'name')]),
    s9('11 Create playbook (Malware, Critical)', 'POST', '/playbooks', 'Second playbook, deleted later in this folder.', 201, 'admin',
       {'name': 'Ransomware Response {{$timestamp}}', 'description': 'Isolate hosts and restore from backups',
        'incident_category': 'Malware', 'severity': 'Critical'}, tests=[keep('s9_playbook_2')]),
    s9('12 Analyst adds step 2 (out of order)', 'POST', '/playbooks/{{s9_playbook_id}}/actions',
       'Steps can be added in any order; they are always returned sorted by step_number.', 201, 'analyst',
       step_body(2, 'Block the sender domain at the mail gateway'), tests=[keep('s9_action_2')]),
    s9('13 Admin adds step 1', 'POST', '/playbooks/{{s9_playbook_id}}/actions', 'Adds the first response step.', 201, 'admin',
       step_body(1, 'Identify and quarantine the phishing emails'), tests=[keep('s9_action_1')]),
    s9('14 Analyst adds step 3', 'POST', '/playbooks/{{s9_playbook_id}}/actions', 'Adds the final step.', 201, 'analyst',
       step_body(3, 'Reset credentials of affected users'), tests=[keep('s9_action_3')]),
    s9('15 Analyst retrieves all playbooks', 'GET', '/playbooks', 'Lists playbooks with their action_count.', 200, 'analyst'),
    s9('16 Filter playbooks by category and severity', 'GET', '/playbooks?incident_category=Phishing&severity=High',
       'Finds playbooks matching an incident (used for Service 3 integration).', 200, 'auditor',
       tests=["pm.test('Only Phishing/High', () => pm.response.json().data.forEach(p => { "
              "pm.expect(p.incident_category).to.eql('Phishing'); pm.expect(p.severity).to.eql('High'); }));"]),
    s9('17 Auditor retrieves specific playbook', 'GET', '/playbooks/{{s9_playbook_id}}',
       'Returns the playbook with ordered response actions and progress.', 200, 'auditor',
       tests=["pm.test('Actions ordered 1,2,3', () => pm.expect(pm.response.json().data.response_actions.map(a => a.step_number)).to.eql([1, 2, 3]));",
              "pm.test('Next step is 1', () => pm.expect(pm.response.json().data.progress.next_step).to.eql(1));"]),
    s9('18 Start step 1', 'PUT', '/actions/{{s9_action_1}}/status', 'Pending -> In Progress; unassigned action is assigned to the caller.',
       200, 'analyst', {'status': 'In Progress'},
       tests=[action_status('In Progress'), "pm.test('Assigned to the caller', () => pm.expect(pm.response.json().data.assigned_user_id).to.eql(Number(pm.environment.get('user_id_analyst'))));"]),
    s9('19 Complete step 1', 'PUT', '/actions/{{s9_action_1}}/status', 'In Progress -> Completed; completion date set automatically.',
       200, 'analyst', {'status': 'Completed'},
       tests=[action_status('Completed'), "pm.test('completed_at set', () => pm.expect(pm.response.json().data.completed_at).to.be.a('string'));"]),
    s9('20 Start step 2', 'PUT', '/actions/{{s9_action_2}}/status', 'Allowed now that step 1 is completed.', 200, 'analyst',
       {'status': 'In Progress'}, tests=[action_status('In Progress')]),
    s9('21 Complete step 2 with completion date', 'PUT', '/actions/{{s9_action_2}}/status',
       'Explicit ISO 8601 completed_at (must not be in the future or before the action was created).', 200, 'analyst',
       {'status': 'Completed', 'completed_at': '{{s9_now}}'}, pre=["pm.variables.set('s9_now', new Date().toISOString());"],
       tests=[action_status('Completed')]),
    s9('22 Action execution history', 'GET', '/actions/{{s9_action_1}}/history',
       'Every change to the action is preserved: created, started, completed.', 200, 'auditor',
       tests=["pm.test('Three history entries', () => pm.expect(pm.response.json().data.map(h => h.to_status)).to.eql(['Pending', 'In Progress', 'Completed']));"]),
    s9('23 Delete playbook', 'DELETE', '/playbooks/{{s9_playbook_2}}', 'Administrator removes a playbook; its actions are removed too.',
       200, 'admin'),
    s9('24 Deleted playbook is gone', 'GET', '/playbooks/{{s9_playbook_2}}', 'Confirms deletion.', 404, 'admin'),
]

s9_errors = [
    s9('30 No token', 'GET', '/playbooks', 'Authentication error: missing Authorization header.', 401),
    s9('31 Employee lists playbooks', 'GET', '/playbooks', 'Permission error: employees have no playbook access.', 403, 'employee'),
    s9('32 Analyst creates playbook', 'POST', '/playbooks', 'Permission error: only administrators create playbooks.', 403, 'analyst',
       {'name': 'Analyst playbook', 'description': 'x', 'incident_category': 'Other', 'severity': 'Low'}),
    s9('33 Analyst deletes playbook', 'DELETE', '/playbooks/{{s9_playbook_id}}', 'Permission error: only administrators delete.',
       403, 'analyst'),
    s9('34 Missing required fields', 'POST', '/playbooks', 'Validation error: only name supplied.', 400, 'admin', {'name': 'Only a name'}),
    s9('35 Invalid severity', 'POST', '/playbooks', 'Validation error: severity must be Low/Medium/High/Critical.', 400, 'admin',
       {'name': 'Bad severity', 'description': 'x', 'incident_category': 'Phishing', 'severity': 'Extreme'}),
    s9('36 Duplicate playbook name', 'POST', '/playbooks', 'Conflict: names are unique (case-insensitive).', 409, 'admin',
       {'name': '{{s9_playbook_name}}', 'description': 'Copy', 'incident_category': 'Phishing', 'severity': 'High'}),
    s9('37 Duplicate step number', 'POST', '/playbooks/{{s9_playbook_id}}/actions', 'Conflict: step 1 already exists.', 409, 'admin',
       step_body(1, 'Another first step')),
    s9('38 Setup: add step 4', 'POST', '/playbooks/{{s9_playbook_id}}/actions', 'Setup for the ordering error below.', 201, 'admin',
       step_body(4, 'Run awareness training'), tests=[keep('s9_action_4')]),
    s9('39 Start step 4 before step 3', 'PUT', '/actions/{{s9_action_4}}/status',
       'Ordering error: step 3 must be completed before step 4 can progress.', 409, 'analyst', {'status': 'In Progress'}),
    s9('40 Skip In Progress', 'PUT', '/actions/{{s9_action_3}}/status', 'Workflow error: Pending cannot jump to Completed.', 409,
       'analyst', {'status': 'Completed'}),
    s9('41 completed_at without Completed status', 'PUT', '/actions/{{s9_action_3}}/status',
       'Validation error: a completion date only makes sense when completing.', 400, 'analyst', {'completed_at': '2026-01-01T00:00:00Z'}),
    s9('42 Assign action to employee', 'PUT', '/actions/{{s9_action_3}}/status',
       'Validation error: only administrators and analysts can carry out actions.', 400, 'admin', {'assigned_user_id': '{{user_id_employee}}'}),
    s9('43 Setup: assign step 3 to seed_analyst', 'PUT', '/actions/{{s9_action_3}}/status', 'Setup for the next request.', 200,
       'admin', {'assigned_user_id': '{{user_id_analyst}}'}),
    s9('44 Other analyst updates assigned action', 'PUT', '/actions/{{s9_action_3}}/status',
       'Permission error: seed_analyst2 cannot change an action assigned to seed_analyst.', 403, 'analyst2', {'status': 'In Progress'}),
    s9('45 Completed action is final', 'PUT', '/actions/{{s9_action_1}}/status', 'Conflict: completed actions cannot be reopened.',
       409, 'admin', {'status': 'In Progress'}),
    s9('46 Playbook not found', 'GET', '/playbooks/999999', 'Resource error: playbook ID does not exist.', 404, 'admin'),
    audit_check('47 Audit trail delivered to Service 5', 'Security Playbook and Response Automation Service',
                ['Playbook creation', 'Response action creation', 'Response action update', 'Playbook deletion', 'Unauthorized access attempts']),
]

# ---------------- Sprint 2 Req 5: HTTP status codes (Services 3, 4, 9) ----------------
HOW_500 = ('Demo without any backdoor: stop the service, copy its SQLite file, drop the main table in the copy '
           '(sqlite3 copy.db "DROP TABLE {table};"), restart with {env}=copy.db and send this request. '
           'The body is only "Internal server error"; the traceback is written to the service log, never to the response.')
HOW_503 = ('Run the full stack, then stop the dependency ({dep}, e.g. "docker stop {dep}") and send this request: '
           '{why} The body is the generic "A dependent service is unavailable; try again later".')


def status_codes(prefix, request, collection, sample, other_role, table, env, dep503, why503, body503):
    """Requests for each of 400/401/403/404/500/503 for one service; request(name, method, path, desc, status, role, body)."""
    return [
        request(f'{prefix}.1 400 Bad request', 'POST', collection, 'Validation error: empty JSON object.', 400, 'admin', {}),
        request(f'{prefix}.2 401 Unauthorized', 'GET', collection, 'No Authorization header, so the caller is not authenticated.', 401),
        request(f'{prefix}.3 403 Forbidden', 'GET', collection, 'Valid token but the employee role is not allowed here.', 403, other_role),
        request(f'{prefix}.4 404 Not found', 'GET', sample + '/999999', 'Well-formed ID that does not exist.', 404, 'admin'),
        request(f'{prefix}.5 404 ID beyond integer range', 'GET', sample + '/99999999999999999999',
                'ID larger than SQLite supports is treated as not found, not as a server error.', 404, 'admin'),
        request(f'{prefix}.6 500 Internal server error', 'GET', collection, HOW_500.format(table=table, env=env), 500, 'admin',
                tests=["pm.test('Generic message, no traceback or paths', () => { const j = pm.response.json(); "
                       "pm.expect(j.message).to.eql('Internal server error'); "
                       "pm.expect(pm.response.text()).to.not.match(/Traceback|sqlite|[.]py|File /); });"]),
        request(f'{prefix}.7 503 Service unavailable', 'POST', collection, HOW_503.format(dep=dep503, why=why503), 503, 'admin', body503),
    ]


status_folder = {'name': 'Sprint2 – Status codes', 'item': [
    {'name': 'Service 3 - Incident Management', 'item': status_codes(
        '3', lambda name, method, path, desc, status, role=None, body=None, tests=(): req(
            name, method, path, desc, status, '{{token_' + role + '}}' if role else None, body, tests=tests),
        '/incidents', '/incidents', 'employee', 'incidents', 'INCIDENT_DATABASE', 'service2',
        'creating an incident verifies the affected asset in Service 2.',
        {'title': 'Phishing email', 'description': 'Reported by an employee', 'category': 'Phishing',
         'severity': 'High', 'affected_asset_id': 1})},
    {'name': 'Service 4 - Threat Intelligence', 'item': status_codes(
        '4', s4, '/threats', '/threats', 'employee', 'threats', 'THREAT_DATABASE', 'service5',
        'every write sends an audit event to Service 5.',
        {'threat_type': 'IP Address', 'threat_value': '203.0.113.9', 'description': 'Status-code demo',
         'severity': 'Low', 'source': 'Demo'})},
    {'name': 'Service 9 - Security Playbooks', 'item': status_codes(
        '9', s9, '/playbooks', '/playbooks', 'employee', 'playbooks', 'PLAYBOOK_DATABASE', 'service5',
        'every write sends an audit event to Service 5.',
        {'name': 'Status code demo', 'description': 'x', 'incident_category': 'Other', 'severity': 'Low'})}]}

collection = {
    'info': {'name': f'{AUTHOR} - Services 3, 4, 9',
             'schema': 'https://schema.getpostman.com/json/collection/v2.1.0/collection.json',
             'description': 'Run folder 0 first: it logs in through Service 1 (Sandra Fawaz) and saves one token per '
                            'role, used by every service, and creates the assets in Service 2 (Maria El Farran) that '
                            'incidents refer to. Then run each service folder top to bottom. Each service '
                            'ends by checking that its audit events reached Service 5.'},
    'variable': [{'key': 's1_url', 'value': 'http://127.0.0.1:5001', 'type': 'string'},
                 {'key': 's5_url', 'value': 'http://127.0.0.1:5005', 'type': 'string'},
                 {'key': 's2_url', 'value': 'http://127.0.0.1:5002', 'type': 'string'},
                 {'key': 's8_url', 'value': 'http://127.0.0.1:5008', 'type': 'string'},
                 {'key': 's3_url', 'value': 'http://127.0.0.1:5003', 'type': 'string'},
                 {'key': 's4_url', 'value': 'http://127.0.0.1:5004', 'type': 'string'},
                 {'key': 's9_url', 'value': 'http://127.0.0.1:5009', 'type': 'string'}],
    'item': [{'name': '0 Setup - Service 1 login (run first)', 'item': setup},
             status_folder,
             {'name': 'Service 3 - Incident Management (port 5003)',
              'item': [{'name': '1 Incident lifecycle', 'item': lifecycle},
                       {'name': '2 Error handling', 'item': errors}]},
             {'name': 'Service 4 - Threat Intelligence (port 5004)',
              'item': [{'name': '1 Threat indicators', 'item': s4_main},
                       {'name': '2 Error handling', 'item': s4_errors}]},
             {'name': 'Service 9 - Security Playbooks (port 5009)',
              'item': [{'name': '1 Playbooks and response actions', 'item': s9_main},
                       {'name': '2 Error handling', 'item': s9_errors}]}],
}
with open(sys.argv[1], 'w', encoding='utf-8', newline='\n') as handle:
    json.dump(collection, handle, indent=2)
    handle.write('\n')
