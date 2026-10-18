"""Playbook/response action validation, ordering rules and persistence (Muhammad Al Natour)."""
from datetime import datetime, timezone
from flask import current_app
from database import get_db
from shared.errors import APIError

CATEGORIES = ('Malware', 'Unauthorized Access', 'Phishing', 'Data Leakage', 'Account Compromise',
              'Denial of Service', 'Other')
SEVERITIES = ('Low', 'Medium', 'High', 'Critical')
# Actions move forward one step: Pending -> In Progress -> Completed (final).
ACTION_FLOW = ('Pending', 'In Progress', 'Completed')
PLAYBOOK_FIELDS = {'name': 120, 'description': 2000, 'incident_category': None, 'severity': None}
ACTION_FIELDS = ('action_description', 'step_number', 'assigned_user_id')
STATUS_FIELDS = ('status', 'assigned_user_id', 'completed_at')
NOW = "strftime('%Y-%m-%dT%H:%M:%fZ','now')"


def require_object(body, allowed):
    if not isinstance(body, dict) or not body:
        raise APIError('Request body must be a non-empty JSON object')
    unknown = set(body) - set(allowed)
    if unknown:
        raise APIError('Unknown fields: ' + ', '.join(sorted(unknown)))
    return body


def text(value, name, limit):
    if not isinstance(value, str) or not value.strip() or len(value) > limit:
        raise APIError(f'{name} must be a non-empty string of at most {limit} characters')
    return value.strip()


def positive_int(value, name):
    if type(value) is not int or value < 1:
        raise APIError(f'{name} must be a positive integer')
    return value


def choice(value, name, choices):
    if value not in choices:
        raise APIError(f'{name} must be one of: ' + ', '.join(choices))
    return value


def assignable_user(user_id):
    """Only active administrators or analysts can carry out response actions."""
    # Users are owned by Service 1, so the assignee is checked there.
    user = current_app.config['IDENTITY'].get_user(positive_int(user_id, 'assigned_user_id'))
    if user is None:
        raise APIError('Assigned user not found', 404)
    if user['role'] not in ('admin', 'analyst') or user['account_status'] != 'Active':
        raise APIError('Actions can only be assigned to active administrators or analysts')
    return user_id


def completion_time(value):
    """Parse an ISO 8601 timestamp (naive means UTC); it may not be in the future."""
    if not isinstance(value, str):
        raise APIError('completed_at must be an ISO 8601 date-time string')
    try:
        moment = datetime.fromisoformat(value.replace('Z', '+00:00'))
    except ValueError:
        raise APIError('completed_at must be an ISO 8601 date-time, e.g. 2026-10-18T14:30:00Z') from None
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    moment = moment.astimezone(timezone.utc)
    if moment > datetime.now(timezone.utc):
        raise APIError('completed_at cannot be in the future')
    return moment.strftime('%Y-%m-%dT%H:%M:%S.') + f'{moment.microsecond // 1000:03d}Z'


class PlaybookRepository:
    def get(self, playbook_id):
        row = get_db().execute('SELECT * FROM playbooks WHERE id = ?', (playbook_id,)).fetchone()
        if row is None:
            raise APIError('Playbook not found', 404)
        return dict(row)

    def actions(self, playbook_id):
        return [dict(row) for row in get_db().execute(
            'SELECT * FROM response_actions WHERE playbook_id = ? ORDER BY step_number', (playbook_id,))]

    def details(self, playbook_id):
        playbook = self.get(playbook_id)
        actions = self.actions(playbook_id)
        pending = [action['step_number'] for action in actions if action['status'] != 'Completed']
        playbook['response_actions'] = actions
        playbook['progress'] = {'total_actions': len(actions), 'completed_actions': len(actions) - len(pending),
                                'next_step': pending[0] if pending else None}
        return playbook

    def list(self, filters):
        allowed = {'incident_category': CATEGORIES, 'severity': SEVERITIES}
        if set(filters) - set(allowed):
            raise APIError('Unsupported filter; use incident_category and/or severity')
        clauses, parameters = [], []
        for key, value in filters.items():
            clauses.append(f'p.{key} = ?')
            parameters.append(choice(value, key, allowed[key]))
        sql = ('SELECT p.*, (SELECT count(*) FROM response_actions a WHERE a.playbook_id = p.id) AS action_count '
               'FROM playbooks p')
        if clauses:
            sql += ' WHERE ' + ' AND '.join(clauses)
        return [dict(row) for row in get_db().execute(sql + ' ORDER BY p.id', parameters)]

    def create(self, body, user_id):
        body = require_object(body, PLAYBOOK_FIELDS)
        missing = [key for key in PLAYBOOK_FIELDS if key not in body]
        if missing:
            raise APIError('Missing required fields: ' + ', '.join(missing))
        values = (text(body['name'], 'name', PLAYBOOK_FIELDS['name']),
                  text(body['description'], 'description', PLAYBOOK_FIELDS['description']),
                  choice(body['incident_category'], 'incident_category', CATEGORIES),
                  choice(body['severity'], 'severity', SEVERITIES))
        db = get_db()
        if db.execute('SELECT 1 FROM playbooks WHERE lower(name) = lower(?)', (values[0],)).fetchone():
            raise APIError('A playbook with this name already exists', 409)
        with db:
            cursor = db.execute('INSERT INTO playbooks(name,description,incident_category,severity,created_by) '
                                'VALUES(?,?,?,?,?)', (*values, user_id))
        return self.get(cursor.lastrowid)

    def delete(self, playbook_id):
        playbook = self.get(playbook_id)
        with get_db():
            # Actions cascade; action_history has no FK, so execution history is preserved.
            get_db().execute('DELETE FROM playbooks WHERE id = ?', (playbook_id,))
        return playbook


class ActionRepository:
    def get(self, action_id):
        row = get_db().execute('SELECT * FROM response_actions WHERE id = ?', (action_id,)).fetchone()
        if row is None:
            raise APIError('Response action not found', 404)
        return dict(row)

    def record(self, action, from_status, user_id):
        get_db().execute(
            'INSERT INTO action_history(action_id,playbook_id,from_status,to_status,assigned_user_id,changed_by) '
            'VALUES(?,?,?,?,?,?)', (action['id'], action['playbook_id'], from_status, action['status'],
                                    action['assigned_user_id'], user_id))

    def history(self, action_id):
        rows = [dict(row) for row in get_db().execute(
            'SELECT * FROM action_history WHERE action_id = ? ORDER BY id', (action_id,))]
        if not rows:
            self.get(action_id)
        return rows

    def add(self, playbook_id, body, user):
        body = require_object(body, ACTION_FIELDS)
        missing = [key for key in ('action_description', 'step_number') if key not in body]
        if missing:
            raise APIError('Missing required fields: ' + ', '.join(missing))
        description = text(body['action_description'], 'action_description', 1000)
        step = positive_int(body['step_number'], 'step_number')
        assignee = body.get('assigned_user_id')
        if assignee is not None:
            assignable_user(assignee)
        db = get_db()
        if db.execute('SELECT 1 FROM response_actions WHERE playbook_id = ? AND step_number = ?',
                      (playbook_id, step)).fetchone():
            raise APIError(f'Step {step} already exists in this playbook', 409)
        with db:
            cursor = db.execute('INSERT INTO response_actions(playbook_id,action_description,step_number,'
                                'assigned_user_id) VALUES(?,?,?,?)', (playbook_id, description, step, assignee))
            action = self.get(cursor.lastrowid)
            self.record(action, None, user['id'])
        return action

    def update_status(self, action_id, body, user):
        body = require_object(body, STATUS_FIELDS)
        action = self.get(action_id)
        if action['status'] == 'Completed':
            raise APIError('Completed actions are final and cannot be changed', 409)
        assignee = action['assigned_user_id']
        if user['role'] == 'analyst' and assignee not in (None, user['id']):
            raise APIError('This action is assigned to another user', 403)
        if 'assigned_user_id' in body:
            assignee = assignable_user(body['assigned_user_id'])
            if user['role'] == 'analyst' and assignee != user['id']:
                raise APIError('Analysts can only assign actions to themselves', 403)
        status = action['status']
        if 'status' in body:
            status = choice(body['status'], 'status', ACTION_FLOW)
            if status == action['status']:
                raise APIError(f'Action is already {status}', 409)
            if ACTION_FLOW.index(status) != ACTION_FLOW.index(action['status']) + 1:
                raise APIError(f"Invalid status transition from {action['status']} to {status}; "
                               f"next allowed status is {ACTION_FLOW[ACTION_FLOW.index(action['status']) + 1]}", 409)
            blocking = get_db().execute(
                "SELECT step_number FROM response_actions WHERE playbook_id = ? AND step_number < ? "
                "AND status != 'Completed' ORDER BY step_number LIMIT 1",
                (action['playbook_id'], action['step_number'])).fetchone()
            if blocking:
                raise APIError(f"Step {blocking['step_number']} must be completed before step "
                               f"{action['step_number']} can progress", 409)
            if assignee is None:
                assignee = user['id']  # whoever starts an unassigned action owns it
        if 'completed_at' in body and status != 'Completed':
            raise APIError('completed_at can only be set when status is Completed')
        completed = completion_time(body['completed_at']) if 'completed_at' in body else None
        # Both timestamps use the same fixed-width UTC format, so string order is time order.
        if completed and completed < action['created_at']:
            raise APIError('completed_at cannot be earlier than when the action was created')
        db = get_db()
        with db:
            db.execute('UPDATE response_actions SET status = ?, assigned_user_id = ? WHERE id = ?',
                       (status, assignee, action_id))
            if status == 'Completed':
                if completed:
                    db.execute('UPDATE response_actions SET completed_at = ? WHERE id = ?', (completed, action_id))
                else:
                    db.execute(f'UPDATE response_actions SET completed_at = {NOW} WHERE id = ?', (action_id,))
            updated = self.get(action_id)
            self.record(updated, action['status'], user['id'])
        return updated, action
