"""LOCAL DEVELOPMENT identity adapter (Muhammad Al Natour). Replace with team Service 1 verification."""
from functools import wraps
import hashlib
import secrets
import time
from flask import g, request
from werkzeug.security import check_password_hash, generate_password_hash
from database import get_db
from errors import APIError

DUMMY_HASH = generate_password_hash(secrets.token_urlsafe(32))


def log_event(action, description, severity='Warning', user_id=None):
    """Append an audit record. Local stand-in for Service 5 (Security Audit Logging)."""
    with get_db():
        get_db().execute(
            'INSERT INTO logs(user_id,action,description,severity_level) VALUES(?,?,?,?)',
            (user_id, action, description, severity))


def digest(token):
    return hashlib.sha256(token.encode()).hexdigest()


def login(body):
    if not isinstance(body, dict) or any(
        not isinstance(body.get(key), str) or not body[key].strip()
        for key in ('username', 'password')
    ):
        raise APIError('username and password are required')
    user = get_db().execute('SELECT * FROM users WHERE username = ?', (body['username'],)).fetchone()
    # Always check a hash, even when the username is absent, so timing does not reveal valid usernames.
    valid = check_password_hash(user['password_hash'] if user else DUMMY_HASH, body['password'])
    if not user or not valid or user['account_status'] != 'Active':
        log_event('LOGIN_FAILED', 'Login rejected')
        raise APIError('Invalid credentials or inactive account', 401)
    token = secrets.token_urlsafe(32)
    with get_db():
        get_db().execute('DELETE FROM auth_sessions WHERE expires_at <= ?', (int(time.time()),))
        get_db().execute('INSERT INTO auth_sessions VALUES(?,?,?)',
                         (digest(token), user['id'], int(time.time()) + 3600))
    return {'access_token': token, 'token_type': 'Bearer', 'expires_in': 3600,
            'user': {'id': user['id'], 'full_name': user['full_name'], 'role': user['role']}}


def roles_allowed(*roles):
    """Authenticate the bearer token, then check the user's current database role."""
    def decorate(view):
        @wraps(view)
        def protected(*args, **kwargs):
            parts = request.headers.get('Authorization', '').split()
            user = None
            if len(parts) == 2 and parts[0].lower() == 'bearer':
                user = get_db().execute(
                    'SELECT u.* FROM users u JOIN auth_sessions s ON s.user_id=u.id '
                    'WHERE s.token_hash=? AND s.expires_at>? AND u.account_status=?',
                    (digest(parts[1]), int(time.time()), 'Active')).fetchone()
            if user is None:
                log_event('AUTHENTICATION_DENIED', f'{request.method} {request.path}')
                raise APIError('A valid Bearer token is required', 401)
            if user['role'] not in roles:
                log_event('PERMISSION_DENIED', f'{request.method} {request.path}', user_id=user['id'])
                raise APIError('User does not have permission to perform this operation', 403)
            g.user = dict(user)
            return view(*args, **kwargs)
        return protected
    return decorate


def seed_demo_users(password):
    """Explicit CLI action only; creates no accounts at server startup."""
    users = [(1, 'Muhammad Al Natour', 'muhammad_admin', 'admin'),
             (2, 'Demo Security Analyst', 'demo_analyst', 'analyst'),
             (3, 'Demo Employee', 'demo_employee', 'employee'),
             (4, 'Demo Auditor', 'demo_auditor', 'auditor'),
             (5, 'Second Security Analyst', 'demo_analyst2', 'analyst')]
    with get_db():
        for user_id, name, username, role in users:
            get_db().execute(
                'INSERT OR IGNORE INTO users(id,full_name,username,password_hash,role) VALUES(?,?,?,?,?)',
                (user_id, name, username, generate_password_hash(password), role))
