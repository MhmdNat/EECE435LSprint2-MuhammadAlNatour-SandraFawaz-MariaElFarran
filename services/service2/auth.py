"""Service 1 JWT authentication; legacy local login remains available."""
from functools import wraps
from pathlib import Path
import hashlib
import os
import secrets
import sqlite3
import time
import jwt
from flask import current_app, g, request
from werkzeug.security import check_password_hash, generate_password_hash
from assets import APIError
from database import get_db
from service5_audit import Service5Audit

RELATED_SERVICE = 'Asset Management Service'


def log_event(action, description, severity='Warning', user_id=None):
    with get_db():
        get_db().execute(
            'INSERT INTO logs(user_id,action,description,severity_level,related_service) VALUES(?,?,?,?,?)',
            (user_id, action, description, severity, RELATED_SERVICE))
    # Local copy above; the same event also goes to Service 5, the team's central audit log.
    current_app.config.setdefault('AUDIT', Service5Audit(RELATED_SERVICE)).record(
        get_db(), action, description, severity, user_id)


def digest(token):
    return hashlib.sha256(token.encode()).hexdigest()


def login(body):
    if not isinstance(body, dict) or any(
        not isinstance(body.get(key), str) or not body[key].strip()
        for key in ('username', 'password')
    ):
        raise APIError('username and password are required')
    user = get_db().execute('SELECT * FROM users WHERE username = ?', (body['username'],)).fetchone()
    # Always check a hash, even when the username is absent.
    valid = check_password_hash(user['password_hash'] if user else DUMMY_HASH, body['password'])
    if not user or not valid or user['account_status'] != 'Active':
        log_event('Failed login', 'Local login rejected')
        raise APIError('Invalid credentials or inactive account', 401)
    token = secrets.token_urlsafe(32)
    with get_db():
        get_db().execute('DELETE FROM auth_sessions WHERE expires_at <= ?', (int(time.time()),))
        get_db().execute('INSERT INTO auth_sessions VALUES(?,?,?)',
                         (digest(token), user['id'], int(time.time()) + 3600))
    return {'access_token': token, 'token_type': 'Bearer', 'expires_in': 3600,
            'user': {'id': user['id'], 'full_name': user['full_name'], 'role': user['role']}}


DUMMY_HASH = generate_password_hash(secrets.token_urlsafe(32))

SERVICE1_ROLES = {
    'Security Administrator': 'admin',
    'Security Analyst': 'analyst',
    'Regular Employee/User': 'employee',
    'Auditor': 'auditor',
}


def read_service1_user(user_id):
    """Read the current identity without creating or writing its database."""
    try:
        root = Path(__file__).resolve().parents[2]  # repository root, where database.db lives
        path = Path(os.environ.get('DATABASE_PATH', str(root / 'database.db')))
        if not path.is_absolute():
            path = root / path
        connection = sqlite3.connect(path.resolve().as_uri() + '?mode=ro',
                                     uri=True, timeout=5.0)
        try:
            connection.row_factory = sqlite3.Row
            row = connection.execute(
                'SELECT user_id AS id, full_name, username, role, account_status '
                'FROM users WHERE user_id=?', (user_id,)).fetchone()
            return dict(row) if row is not None else None
        finally:
            connection.close()
    except (sqlite3.Error, OSError, ValueError):
        raise APIError('Service 1 identity database is unavailable', 503) from None


def authenticate_service1_user():
    parts = request.headers.get('Authorization', '').split()
    if len(parts) != 2 or parts[0].lower() != 'bearer':
        raise APIError('A valid Bearer token is required', 401)
    secret = os.environ.get('JWT_SECRET')
    if not secret or secret == 'replace-with-a-random-secret-before-running':
        raise APIError('Internal server error', 500)
    try:
        claims = jwt.decode(
            parts[1], secret, algorithms=['HS256'],
            options={'require': ['sub', 'username', 'role', 'iat', 'exp']})
    except (jwt.InvalidTokenError, TypeError, ValueError, OverflowError):
        raise APIError('A valid Bearer token is required', 401) from None
    subject = claims.get('sub')
    if (not isinstance(subject, str) or not subject.isascii()
            or not subject.isdecimal() or len(subject) > 19
            or not 0 < int(subject) <= 9223372036854775807
            or not isinstance(claims.get('username'), str)
            or not isinstance(claims.get('role'), str)
            or claims['role'] not in SERVICE1_ROLES
            or type(claims.get('iat')) is not int
            or type(claims.get('exp')) is not int):
        raise APIError('A valid Bearer token is required', 401)
    user = read_service1_user(int(subject))
    if user is None or user['username'] != claims['username']:
        raise APIError('A valid Bearer token is required', 401)
    user['role'] = SERVICE1_ROLES.get(user['role'])
    return user


def roles_allowed(*roles):
    def decorate(view):
        @wraps(view)
        def protected(*args, **kwargs):
            try:
                user = authenticate_service1_user()
            except APIError as error:
                if error.code == 401:
                    log_event('Unauthorized access attempts', f'{request.method} {request.path}')
                raise
            if user['account_status'] != 'Active':
                log_event('Unauthorized access attempts', f'{request.method} {request.path}', user_id=user['id'])
                raise APIError('Account is inactive or suspended', 403)
            if user['role'] not in roles:
                log_event('Unauthorized access attempts', f'{request.method} {request.path}', user_id=user['id'])
                raise APIError('User does not have permission to perform this operation', 403)
            g.user = dict(user)
            return view(*args, **kwargs)
        return protected
    return decorate


def seed_demo_users(password):
    """Explicit CLI action only; creates no accounts at server startup."""
    users = [(1, 'Maria El Farran', 'maria_admin', 'admin'),
             (2, 'Demo Security Analyst', 'demo_analyst', 'analyst'),
             (3, 'Demo Employee', 'demo_employee', 'employee'),
             (4, 'Demo Auditor', 'demo_auditor', 'auditor')]
    with get_db():
        for user_id, name, username, role in users:
            get_db().execute(
                'INSERT OR IGNORE INTO users(id,full_name,username,password_hash,role) VALUES(?,?,?,?,?)',
                (user_id, name, username, generate_password_hash(password), role))
