"""Request authentication/authorization backed by Service 1, with audit via Service 5 (Muhammad Al Natour)."""
from functools import wraps
import os

from flask import current_app, g, request

from team_shared.audit import AuditClient
from team_shared.errors import APIError
from team_shared.identity import IdentityClient


def configure(app, related_service, get_db):
    """Attach identity/audit clients from environment variables unless tests injected fakes."""
    if 'IDENTITY' not in app.config:
        app.config['IDENTITY'] = IdentityClient(
            os.environ.get('IDENTITY_URL', 'http://127.0.0.1:5001'), os.environ.get('JWT_SECRET'),
            os.environ.get('SERVICE_USERNAME'), os.environ.get('SERVICE_PASSWORD'))
    if 'AUDIT' not in app.config:
        app.config['AUDIT'] = AuditClient(os.environ.get('AUDIT_URL', 'http://127.0.0.1:5005'),
                                          app.config['IDENTITY'], related_service, get_db)


def log_event(action, description, severity='Warning', user_id=None):
    current_app.config['AUDIT'].record(action, description, severity, user_id)


def roles_allowed(*roles):
    """Authenticate the Service 1 bearer token, then check the user's current role."""
    def decorate(view):
        @wraps(view)
        def protected(*args, **kwargs):
            parts = request.headers.get('Authorization', '').split()
            if len(parts) != 2 or parts[0].lower() != 'bearer':
                log_event('Unauthorized access attempts', f'{request.method} {request.path}: missing token')
                raise APIError('A valid Bearer token is required', 401)
            try:
                user = current_app.config['IDENTITY'].verify(parts[1])
            except APIError as error:
                if error.code in (401, 403):
                    log_event('Unauthorized access attempts', f'{request.method} {request.path}: {error}')
                raise
            if user['role'] not in roles:
                log_event('Unauthorized access attempts', f'{request.method} {request.path}', user_id=user['id'])
                raise APIError('User does not have permission to perform this operation', 403)
            g.user = user
            return view(*args, **kwargs)
        return protected
    return decorate
