"""Client for Service 1 (Users and Identity, Sandra Fawaz) (Muhammad Al Natour).

Tokens are Service 1 JWTs (HS256, shared JWT_SECRET). The signature is checked locally, then
Service 1 confirms the user still exists and is Active, so suspensions take effect immediately.
Lookups use a dedicated service account (an Administrator registered through Service 1).
"""
import time

import jwt

from shared.errors import APIError
from shared.http import call

# Service 1 role names -> short keys used in this codebase's permission checks.
ROLE_KEYS = {'Security Administrator': 'admin', 'Security Analyst': 'analyst',
             'Regular Employee/User': 'employee', 'Auditor': 'auditor'}


def public_user(record):
    return {'id': record['user_id'], 'username': record['username'], 'full_name': record['full_name'],
            'role': ROLE_KEYS.get(record['role']), 'account_status': record['account_status']}


class IdentityClient:
    def __init__(self, base_url, jwt_secret, service_username, service_password, timeout=5):
        if not jwt_secret:
            raise RuntimeError('Set JWT_SECRET (the same value Service 1 uses) before running the service.')
        self.base_url = base_url.rstrip('/')
        self.jwt_secret = jwt_secret
        self.credentials = {'identifier': service_username, 'password': service_password}
        self.timeout = timeout
        self._token, self._token_expiry = None, 0

    def service_token(self):
        if self._token and time.time() < self._token_expiry - 60:
            return self._token
        if not self.credentials['identifier'] or not self.credentials['password']:
            raise APIError('Service account is not configured (SERVICE_USERNAME/SERVICE_PASSWORD)', 503)
        status, body = call('POST', self.base_url + '/users/login', body=self.credentials, timeout=self.timeout)
        if status != 200:
            raise APIError('Service account could not authenticate with the identity service', 503)
        self._token = body['data']['token']
        self._token_expiry = jwt.decode(self._token, options={'verify_signature': False})['exp']
        return self._token

    def _get(self, path):
        status, body = call('GET', self.base_url + path, token=self.service_token(), timeout=self.timeout)
        if status == 401:  # cached token rejected (e.g. Service 1 restarted with a new secret)
            self._token = None
            status, body = call('GET', self.base_url + path, token=self.service_token(), timeout=self.timeout)
        return status, body

    def verify(self, token):
        """Return the caller as a public user dict, or raise 401/403."""
        try:
            claims = jwt.decode(token, self.jwt_secret, algorithms=['HS256'],
                                options={'require': ['sub', 'username', 'role', 'exp']})
        except jwt.InvalidTokenError:
            raise APIError('Invalid or expired token', 401) from None
        status, body = self._get('/users/' + claims['username'])
        if status == 404:
            raise APIError('Invalid or expired token', 401)
        if status != 200:
            raise APIError('Identity service could not verify the user', 503)
        user = public_user(body['data'])
        if str(user['id']) != claims['sub'] or user['role'] is None:
            raise APIError('Invalid or expired token', 401)
        if user['account_status'] != 'Active':
            raise APIError('Account is inactive or suspended', 403)
        return user

    def active_users(self, role_key):
        """Active users holding a role (short key such as 'analyst')."""
        status, body = self._get('/users')
        if status != 200:
            raise APIError('Identity service could not list users', 503)
        return [user for user in map(public_user, body['data'])
                if user['role'] == role_key and user['account_status'] == 'Active']

    def get_user(self, user_id):
        """Look up any user by ID; None if it does not exist."""
        status, body = self._get('/users')
        if status != 200:
            raise APIError('Identity service could not list users', 503)
        return next((public_user(record) for record in body['data'] if record['user_id'] == user_id), None)
