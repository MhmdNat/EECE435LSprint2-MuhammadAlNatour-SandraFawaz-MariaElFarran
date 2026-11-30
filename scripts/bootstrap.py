"""One-time bootstrap: seed the Service 1 test accounts and register the service account.

run_all.py calls the same functions for local runs; docker-compose.yml runs this file as the one-shot
`bootstrap` service. Usage, from the repository root:
    python scripts/bootstrap.py

Environment:
    SEED_PASSWORD      required, 12+ characters: password of seed_admin, seed_analyst, ...
    SERVICE_PASSWORD   password for svc_muhammadalnatour (defaults to SEED_PASSWORD, as in run_all.py)
    IDENTITY_URL       Service 1 base URL (default http://127.0.0.1:5001)
    DATABASE_PATH      Service 1 database; seeding writes it directly through service1.database
    BOOTSTRAP_TIMEOUT  seconds to wait for Service 1 to answer (default 60)
"""
import json
import os
import subprocess
import sys
import time
from pathlib import Path
from urllib import error, request

ROOT = Path(__file__).resolve().parent.parent
SERVICES = ROOT / 'services'
SERVICE_ACCOUNT = 'svc_muhammadalnatour'
DEFAULT_IDENTITY_URL = 'http://127.0.0.1:5001'


def call(method, url, token=None, body=None):
    headers = {'Content-Type': 'application/json'}
    if token:
        headers['Authorization'] = 'Bearer ' + token
    data = json.dumps(body).encode() if body is not None else None
    try:
        with request.urlopen(request.Request(url, data=data, headers=headers, method=method), timeout=10) as r:
            return r.status, json.loads(r.read() or b'{}')
    except error.HTTPError as r:
        return r.code, json.loads(r.read() or b'{}')


def seed_test_users(env):
    """Create the Service 1 test accounts (skips existing ones). env must contain SEED_PASSWORD."""
    result = subprocess.run([sys.executable, '-m', 'service1.database', '--seed-test-users'], cwd=SERVICES,
                            env=env, capture_output=True, text=True)
    if result.returncode:
        sys.exit(f'Setup failed in {SERVICES}:\n{result.stderr[-2000:]}')
    return result.stdout


def wait_for(url, timeout, interval=1.0):
    """Return True once url answers HTTP (any status), False if it does not within timeout seconds."""
    deadline = time.monotonic() + timeout
    while True:
        try:
            with request.urlopen(url, timeout=2):
                return True
        except error.HTTPError:
            return True
        except (error.URLError, OSError):
            if time.monotonic() >= deadline:
                return False
            time.sleep(interval)


def register_service_account(password, identity_url=DEFAULT_IDENTITY_URL, service_password=None):
    """Create the service account through Service 1 (as seed_admin) if it does not exist yet."""
    identity_url = identity_url.rstrip('/')
    status, body = call('POST', identity_url + '/users/login',
                        body={'identifier': 'seed_admin', 'password': password})
    if status != 200:
        print('  ! seed_admin could not log in; register the service account with Postman setup.')
        return status
    status, _ = call('POST', identity_url + '/users/register', body['data']['token'], {
        'full_name': 'Service account', 'username': SERVICE_ACCOUNT, 'email': SERVICE_ACCOUNT + '@example.com',
        'password': service_password or password, 'department': 'Security', 'role': 'Security Administrator'})
    print('  service account ' + {201: 'registered', 409: 'already exists'}.get(status, f'not registered (HTTP {status})'))
    return status


def main():
    password = os.environ.get('SEED_PASSWORD') or ''
    if not password.strip() or len(password) < 12:
        sys.exit('SEED_PASSWORD must be set and have at least 12 characters.')
    env = os.environ.copy()
    env['PYTHONUNBUFFERED'] = '1'
    print('Seeding Service 1 test accounts:')
    print(seed_test_users(env), end='')
    identity_url = os.environ.get('IDENTITY_URL', DEFAULT_IDENTITY_URL).rstrip('/')
    if not wait_for(identity_url, float(os.environ.get('BOOTSTRAP_TIMEOUT', '60'))):
        sys.exit(f'Service 1 did not answer at {identity_url}; start it and run the bootstrap again.')
    status = register_service_account(password, identity_url, os.environ.get('SERVICE_PASSWORD'))
    return 0 if status in (201, 409) else 1


if __name__ == '__main__':
    sys.exit(main())
