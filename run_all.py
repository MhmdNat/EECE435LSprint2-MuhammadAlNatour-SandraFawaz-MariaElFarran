"""Start all nine services for local development (Windows, macOS or Linux).

Usage, from the repository root with the virtual environment active:
    python run_all.py                 # asks for the test-account password
    python run_all.py --password ...  # or set TEAM_PASSWORD

The password is used for the seeded Service 1 test accounts (seed_admin, seed_analyst, ...) and for
the service account svc_muhammadalnatour that the services use to call each other. Logs go to
instance/logs/<service>.log; press Ctrl+C to stop every service.
"""
import argparse
import getpass
import os
import secrets
import socket
import subprocess
import sys
import time
from pathlib import Path

from scripts.bootstrap import SERVICE_ACCOUNT, register_service_account, seed_test_users

ROOT = Path(__file__).resolve().parent
SERVICES = ROOT / 'services'
INSTANCE = ROOT / 'instance'

# (name, port, folder to run in, command after the Python executable)
SPECS = [
    ('service1', 5001, SERVICES, ['-m', 'service1.app']),
    ('service5', 5005, SERVICES, ['-m', 'service5.app']),
    ('service8', 5008, SERVICES, ['-m', 'service8.app']),
    ('service2', 5002, SERVICES / 'service2', ['app.py']),
    ('service7', 5007, SERVICES / 'service7', ['app.py']),
    ('service3', 5003, SERVICES / 'service3', ['app.py']),
    ('service4', 5004, SERVICES / 'service4', ['app.py']),
    ('service9', 5009, SERVICES / 'service9', ['app.py']),
    ('service6', 5006, SERVICES / 'service6', ['app.py']),
]
# Services 1, 5 and 8 must be up before the service account can be registered.
IDENTITY_FIRST = 3


def listening(port):
    with socket.socket() as connection:
        connection.settimeout(0.25)
        return connection.connect_ex(('127.0.0.1', port)) == 0


def environment(password):
    INSTANCE.mkdir(exist_ok=True)
    secret_file = INSTANCE / 'jwt_secret.txt'
    if not secret_file.exists():
        secret_file.write_text(secrets.token_hex(32))
    env = os.environ.copy()
    env.setdefault('JWT_SECRET', secret_file.read_text().strip())
    env.setdefault('DATABASE_PATH', str(ROOT / 'database.db'))
    env.setdefault('AUDIT_ADMIN_USERNAME', 'seed_admin')
    env.setdefault('SERVICE_USERNAME', SERVICE_ACCOUNT)
    env.setdefault('SERVICE_PASSWORD', password)
    env['SEED_PASSWORD'] = password
    env['PYTHONUNBUFFERED'] = '1'
    return env


def initialize(env):
    def run(cwd, *arguments):
        result = subprocess.run([sys.executable, *arguments], cwd=cwd, env=env, capture_output=True, text=True)
        if result.returncode:
            sys.exit(f'Setup failed in {cwd}:\n{result.stderr[-2000:]}')
    seed_test_users(env)
    run(SERVICES, '-m', 'service5.database')
    run(SERVICES, '-m', 'service8.database')
    for name in ('service2', 'service7', 'service3', 'service4', 'service9', 'service6'):
        run(SERVICES / name, '-m', 'flask', '--app', 'app', 'init-db')


def start(spec, env, logs):
    name, port, cwd, command = spec
    log = (logs / f'{name}.log').open('a')
    env = {**env, 'HOST': '127.0.0.1', 'PORT': str(port)}  # local runs always bind 127.0.0.1:<own port>
    process = subprocess.Popen([sys.executable, *command], cwd=cwd, env=env, stdout=log, stderr=subprocess.STDOUT)
    deadline = time.monotonic() + 20
    while not listening(port):
        if process.poll() is not None or time.monotonic() > deadline:
            log.close()
            sys.exit(f'{name} did not start on port {port}; see {logs / (name + ".log")}')
        time.sleep(0.2)
    print(f'  {name:<9} http://127.0.0.1:{port}')
    return process, log


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--password', default=os.environ.get('TEAM_PASSWORD'))
    args = parser.parse_args()
    password = args.password or getpass.getpass('Password for the test accounts and service account (12+ characters): ')
    if len(password) < 12:
        sys.exit('The password must have at least 12 characters.')
    busy = [str(port) for _, port, _, _ in SPECS if listening(port)]
    if busy:
        sys.exit('Ports already in use: ' + ', '.join(busy) + '. Stop those servers first.')
    env = environment(password)
    initialize(env)
    logs = INSTANCE / 'logs'
    logs.mkdir(exist_ok=True)
    running = []
    try:
        print('Starting services:')
        for spec in SPECS[:IDENTITY_FIRST]:
            running.append(start(spec, env, logs))
        register_service_account(password)
        for spec in SPECS[IDENTITY_FIRST:]:
            running.append(start(spec, env, logs))
        print('All services are running. Logs: instance/logs/. Press Ctrl+C to stop.')
        while all(process.poll() is None for process, _ in running):
            time.sleep(1)
        print('A service stopped unexpectedly; check its log. Stopping the others.')
    except KeyboardInterrupt:
        print('\nStopping services...')
    finally:
        for process, _ in running:
            if process.poll() is None:
                process.terminate()
        for process, log in running:
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
            log.close()


if __name__ == '__main__':
    main()
