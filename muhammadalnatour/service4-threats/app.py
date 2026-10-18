"""Service 4: Threat Intelligence — Muhammad Al Natour. Run on loopback for development."""
from pathlib import Path
import os
import sqlite3
import click
from flask import Flask, g, jsonify, request
from werkzeug.exceptions import HTTPException
from auth import log_event, login, roles_allowed, seed_demo_users
from database import close_db, initialize
from errors import APIError
from threats import ThreatInput, ThreatRepository

PREFIX = '/muhammadalnatour'


def create_app(config=None):
    app = Flask(__name__, static_folder=None)
    app.config.update(DATABASE=os.environ.get('THREAT_DATABASE',
        str(Path(__file__).parent / 'instance' / 'threats.sqlite3')), MAX_CONTENT_LENGTH=16 * 1024)
    app.config.update(config or {})
    Path(app.config['DATABASE']).parent.mkdir(parents=True, exist_ok=True)
    app.teardown_appcontext(close_db)
    repository = ThreatRepository()

    @app.cli.command('init-db')
    def init_command():
        """Create missing tables without deleting existing records."""
        initialize()
        click.echo('Database initialized (existing data preserved).')

    @app.cli.command('seed-demo-users')
    @click.option('--password', prompt=True, hide_input=True, confirmation_prompt=True)
    def seed_command(password):
        """Add local development users; existing users are not overwritten."""
        if len(password) < 12:
            raise click.ClickException('Use at least 12 characters.')
        seed_demo_users(password)
        click.echo('Local demo users ready; see README for usernames and roles.')

    @app.errorhandler(APIError)
    def api_error(error):
        return jsonify(status='error', message=str(error)), error.code

    @app.errorhandler(HTTPException)
    def http_error(error):
        return jsonify(status='error', message=error.description), error.code

    @app.errorhandler(sqlite3.IntegrityError)
    def integrity_error(error):
        return jsonify(status='error', message='Database constraint conflict; check related records'), 409

    @app.errorhandler(Exception)
    def unexpected_error(error):
        app.logger.exception('Unexpected error')
        return jsonify(status='error', message='Internal server error'), 500

    @app.post(PREFIX + '/dev/login')
    def local_login():
        return jsonify(status='success', data=login(request.get_json()))

    @app.post(PREFIX + '/threats')
    @roles_allowed('admin')
    def create_threat():
        threat = repository.create(ThreatInput.parse(request.get_json()).values, g.user['id'])
        log_event('THREAT_CREATED', f"{threat['threat_type']} indicator {threat['id']} ({threat['severity']}) added",
                  'Information', g.user['id'])
        response = jsonify(status='success', message='Threat indicator created', data=threat)
        response.headers['Location'] = f"{PREFIX}/threats/{threat['id']}"
        return response, 201

    @app.get(PREFIX + '/threats')
    @roles_allowed('admin', 'analyst', 'auditor')
    def list_threats():
        data = repository.search({})
        return jsonify(status='success', count=len(data), data=data)

    @app.get(PREFIX + '/threats/search')
    @roles_allowed('admin', 'analyst', 'auditor')
    def search_threats():
        if any(len(request.args.getlist(key)) != 1 for key in request.args):
            raise APIError('Search fields cannot be repeated')
        data = repository.search(request.args.to_dict())
        return jsonify(status='success', count=len(data), data=data)

    @app.get(PREFIX + '/threats/<int:threat_id>')
    @roles_allowed('admin', 'analyst', 'auditor')
    def get_threat(threat_id):
        return jsonify(status='success', data=repository.get(threat_id))

    @app.put(PREFIX + '/threats/<int:threat_id>')
    @roles_allowed('admin')
    def update_threat(threat_id):
        repository.get(threat_id)
        values = ThreatInput.parse(request.get_json(), partial=True).values
        before, after = repository.update(threat_id, values)
        changes = ', '.join(f'{key}: {before[key]} -> {after[key]}' for key in values if before[key] != after[key])
        log_event('THREAT_UPDATED', f'Threat {threat_id} updated ({changes or "no changes"})',
                  'Information', g.user['id'])
        return jsonify(status='success', message='Threat indicator updated', data=after)

    @app.delete(PREFIX + '/threats/<int:threat_id>')
    @roles_allowed('admin')
    def delete_threat(threat_id):
        threat = repository.delete(threat_id)
        log_event('THREAT_DELETED', f"Threat {threat_id} ({threat['threat_type']} {threat['threat_value']}) deleted",
                  'Warning', g.user['id'])
        return jsonify(status='success', message='Threat indicator deleted', deleted_id=threat_id)

    return app


if __name__ == '__main__':
    create_app().run(host='127.0.0.1', port=5004, debug=False)
