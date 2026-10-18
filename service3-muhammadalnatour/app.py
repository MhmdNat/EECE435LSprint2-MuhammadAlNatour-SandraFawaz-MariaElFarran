"""Service 3: Incident Management — Muhammad Al Natour. Run on loopback for development."""
from pathlib import Path
import os
import sqlite3
import click
from flask import Flask, g, jsonify, request
from werkzeug.exceptions import HTTPException
from auth import log_event, login, roles_allowed, seed_demo_users
from database import close_db, initialize
from errors import APIError
from incidents import IncidentInput, IncidentRepository, check_visibility

PREFIX = '/muhammadalnatour'


def create_app(config=None):
    app = Flask(__name__, static_folder=None)
    app.config.update(DATABASE=os.environ.get('INCIDENT_DATABASE',
        str(Path(__file__).parent / 'instance' / 'incidents.sqlite3')), MAX_CONTENT_LENGTH=16 * 1024)
    app.config.update(config or {})
    Path(app.config['DATABASE']).parent.mkdir(parents=True, exist_ok=True)
    app.teardown_appcontext(close_db)
    repository = IncidentRepository()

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

    def visible_incident(incident_id):
        """Load an incident and enforce per-record ownership/assignment rules."""
        incident = repository.get(incident_id)
        try:
            check_visibility(incident, g.user)
        except APIError:
            log_event('PERMISSION_DENIED', f'{request.method} {request.path}', user_id=g.user['id'])
            raise
        return incident

    @app.post(PREFIX + '/incidents')
    @roles_allowed('admin', 'employee')
    def create_incident():
        values = IncidentInput.parse(request.get_json()).values
        incident = repository.create(values, g.user['id'])
        log_event('INCIDENT_CREATED', f"Incident {incident['id']} ({incident['severity']}) reported",
                  'Information', g.user['id'])
        response = jsonify(status='success', message='Incident created', data=incident)
        response.headers['Location'] = f"{PREFIX}/incidents/{incident['id']}"
        return response, 201

    @app.get(PREFIX + '/incidents')
    @roles_allowed('admin', 'auditor')
    def list_incidents():
        data = repository.list()
        return jsonify(status='success', count=len(data), data=data)

    @app.get(PREFIX + '/incidents/<int:incident_id>')
    @roles_allowed('admin', 'analyst', 'employee', 'auditor')
    def get_incident(incident_id):
        visible_incident(incident_id)
        return jsonify(status='success', data=repository.details(incident_id))

    @app.put(PREFIX + '/incidents/<int:incident_id>/assign')
    @roles_allowed('admin')
    def assign_incident(incident_id):
        incident, previous = repository.assign(incident_id, request.get_json())
        log_event('INCIDENT_ASSIGNED', f"Incident {incident_id} assigned to analyst "
                  f"{incident['assigned_analyst_id']} (previous: {previous})", 'Information', g.user['id'])
        return jsonify(status='success', message='Incident assigned', data=incident)

    @app.put(PREFIX + '/incidents/<int:incident_id>/status')
    @roles_allowed('admin', 'analyst')
    def update_status(incident_id):
        visible_incident(incident_id)
        try:
            incident, previous = repository.change_status(incident_id, request.get_json(), g.user)
        except APIError as error:
            if error.code == 403:
                log_event('PERMISSION_DENIED', f'{request.method} {request.path}', user_id=g.user['id'])
            raise
        log_event('INCIDENT_STATUS_CHANGED', f"Incident {incident_id}: {previous} -> {incident['status']}",
                  'Information', g.user['id'])
        return jsonify(status='success', message='Incident status updated', data=incident)

    @app.post(PREFIX + '/incidents/<int:incident_id>/notes')
    @roles_allowed('admin', 'analyst')
    def add_note(incident_id):
        visible_incident(incident_id)
        note = repository.add_note(incident_id, request.get_json(), g.user['id'])
        return jsonify(status='success', message='Investigation note added', data=note), 201

    return app


if __name__ == '__main__':
    create_app().run(host='127.0.0.1', port=5003, debug=False)
