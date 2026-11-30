"""Service 3: Incident Management — Muhammad Al Natour. Run on loopback for development."""
from pathlib import Path
import os
import sqlite3
import sys
import click
from flask import Flask, current_app, g, jsonify, request
from werkzeug.exceptions import HTTPException
# The shared package (Service 1/2/5/8 clients) lives one level up, in services/shared.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from database import close_db, get_db, initialize  # noqa: E402
from shared.assets import AssetClient  # noqa: E402
from shared.auth import configure, log_event, roles_allowed  # noqa: E402
from shared.errors import APIError  # noqa: E402
from shared.notifications import NotificationClient  # noqa: E402
from shared.playbooks import PlaybookClient  # noqa: E402
from incidents import IncidentInput, IncidentRepository, check_visibility  # noqa: E402

PREFIX = '/muhammadalnatour'


def create_app(config=None):
    app = Flask(__name__, static_folder=None)
    app.config.update(DATABASE=os.environ.get('INCIDENT_DATABASE',
        str(Path(__file__).parent / 'instance' / 'incidents.sqlite3')), MAX_CONTENT_LENGTH=16 * 1024)
    app.config.update(config or {})
    Path(app.config['DATABASE']).parent.mkdir(parents=True, exist_ok=True)
    app.teardown_appcontext(close_db)
    configure(app, 'Incident Management Service', get_db)
    if 'ASSETS' not in app.config:
        app.config['ASSETS'] = AssetClient(
            os.environ.get('ASSET_URL', 'http://127.0.0.1:5002/mariaelfarran'), app.config['IDENTITY'])
    if 'NOTIFICATIONS' not in app.config:
        app.config['NOTIFICATIONS'] = NotificationClient(
            os.environ.get('NOTIFICATION_URL', 'http://127.0.0.1:5008'), app.config['IDENTITY'], get_db)
    if 'PLAYBOOKS' not in app.config:
        app.config['PLAYBOOKS'] = PlaybookClient(
            os.environ.get('PLAYBOOK_URL', 'http://127.0.0.1:5009/muhammadalnatour'), app.config['IDENTITY'])
    repository = IncidentRepository()

    @app.cli.command('init-db')
    def init_command():
        """Create missing tables without deleting existing records."""
        initialize()
        click.echo('Database initialized (existing data preserved).')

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

    def visible_incident(incident_id):
        """Load an incident and enforce per-record ownership/assignment rules."""
        incident = repository.get(incident_id)
        try:
            check_visibility(incident, g.user)
        except APIError:
            log_event('Unauthorized access attempts', f'{request.method} {request.path}', user_id=g.user['id'])
            raise
        return incident

    @app.post(PREFIX + '/incidents')
    @roles_allowed('admin', 'employee')
    def create_incident():
        values = IncidentInput.parse(request.get_json()).values
        # Assets belong to Service 2, so the affected asset is checked there before anything is stored.
        if not current_app.config['ASSETS'].exists(values['affected_asset_id']):
            raise APIError('Affected asset does not exist')
        incident = repository.create(values, g.user['id'])
        log_event('Incident creation', f"Incident {incident['id']} ({incident['severity']}) reported",
                  'Information', g.user['id'])
        response = jsonify(status='success', message='Incident created', data=incident)
        response.headers['Location'] = f"{PREFIX}/incidents/{incident['id']}"
        return response, 201

    @app.get(PREFIX + '/incidents')
    @roles_allowed('admin', 'auditor')
    def list_incidents():
        data = repository.list()
        return jsonify(status='success', count=len(data), data=data)

    @app.get(PREFIX + '/incidents/<int(max=9223372036854775807):incident_id>')
    @roles_allowed('admin', 'analyst', 'employee', 'auditor')
    def get_incident(incident_id):
        visible_incident(incident_id)
        incident = repository.details(incident_id)
        # Service 9 suggests the response playbooks for this category and severity ([] if it is down).
        incident['suggested_playbooks'] = current_app.config['PLAYBOOKS'].suggest(incident['category'],
                                                                                incident['severity'])
        return jsonify(status='success', data=incident)

    @app.put(PREFIX + '/incidents/<int(max=9223372036854775807):incident_id>/assign')
    @roles_allowed('admin')
    def assign_incident(incident_id):
        incident, previous = repository.assign(incident_id, request.get_json())
        log_event('Incident assignment', f"Incident {incident_id} assigned to analyst "
                  f"{incident['assigned_analyst_id']} (previous: {previous})", 'Information', g.user['id'])
        # Service 8 tells the analyst; if it is down the notification is queued and the assignment still succeeds.
        delivery = current_app.config['NOTIFICATIONS'].send(
            incident['assigned_analyst_id'], f"Incident {incident_id} assigned to you",
            f"{incident['title']} ({incident['severity']}, {incident['category']}) is assigned to you for investigation.",
            'Incident Assignment', incident['severity'])
        return jsonify(status='success', message='Incident assigned', data=incident, notification=delivery)

    @app.put(PREFIX + '/incidents/<int(max=9223372036854775807):incident_id>/status')
    @roles_allowed('admin', 'analyst')
    def update_status(incident_id):
        visible_incident(incident_id)
        try:
            incident, previous = repository.change_status(incident_id, request.get_json(), g.user)
        except APIError as error:
            if error.code == 403:
                log_event('Unauthorized access attempts', f'{request.method} {request.path}', user_id=g.user['id'])
            raise
        log_event('Incident status change', f"Incident {incident_id}: {previous} -> {incident['status']}",
                  'Information', g.user['id'])
        return jsonify(status='success', message='Incident status updated', data=incident)

    @app.post(PREFIX + '/incidents/<int(max=9223372036854775807):incident_id>/notes')
    @roles_allowed('admin', 'analyst')
    def add_note(incident_id):
        visible_incident(incident_id)
        note = repository.add_note(incident_id, request.get_json(), g.user['id'])
        return jsonify(status='success', message='Investigation note added', data=note), 201

    return app


if __name__ == '__main__':
    create_app().run(host=os.environ.get('HOST', '127.0.0.1'), port=int(os.environ.get('PORT', '5003')), debug=False)
