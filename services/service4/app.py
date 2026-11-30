"""Service 4: Threat Intelligence — Muhammad Al Natour. Run on loopback for development."""
from pathlib import Path
import os
import sqlite3
import sys
import click
from flask import Flask, g, jsonify, request
from werkzeug.exceptions import HTTPException
# The shared package (Service 1/5 clients) lives one level up, in services/shared.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from database import close_db, get_db, initialize  # noqa: E402
from shared.auth import configure, log_event, roles_allowed  # noqa: E402
from shared.errors import APIError  # noqa: E402
from shared.notifications import NotificationClient  # noqa: E402
from threats import ThreatInput, ThreatRepository  # noqa: E402

PREFIX = '/muhammadalnatour'


def create_app(config=None):
    app = Flask(__name__, static_folder=None)
    app.config.update(DATABASE=os.environ.get('THREAT_DATABASE',
        str(Path(__file__).parent / 'instance' / 'threats.sqlite3')), MAX_CONTENT_LENGTH=16 * 1024)
    app.config.update(config or {})
    Path(app.config['DATABASE']).parent.mkdir(parents=True, exist_ok=True)
    app.teardown_appcontext(close_db)
    configure(app, 'Threat Intelligence Service', get_db)
    if 'NOTIFICATIONS' not in app.config:
        app.config['NOTIFICATIONS'] = NotificationClient(
            os.environ.get('NOTIFICATION_URL', 'http://127.0.0.1:5008'), app.config['IDENTITY'], get_db)
    repository = ThreatRepository()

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

    @app.post(PREFIX + '/threats')
    @roles_allowed('admin')
    def create_threat():
        threat = repository.create(ThreatInput.parse(request.get_json()).values, g.user['id'])
        log_event('Threat creation', f"{threat['threat_type']} indicator {threat['id']} ({threat['severity']}) added",
                  'Information', g.user['id'])
        alerts = []
        if threat['severity'] in ('High', 'Critical'):
            # Service 8 alerts every active analyst; queued if Service 8 is down, the threat is still saved.
            alerts = app.config['NOTIFICATIONS'].send_to_role(
                'analyst', f"{threat['severity']} threat indicator added",
                f"{threat['threat_type']} {threat['threat_value']} (source: {threat['source']}). {threat['description']}",
                'Threat Alert', threat['severity'])
        response = jsonify(status='success', message='Threat indicator created', data=threat, alerts_sent=len(alerts))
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

    @app.get(PREFIX + '/threats/<int(max=9223372036854775807):threat_id>')
    @roles_allowed('admin', 'analyst', 'auditor')
    def get_threat(threat_id):
        return jsonify(status='success', data=repository.get(threat_id))

    @app.put(PREFIX + '/threats/<int(max=9223372036854775807):threat_id>')
    @roles_allowed('admin')
    def update_threat(threat_id):
        repository.get(threat_id)
        values = ThreatInput.parse(request.get_json(), partial=True).values
        before, after = repository.update(threat_id, values)
        changes = ', '.join(f'{key}: {before[key]} -> {after[key]}' for key in values if before[key] != after[key])
        log_event('Threat update', f'Threat {threat_id} updated ({changes or "no changes"})',
                  'Information', g.user['id'])
        return jsonify(status='success', message='Threat indicator updated', data=after)

    @app.delete(PREFIX + '/threats/<int(max=9223372036854775807):threat_id>')
    @roles_allowed('admin')
    def delete_threat(threat_id):
        threat = repository.delete(threat_id)
        log_event('Threat deletion', f"Threat {threat_id} ({threat['threat_type']} {threat['threat_value']}) deleted",
                  'Warning', g.user['id'])
        return jsonify(status='success', message='Threat indicator deleted', deleted_id=threat_id)

    return app


if __name__ == '__main__':
    create_app().run(host=os.environ.get('HOST', '127.0.0.1'), port=int(os.environ.get('PORT', '5004')), debug=False)
