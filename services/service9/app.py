"""Service 9: Security Playbook and Response Automation — Muhammad Al Natour. Run on loopback for development."""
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
from playbooks import ActionRepository, PlaybookRepository  # noqa: E402

PREFIX = '/muhammadalnatour'


def create_app(config=None):
    app = Flask(__name__, static_folder=None)
    app.config.update(DATABASE=os.environ.get('PLAYBOOK_DATABASE',
        str(Path(__file__).parent / 'instance' / 'playbooks.sqlite3')), MAX_CONTENT_LENGTH=16 * 1024)
    app.config.update(config or {})
    Path(app.config['DATABASE']).parent.mkdir(parents=True, exist_ok=True)
    app.teardown_appcontext(close_db)
    configure(app, 'Security Playbook and Response Automation Service', get_db)
    playbooks, actions = PlaybookRepository(), ActionRepository()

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

    @app.post(PREFIX + '/playbooks')
    @roles_allowed('admin')
    def create_playbook():
        playbook = playbooks.create(request.get_json(), g.user['id'])
        log_event('Playbook creation', f"Playbook {playbook['id']} '{playbook['name']}' created", 'Information',
                  g.user['id'])
        response = jsonify(status='success', message='Playbook created', data=playbook)
        response.headers['Location'] = f"{PREFIX}/playbooks/{playbook['id']}"
        return response, 201

    @app.get(PREFIX + '/playbooks')
    @roles_allowed('admin', 'analyst', 'auditor')
    def list_playbooks():
        if any(len(request.args.getlist(key)) != 1 for key in request.args):
            raise APIError('Filters cannot be repeated')
        data = playbooks.list(request.args.to_dict())
        return jsonify(status='success', count=len(data), data=data)

    @app.get(PREFIX + '/playbooks/<int(max=9223372036854775807):playbook_id>')
    @roles_allowed('admin', 'analyst', 'auditor')
    def get_playbook(playbook_id):
        return jsonify(status='success', data=playbooks.details(playbook_id))

    @app.delete(PREFIX + '/playbooks/<int(max=9223372036854775807):playbook_id>')
    @roles_allowed('admin')
    def delete_playbook(playbook_id):
        playbook = playbooks.delete(playbook_id)
        log_event('Playbook deletion', f"Playbook {playbook_id} '{playbook['name']}' deleted", 'Warning', g.user['id'])
        return jsonify(status='success', message='Playbook deleted', deleted_id=playbook_id)

    @app.post(PREFIX + '/playbooks/<int(max=9223372036854775807):playbook_id>/actions')
    @roles_allowed('admin', 'analyst')
    def add_action(playbook_id):
        playbooks.get(playbook_id)
        action = actions.add(playbook_id, request.get_json(), g.user)
        log_event('Response action creation', f"Step {action['step_number']} added to playbook {playbook_id}", 'Information',
                  g.user['id'])
        return jsonify(status='success', message='Response action added', data=action), 201

    @app.put(PREFIX + '/actions/<int(max=9223372036854775807):action_id>/status')
    @roles_allowed('admin', 'analyst')
    def update_action_status(action_id):
        try:
            action, before = actions.update_status(action_id, request.get_json(), g.user)
        except APIError as error:
            if error.code == 403:
                log_event('Unauthorized access attempts', f'{request.method} {request.path}', user_id=g.user['id'])
            raise
        log_event('Response action update', f"Action {action_id}: {before['status']} -> {action['status']}, "
                  f"assigned to {action['assigned_user_id']}", 'Information', g.user['id'])
        return jsonify(status='success', message='Response action updated', data=action)

    @app.get(PREFIX + '/actions/<int(max=9223372036854775807):action_id>/history')
    @roles_allowed('admin', 'analyst', 'auditor')
    def action_history(action_id):
        data = actions.history(action_id)
        return jsonify(status='success', count=len(data), data=data)

    return app


if __name__ == '__main__':
    create_app().run(host=os.environ.get('HOST', '127.0.0.1'), port=int(os.environ.get('PORT', '5009')), debug=False)
