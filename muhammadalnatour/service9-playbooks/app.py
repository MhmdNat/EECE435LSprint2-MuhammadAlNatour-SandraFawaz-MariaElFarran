"""Service 9: Security Playbook and Response Automation — Muhammad Al Natour. Run on loopback for development."""
from pathlib import Path
import os
import sqlite3
import click
from flask import Flask, g, jsonify, request
from werkzeug.exceptions import HTTPException
from auth import log_event, login, roles_allowed, seed_demo_users
from database import close_db, initialize
from errors import APIError
from playbooks import ActionRepository, PlaybookRepository

PREFIX = '/muhammadalnatour'


def create_app(config=None):
    app = Flask(__name__, static_folder=None)
    app.config.update(DATABASE=os.environ.get('PLAYBOOK_DATABASE',
        str(Path(__file__).parent / 'instance' / 'playbooks.sqlite3')), MAX_CONTENT_LENGTH=16 * 1024)
    app.config.update(config or {})
    Path(app.config['DATABASE']).parent.mkdir(parents=True, exist_ok=True)
    app.teardown_appcontext(close_db)
    playbooks, actions = PlaybookRepository(), ActionRepository()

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

    @app.post(PREFIX + '/playbooks')
    @roles_allowed('admin')
    def create_playbook():
        playbook = playbooks.create(request.get_json(), g.user['id'])
        log_event('PLAYBOOK_CREATED', f"Playbook {playbook['id']} '{playbook['name']}' created", 'Information',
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

    @app.get(PREFIX + '/playbooks/<int:playbook_id>')
    @roles_allowed('admin', 'analyst', 'auditor')
    def get_playbook(playbook_id):
        return jsonify(status='success', data=playbooks.details(playbook_id))

    @app.delete(PREFIX + '/playbooks/<int:playbook_id>')
    @roles_allowed('admin')
    def delete_playbook(playbook_id):
        playbook = playbooks.delete(playbook_id)
        log_event('PLAYBOOK_DELETED', f"Playbook {playbook_id} '{playbook['name']}' deleted", 'Warning', g.user['id'])
        return jsonify(status='success', message='Playbook deleted', deleted_id=playbook_id)

    @app.post(PREFIX + '/playbooks/<int:playbook_id>/actions')
    @roles_allowed('admin', 'analyst')
    def add_action(playbook_id):
        playbooks.get(playbook_id)
        action = actions.add(playbook_id, request.get_json(), g.user)
        log_event('ACTION_ADDED', f"Step {action['step_number']} added to playbook {playbook_id}", 'Information',
                  g.user['id'])
        return jsonify(status='success', message='Response action added', data=action), 201

    @app.put(PREFIX + '/actions/<int:action_id>/status')
    @roles_allowed('admin', 'analyst')
    def update_action_status(action_id):
        try:
            action, before = actions.update_status(action_id, request.get_json(), g.user)
        except APIError as error:
            if error.code == 403:
                log_event('PERMISSION_DENIED', f'{request.method} {request.path}', user_id=g.user['id'])
            raise
        log_event('ACTION_UPDATED', f"Action {action_id}: {before['status']} -> {action['status']}, "
                  f"assigned to {action['assigned_user_id']}", 'Information', g.user['id'])
        return jsonify(status='success', message='Response action updated', data=action)

    @app.get(PREFIX + '/actions/<int:action_id>/history')
    @roles_allowed('admin', 'analyst', 'auditor')
    def action_history(action_id):
        data = actions.history(action_id)
        return jsonify(status='success', count=len(data), data=data)

    return app


if __name__ == '__main__':
    create_app().run(host='127.0.0.1', port=5009, debug=False)
