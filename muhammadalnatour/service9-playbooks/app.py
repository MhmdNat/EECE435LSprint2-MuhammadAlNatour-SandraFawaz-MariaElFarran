"""Service 9: Security Playbook and Response Automation — Muhammad Al Natour. Run on loopback for development."""
from pathlib import Path
import os
import sqlite3
import click
from flask import Flask, jsonify, request
from werkzeug.exceptions import HTTPException
from auth import login, seed_demo_users
from database import close_db, initialize
from errors import APIError

PREFIX = '/muhammadalnatour'


def create_app(config=None):
    app = Flask(__name__, static_folder=None)
    app.config.update(DATABASE=os.environ.get('PLAYBOOK_DATABASE',
        str(Path(__file__).parent / 'instance' / 'playbooks.sqlite3')), MAX_CONTENT_LENGTH=16 * 1024)
    app.config.update(config or {})
    Path(app.config['DATABASE']).parent.mkdir(parents=True, exist_ok=True)
    app.teardown_appcontext(close_db)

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

    return app


if __name__ == '__main__':
    create_app().run(host='127.0.0.1', port=5009, debug=False)
