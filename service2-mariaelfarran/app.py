"""Service 2: Asset Management — Maria El Farran. Run on loopback for development."""
from pathlib import Path
import os
import sqlite3
import click
from flask import Flask, g, jsonify, request
from werkzeug.exceptions import HTTPException
from assets import APIError, AssetInput, AssetRepository
from auth import log_event, login, roles_allowed, seed_demo_users
from database import close_db, get_db, initialize

PREFIX = '/mariaelfarran'


def create_app(config=None):
    app = Flask(__name__, static_folder=None)
    app.config.update(DATABASE=os.environ.get('ASSET_DATABASE',
        str(Path(__file__).parent / 'instance' / 'assets.sqlite3')), MAX_CONTENT_LENGTH=16 * 1024)
    app.config.update(config or {})
    Path(app.config['DATABASE']).parent.mkdir(parents=True, exist_ok=True)
    app.teardown_appcontext(close_db)
    repository = AssetRepository()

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

    @app.post(PREFIX + '/assets')
    @roles_allowed('admin')
    def create_asset():
        data = AssetInput.parse(request.get_json()).values
        asset = repository.create(data, g.user['id'])
        log_event('Asset creation', f"Asset {asset['id']} '{asset['asset_name']}' created", 'Information', g.user['id'])
        response = jsonify(status='success', message='Asset created', data=asset)
        response.headers['Location'] = f"{PREFIX}/assets/{asset['id']}"
        return response, 201

    @app.get(PREFIX + '/assets')
    @roles_allowed('admin', 'auditor')
    def list_assets():
        data = repository.search({})
        return jsonify(status='success', count=len(data), data=data)

    @app.get(PREFIX + '/assets/search')
    @roles_allowed('admin', 'analyst', 'auditor')
    def search_assets():
        if any(len(request.args.getlist(key)) != 1 for key in request.args):
            raise APIError('Search fields cannot be repeated')
        data = repository.search(request.args.to_dict())
        return jsonify(status='success', count=len(data), data=data)

    @app.get(PREFIX + '/assets/<int:asset_id>')
    @roles_allowed('admin', 'analyst', 'auditor')
    def get_asset(asset_id):
        return jsonify(status='success', data=repository.get(asset_id))

    @app.put(PREFIX + '/assets/<int:asset_id>')
    @roles_allowed('admin')
    def update_asset(asset_id):
        repository.get(asset_id)
        data = AssetInput.parse(request.get_json(), partial=True).values
        asset = repository.update(asset_id, data, g.user['id'])
        log_event('Asset update', f"Asset {asset_id} updated ({', '.join(sorted(data))})", 'Information', g.user['id'])
        return jsonify(status='success', message='Asset updated', data=asset)

    @app.delete(PREFIX + '/assets/<int:asset_id>')
    @roles_allowed('admin')
    def delete_asset(asset_id):
        repository.delete(asset_id, g.user['id'])
        log_event('Asset deletion', f'Asset {asset_id} deleted', 'Warning', g.user['id'])
        return jsonify(status='success', message='Asset deleted', deleted_id=asset_id)

    @app.get(PREFIX + '/assets/<int:asset_id>/history')
    @roles_allowed('admin', 'auditor')
    def asset_history(asset_id):
        rows = get_db().execute('SELECT * FROM asset_history WHERE asset_id=? ORDER BY id',
                                (asset_id,)).fetchall()
        if not rows:
            repository.get(asset_id)
        return jsonify(status='success', data=[dict(row) for row in rows])

    return app


if __name__ == '__main__':
    create_app().run(host='127.0.0.1', port=5002, debug=False)
