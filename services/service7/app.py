from pathlib import Path
import os,sqlite3,click
from flask import Flask,g,jsonify,request
from werkzeug.exceptions import HTTPException
from auth import RELATED_SERVICE,configure,log_event,roles_allowed
from vulnerabilities import APIError,AssetClient,VulnerabilityInput,VulnerabilityRepository
from database import close_db,initialize,get_db
from shared.notifications import NotificationClient
PREFIX='/mariaelfarran'

def create_app(config=None):
    app=Flask(__name__,static_folder=None)
    app.config.update(DATABASE=os.environ.get('SECURITY_DATABASE',str(Path(__file__).resolve().parent.parent/'service2/instance/assets.sqlite3')),ASSET_BASE_URL=os.environ.get('ASSET_BASE_URL','http://127.0.0.1:5002'),ASSET_CLIENT=AssetClient(),MAX_CONTENT_LENGTH=16384)
    app.config.update(config or {});app.teardown_appcontext(close_db);configure(app,RELATED_SERVICE,get_db);repo=VulnerabilityRepository()
    if 'NOTIFICATIONS' not in app.config:
        app.config['NOTIFICATIONS']=NotificationClient(os.environ.get('NOTIFICATION_URL','http://127.0.0.1:5008'),app.config['IDENTITY'],get_db)
    @app.cli.command('init-db')
    def init_command():
        initialize();click.echo('Service 7 tables ready; existing Service 2 records preserved.')
    @app.errorhandler(APIError)
    def api_error(e): return jsonify(status='error',message=str(e)),e.code
    @app.errorhandler(HTTPException)
    def http_error(e): return jsonify(status='error',message=e.description),e.code
    @app.errorhandler(sqlite3.IntegrityError)
    def constraint_error(e): return jsonify(status='error',message='Constraint conflict: check duplicate CVE/asset or related records'),409
    @app.errorhandler(sqlite3.OperationalError)
    def unavailable(e):
        app.logger.exception('Database unavailable');return jsonify(status='error',message='Database unavailable or schema not initialized'),503
    @app.errorhandler(Exception)
    def unexpected(e):
        app.logger.exception('Unexpected error');return jsonify(status='error',message='Internal server error'),500
    @app.post(PREFIX+'/vulnerabilities')
    @roles_allowed('admin')
    def create():
        values=VulnerabilityInput.parse(request.get_json()).values;result=repo.create(values,g.user['id'])
        log_event('Vulnerability creation',f"Vulnerability {result['id']} ({result['cve_identifier']}) created",'Information',g.user['id'])
        alerts=[]
        if result['severity_level'] in ('High','Critical'):
            # Service 8 alerts every active analyst; queued if Service 8 is down, the record is still saved.
            alerts=app.config['NOTIFICATIONS'].send_to_role('analyst',f"{result['severity_level']} vulnerability {result['cve_identifier']}",
                f"{result['title']} on asset {result['affected_asset_id']} (CVSS {result['cvss_score']}).",'Vulnerability Alert',result['severity_level'])
        response=jsonify(status='success',message='Vulnerability created',data=result,alerts_sent=len(alerts))
        response.headers['Location']=f"{PREFIX}/vulnerabilities/{result['id']}";return response,201
    @app.get(PREFIX+'/vulnerabilities')
    @roles_allowed('admin','analyst','auditor')
    def all_records():
        rows=repo.search({});return jsonify(status='success',count=len(rows),data=rows)
    @app.get(PREFIX+'/vulnerabilities/search')
    @roles_allowed('admin','analyst','auditor')
    def search():
        if any(len(request.args.getlist(k))!=1 for k in request.args): raise APIError('Search parameters cannot be repeated')
        rows=repo.search(request.args.to_dict());return jsonify(status='success',count=len(rows),data=rows)
    @app.get(PREFIX+'/vulnerabilities/<int:record_id>')
    @roles_allowed('admin','analyst','auditor')
    def specific(record_id): return jsonify(status='success',data=repo.get(record_id))
    @app.put(PREFIX+'/vulnerabilities/<int:record_id>')
    @roles_allowed('admin','analyst')
    def update(record_id):
        result=repo.update(record_id,request.get_json(),g.user['id'])
        log_event('Vulnerability update',f"Vulnerability {record_id} updated (status {result['status']})",'Information',g.user['id'])
        return jsonify(status='success',message='Vulnerability updated',data=result)
    @app.delete(PREFIX+'/vulnerabilities/<int:record_id>')
    @roles_allowed('admin')
    def delete(record_id):
        repo.delete(record_id,g.user['id']);log_event('Vulnerability deletion',f'Vulnerability {record_id} deleted','Warning',g.user['id'])
        return jsonify(status='success',message='Vulnerability deleted',deleted_id=record_id)
    @app.get(PREFIX+'/vulnerabilities/<int:record_id>/history')
    @roles_allowed('admin','analyst','auditor')
    def history(record_id):
        rows=get_db().execute('SELECT * FROM vulnerability_history WHERE vulnerability_id=? ORDER BY id',(record_id,)).fetchall()
        if not rows: repo.get(record_id)
        return jsonify(status='success',data=[dict(r) for r in rows])
    return app
if __name__=='__main__': create_app().run(host=os.environ.get('HOST','127.0.0.1'),port=int(os.environ.get('PORT','5007')),debug=False)
