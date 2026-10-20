"""Security Reports Service — Maria El Farran. Actual team API integration."""
from datetime import datetime,timezone
from pathlib import Path
import os,re,sqlite3
import click
from flask import Flask,g,jsonify,request
from werkzeug.exceptions import HTTPException
from common import APIError,PREFIX
from database import get_db,close_db,initialize
from auth import configure,roles_allowed,log_event
from sources import DEFAULTS,NAMES,HTTPDataSource,LocalSourceToken
from reports import ReportService
from team_shared.http import call
KINDS=('summary','incidents','assets','threats','vulnerabilities','activity')

def create_app(config=None):
    app=Flask(__name__,static_folder=None)
    app.config.update(DATABASE=os.environ.get('REPORT_DATABASE',str(Path(__file__).parent/'instance/reports.sqlite3')),
        SOURCE_URLS={n:os.environ.get('REPORT_'+n.upper()+'_URL',url) for n,url in DEFAULTS.items()},
        LEGACY_SOURCES=set(filter(None,os.environ.get('REPORT_LEGACY_SOURCES','assets,vulnerabilities').split(','))),
        LOCAL_TOKEN=LocalSourceToken(),DATA_SOURCE=HTTPDataSource(),LOGIN_CALL=call,MAX_CONTENT_LENGTH=16384)
    app.config.update(config or {});Path(app.config['DATABASE']).parent.mkdir(parents=True,exist_ok=True)
    app.teardown_appcontext(close_db);configure(app,'Security Reports',get_db)
    @app.cli.command('init-db')
    def init_command():initialize();click.echo('Reports audit outbox ready; no source data copied or created.')
    @app.errorhandler(APIError)
    def api_error(e):return jsonify(status='error',message=str(e)),e.code
    @app.errorhandler(HTTPException)
    def http_error(e):return jsonify(status='error',message=e.description),e.code
    @app.errorhandler(sqlite3.Error)
    def database_error(e):
        app.logger.exception('Report database error');return jsonify(status='error',message='Report outbox unavailable; run init-db'),503
    @app.errorhandler(Exception)
    def unknown(e):
        app.logger.exception('Unexpected report error');return jsonify(status='error',message='Internal server error'),500
    def integer(name,default,maximum):
        raw=request.args.get(name,str(default))
        if not re.fullmatch(r'[0-9]{1,3}',raw) or not 1<=int(raw)<=maximum:
            raise APIError(f'{name} must be an integer between 1 and {maximum}')
        return int(raw)
    @app.post(PREFIX+'/session/login')
    def report_login():
        body=request.get_json()
        if (not isinstance(body,dict) or set(body)!={'identifier','password'} or
            any(not isinstance(body[k],str) or not body[k].strip() or len(body[k])>1024 for k in body)):
            raise APIError('identifier and password are required; no other fields are accepted')
        status,payload=app.config['LOGIN_CALL']('POST',os.environ.get('IDENTITY_URL','http://127.0.0.1:5001')+'/users/login',body=body)
        if status==200:
            try:user_id=payload['data']['user']['user_id']
            except (KeyError,TypeError):raise APIError('Invalid identity login response',502) from None
            log_event('LOGIN_SUCCESS','Report client authenticated through Service 1','Information',user_id)
            return jsonify(payload),200
        if status in (401,403):
            log_event('LOGIN_FAILED','Report client login rejected by Service 1','Warning')
        return jsonify(status='error',message='Identity login failed'),status if status in (400,401,403) else 502
    @app.get(PREFIX+'/reports/<kind>')
    @roles_allowed('admin','auditor')
    def report(kind):
        if kind not in KINDS:raise APIError('Report not found',404)
        allowed={'recent_limit'} if kind in ('summary','threats','activity') else set()
        if kind=='activity':allowed.add('top_actions')
        if set(request.args)-allowed or any(len(request.args.getlist(k))!=1 for k in request.args):
            raise APIError('Unsupported or repeated query parameter')
        limit=integer('recent_limit',5,50) if 'recent_limit' in allowed else 5
        top=integer('top_actions',5,20) if kind=='activity' else 5
        log_event('REPORT_REQUESTED',f'GET {request.path}','Information',g.user['id'])
        service=ReportService(app.config['DATA_SOURCE'])
        if kind=='activity':data=service.activity(limit,top)
        elif kind in ('summary','threats'):data=getattr(service,kind)(limit)
        else:data=getattr(service,kind)()
        return jsonify(status='success',report=kind,generated_at=datetime.now(timezone.utc).isoformat(),
            generated_by={'id':g.user['id'],'role':g.user['role']},data=data,
            sources=service.provenance,audit_pending=app.config['AUDIT'].pending() if hasattr(app.config['AUDIT'],'pending') else 0)
    return app
if __name__=='__main__':create_app().run(host='127.0.0.1',port=5006,debug=False)
