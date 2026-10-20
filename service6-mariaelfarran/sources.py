"""Collect actual team service APIs; normalize their different field names."""
import json
import os
import time
from urllib.error import HTTPError,URLError
from urllib.parse import urlparse
from urllib.request import Request,HTTPRedirectHandler,build_opener
from flask import current_app,request
from common import APIError
NAMES=('users','assets','incidents','threats','vulnerabilities','activity')
DEFAULTS={'users':'http://127.0.0.1:5001/users','assets':'http://127.0.0.1:5002/mariaelfarran/assets',
 'incidents':'http://127.0.0.1:5003/muhammadalnatour/incidents',
 'threats':'http://127.0.0.1:5004/muhammadalnatour/threats',
 'activity':'http://127.0.0.1:5005/logs',
 'vulnerabilities':'http://127.0.0.1:5007/mariaelfarran/vulnerabilities'}
class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self,*args):return None

def http_json(method,url,token=None,body=None):
    p=urlparse(url)
    if (p.scheme not in ('http','https') or not p.hostname or p.username or p.password or p.fragment
        or (p.scheme=='http' and p.hostname not in ('127.0.0.1','localhost','::1'))):
        raise APIError('Invalid or unsafe configured source URL',503)
    headers={'Accept':'application/json'}
    if token:headers['Authorization']='Bearer '+token
    data=None
    if body is not None:headers['Content-Type']='application/json';data=json.dumps(body).encode()
    try:
        with build_opener(NoRedirect()).open(Request(url,data=data,headers=headers,method=method),timeout=5) as response:
            raw=response.read(2_000_001)
            if len(raw)>2_000_000:raise APIError('Source response exceeds 2 MB; add upstream aggregation or pagination support',502)
            return response.status,json.loads(raw)
    except HTTPError as error:
        raise APIError(f'Source rejected request (HTTP {error.code}); check source credentials and URL',502) from None
    except (URLError,OSError,ValueError):
        raise APIError('A report source is unavailable or returned invalid JSON',502) from None

class LocalSourceToken:
    """Temporary bridge for Services 2/7, which still use opaque local tokens."""
    def __init__(self):self.token=None;self.expires=0
    def get(self):
        explicit=os.environ.get('LOCAL_SOURCE_TOKEN')
        if explicit:return explicit
        if self.token and time.time()<self.expires-60:return self.token
        username=os.environ.get('LOCAL_SOURCE_USERNAME','maria_admin')
        password=os.environ.get('LOCAL_SOURCE_PASSWORD')
        if not password:raise APIError('Set LOCAL_SOURCE_PASSWORD for the existing Service 2 account (or LOCAL_SOURCE_TOKEN)',503)
        _,payload=http_json('POST',os.environ.get('LOCAL_LOGIN_URL','http://127.0.0.1:5002/mariaelfarran/dev/login'),body={'username':username,'password':password})
        try:self.token=payload['data']['access_token'];self.expires=time.time()+payload['data']['expires_in']
        except (KeyError,TypeError):raise APIError('Invalid local source login response',502) from None
        return self.token

class HTTPDataSource:
    def collect(self,name):
        url=current_app.config['SOURCE_URLS'][name]
        if name in current_app.config['LEGACY_SOURCES']:
            token=current_app.config['LOCAL_TOKEN'].get()
        else:
            token=request.headers.get('Authorization','').split()[-1]
        _,payload=http_json('GET',url,token)
        if not isinstance(payload,dict) or not isinstance(payload.get('data'),list):
            raise APIError(f'{name} must return an object with a data array',502)
        rows=payload['data']
        if any(not isinstance(r,dict) for r in rows):raise APIError(f'Invalid {name} source records',502)
        total=payload.get('total',payload.get('count',len(rows)))
        if type(total) is not int or total!=len(rows) or payload.get('next') or payload.get('next_page'):
            raise APIError(f'{name} is paginated or has inconsistent counts; configure an adapter before reporting',502)
        normalized=[]
        for record in rows:
            row=dict(record)
            if name=='threats':row['severity_level']=row.get('severity')
            if name=='activity':row['id']=row.get('log_id');row['created_at']=row.get('timestamp')
            normalized.append(row)
        return normalized,{'source':url,'count':len(rows),'transport':'HTTP',
            'authentication':'local source bridge' if name in current_app.config['LEGACY_SOURCES'] else 'Service 1 JWT'}
