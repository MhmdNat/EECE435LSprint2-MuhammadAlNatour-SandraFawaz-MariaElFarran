"""Validation, asset API integration, and transactional vulnerability repository."""
from dataclasses import dataclass
from datetime import datetime, timezone
import json
import math
import re
from urllib.request import Request, urlopen
from urllib.error import HTTPError, URLError
from flask import current_app, request
from database import get_db

LEVELS=('Low','Medium','High','Critical')
STATES=('Open','Under Investigation','In Progress','Resolved','Closed')
CREATE_FIELDS=('title','description','cve_identifier','cvss_score','severity_level','affected_asset_id','discovery_source')
UPDATE_FIELDS=('description','severity_level','status','cvss_score','resolution_date')

class APIError(Exception):
    def __init__(self,message,code=400):
        super().__init__(message)
        self.code=code

class AssetClient:
    def verify(self,asset_id):
        base=current_app.config['ASSET_BASE_URL'].rstrip('/')
        # The URL is trusted server configuration, never accepted from request input.
        req=Request(base+f'/mariaelfarran/assets/{asset_id}',headers={
            'Authorization':request.headers.get('Authorization',''),'Accept':'application/json'})
        try:
            with urlopen(req,timeout=5) as response:
                data=json.loads(response.read(65537))
                if not isinstance(data,dict) or not isinstance(data.get('data'),dict) or data['data'].get('id')!=asset_id:
                    raise APIError('Asset service returned an invalid response',502)
        except HTTPError as error:
            if error.code==404:
                raise APIError('Affected asset does not exist',400) from None
            raise APIError('Asset service rejected the lookup',502) from None
        except (URLError,OSError,ValueError):
            raise APIError('Asset service unavailable; start Service 2 on port 5002',503) from None
        if not get_db().execute('SELECT id FROM assets WHERE id=?',(asset_id,)).fetchone():
            raise APIError('Asset API and local database do not match',409)

def utc_now():
    return datetime.now(timezone.utc).isoformat(timespec='milliseconds').replace('+00:00','Z')

def parse_date(value):
    if not isinstance(value,str):
        raise APIError('resolution_date must be an ISO 8601 timestamp with timezone')
    try:
        parsed=datetime.fromisoformat(value.replace('Z','+00:00'))
        if parsed.tzinfo is None:
            raise ValueError()
        return parsed.astimezone(timezone.utc)
    except ValueError:
        raise APIError('resolution_date must be an ISO 8601 timestamp with timezone') from None

@dataclass(frozen=True)
class VulnerabilityInput:
    values:dict

    @classmethod
    def parse(cls,body,current=None):
        if not isinstance(body,dict) or not body:
            raise APIError('Request body must be a non-empty JSON object')
        allowed=CREATE_FIELDS+('status',) if current is None else UPDATE_FIELDS
        if set(body)-set(allowed):
            raise APIError('Unknown or immutable fields: '+', '.join(sorted(set(body)-set(allowed))))
        if current is None and set(CREATE_FIELDS)-set(body):
            raise APIError('Missing required fields: '+', '.join(sorted(set(CREATE_FIELDS)-set(body))))
        data=dict(body)
        for field in ('title','description','cve_identifier','severity_level','discovery_source','status'):
            if field in data:
                value=data[field]
                limit=4000 if field=='description' else 255
                if not isinstance(value,str) or not value.strip() or len(value)>limit:
                    raise APIError(f'{field} must contain 1 to {limit} characters')
                data[field]=value.strip()
        if 'cve_identifier' in data:
            data['cve_identifier']=data['cve_identifier'].upper()
            if not re.fullmatch(r'CVE-[0-9]{4}-[0-9]{4,}',data['cve_identifier']):
                raise APIError('CVE format must be CVE-YYYY-NNNN (at least four final digits)')
        if 'severity_level' in data and data['severity_level'] not in LEVELS:
            raise APIError('severity_level must be Low, Medium, High or Critical')
        if 'cvss_score' in data:
            score=data['cvss_score']
            if type(score) not in (int,float) or not math.isfinite(score) or not 0<=score<=10:
                raise APIError('cvss_score must be a finite number from 0 to 10')
        if 'affected_asset_id' in data:
            if type(data['affected_asset_id']) is not int or data['affected_asset_id']<1:
                raise APIError('affected_asset_id must be a positive integer')
            current_app.config['ASSET_CLIENT'].verify(data['affected_asset_id'])
        if current is None:
            if data.get('status','Open')!='Open':
                raise APIError('A new vulnerability must start with status Open')
            data['status']='Open'
        else:
            next_state=data.get('status',current['status'])
            if next_state not in STATES:
                raise APIError('Invalid vulnerability status')
            old_index=STATES.index(current['status'])
            if next_state!=current['status'] and (old_index==len(STATES)-1 or next_state!=STATES[old_index+1]):
                raise APIError('Invalid status transition: follow Open → Under Investigation → In Progress → Resolved → Closed')
            if next_state not in ('Resolved','Closed'):
                if 'resolution_date' in data:
                    raise APIError('resolution_date can only be set for Resolved or Closed vulnerabilities')
            elif 'resolution_date' in data:
                resolved=parse_date(data['resolution_date'])
                if resolved<parse_date(current['created_at']) or resolved>datetime.now(timezone.utc):
                    raise APIError('resolution_date must be between creation time and now')
                data['resolution_date']=resolved.isoformat(timespec='milliseconds').replace('+00:00','Z')
            elif next_state=='Resolved' and current['status']!='Resolved':
                data['resolution_date']=utc_now()
        return cls(data)

class VulnerabilityRepository:
    def get(self,record_id):
        row=get_db().execute('SELECT * FROM vulnerabilities WHERE id=?',(record_id,)).fetchone()
        if row is None:
            raise APIError('Vulnerability not found',404)
        return dict(row)

    def search(self,filters):
        allowed=('cve_identifier','severity_level','affected_asset_id','status')
        if set(filters)-set(allowed):
            raise APIError('Unsupported search parameter')
        clauses,params=[],[]
        for key,value in filters.items():
            if not value.strip() or len(value)>255:
                raise APIError('Search values must contain 1 to 255 characters')
            value=value.strip()
            if key=='cve_identifier':
                value=value.upper()
                if not re.fullmatch(r'CVE-[0-9]{4}-[0-9]{4,}',value):
                    raise APIError('Invalid CVE search format')
            if key=='severity_level' and value not in LEVELS:
                raise APIError('Invalid severity search value')
            if key=='status' and value not in STATES:
                raise APIError('Invalid status search value')
            if key=='affected_asset_id':
                if not re.fullmatch(r'[1-9][0-9]{0,17}',value):
                    raise APIError('affected_asset_id must be a positive integer')
                value=int(value)
            clauses.append(f'{key}=?')
            params.append(value)
        sql='SELECT * FROM vulnerabilities'
        if clauses:
            sql+=' WHERE '+' AND '.join(clauses)
        return [dict(row) for row in get_db().execute(sql+' ORDER BY id',params)]

    def history(self,record_id,actor,action,before,after):
        get_db().execute('INSERT INTO vulnerability_history(vulnerability_id,actor_id,action,before_json,after_json) VALUES(?,?,?,?,?)',
            (record_id,actor,action,json.dumps(before) if before else None,json.dumps(after) if after else None))

    def create(self,values,actor):
        with get_db():
            keys=list(values)
            cursor=get_db().execute(f"INSERT INTO vulnerabilities({','.join(keys)}) VALUES({','.join('?' for _ in keys)})",list(values.values()))
            result=self.get(cursor.lastrowid)
            self.history(result['id'],actor,'CREATE',None,result)
        return result

    def update(self,record_id,body,actor):
        with get_db():
            # Reserve the write transaction before reading state to prevent skipped transitions under concurrency.
            get_db().execute('BEGIN IMMEDIATE')
            before=self.get(record_id)
            values=VulnerabilityInput.parse(body,current=before).values
            assignments=','.join(f'{key}=?' for key in values)
            get_db().execute(f'UPDATE vulnerabilities SET {assignments},updated_at=? WHERE id=?',
                             [*values.values(),utc_now(),record_id])
            after=self.get(record_id)
            self.history(record_id,actor,'UPDATE',before,after)
        return after

    def delete(self,record_id,actor):
        with get_db():
            before=self.get(record_id)
            get_db().execute('DELETE FROM vulnerabilities WHERE id=?',(record_id,))
            self.history(record_id,actor,'DELETE',before,None)
