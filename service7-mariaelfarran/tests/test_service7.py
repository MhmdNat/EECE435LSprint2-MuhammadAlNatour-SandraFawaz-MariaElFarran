import sqlite3,tempfile,unittest
from pathlib import Path
from werkzeug.security import generate_password_hash
from app import create_app,PREFIX
from database import get_db,initialize
from vulnerabilities import APIError
R=dict(title='Lab vulnerability',description='Local test',cve_identifier='CVE-2026-10001',cvss_score=9.5,severity_level='Critical',affected_asset_id=1,discovery_source='Manual lab test')
class AssetStub:
    def verify(self,n):
        if n!=1: raise APIError('Affected asset does not exist')
class Tests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();path=str(Path(self.tmp.name)/'test.db');db=sqlite3.connect(path)
        db.executescript('CREATE TABLE users(id INTEGER PRIMARY KEY,full_name TEXT,username TEXT,password_hash TEXT,role TEXT,account_status TEXT); CREATE TABLE assets(id INTEGER PRIMARY KEY); CREATE TABLE auth_sessions(token_hash TEXT PRIMARY KEY,user_id INTEGER,expires_at INTEGER); CREATE TABLE logs(id INTEGER PRIMARY KEY,user_id INTEGER,action TEXT,description TEXT,severity_level TEXT,related_service TEXT); INSERT INTO assets VALUES(1);')
        for n,role in enumerate(('admin','analyst','auditor','employee'),1): db.execute('INSERT INTO users VALUES(?,?,?,?,?,?)',(n,role,role,generate_password_hash('Test-password-only-42!'),role,'Active'))
        db.commit();db.close();self.app=create_app({'TESTING':True,'DATABASE':path,'ASSET_CLIENT':AssetStub()})
        with self.app.app_context(): initialize()
        self.client=self.app.test_client();self.tokens={}
        for role in ('admin','analyst','auditor','employee'):
            r=self.client.post(PREFIX+'/dev/login',json={'username':role,'password':'Test-password-only-42!'});self.assertEqual(r.status_code,200);self.tokens[role]=r.json['data']['access_token']
    def tearDown(self): self.tmp.cleanup()
    def call(self,method,path='',role='admin',**kw): return self.client.open(PREFIX+'/vulnerabilities'+path,method=method,headers={'Authorization':'Bearer '+self.tokens[role]} if role else {},**kw)
    def create(self):
        r=self.call('POST',json=R);self.assertEqual(r.status_code,201,r.json);return r.json['data']['id']
    def test_lifecycle(self):
        n=self.create();self.assertEqual(self.call('PUT',f'/{n}',json={'status':'Closed'}).status_code,400)
        for s in ('Under Investigation','In Progress','Resolved','Closed'):
            r=self.call('PUT',f'/{n}',role='analyst',json={'status':s});self.assertEqual(r.status_code,200,r.json)
        self.assertIsNotNone(r.json['data']['resolution_date']);self.assertEqual(self.call('PUT',f'/{n}',json={'status':'Open'}).status_code,400)
        self.assertEqual(self.call('PUT',f'/{n}',json={'resolution_date':'2099-01-01T00:00:00Z'}).status_code,400)
    def test_role_matrix(self):
        n=self.create()
        for role in ('admin','analyst','auditor'):
            for path in ('',f'/{n}','/search?status=Open'): self.assertEqual(self.call('GET',path,role).status_code,200)
        for role in ('analyst','auditor','employee'):
            self.assertEqual(self.call('POST',role=role,json=R).status_code,403);self.assertEqual(self.call('DELETE',f'/{n}',role).status_code,403)
        self.assertEqual(self.call('PUT',f'/{n}',role='auditor',json={'description':'x'}).status_code,403)
        self.assertEqual(self.call('GET',role='employee').status_code,403);self.assertEqual(self.call('GET',role=None).status_code,401)
    def test_validation(self):
        for c in ({'cvss_score':11},{'cvss_score':True},{'cvss_score':'9'},{'severity_level':'Extreme'},{'cve_identifier':'bad'},{'affected_asset_id':999},{'status':'Resolved'},{'description':''}): self.assertEqual(self.call('POST',json={**R,**c}).status_code,400)
        n=self.create();self.assertEqual(self.call('POST',json=R).status_code,409)
        self.assertEqual(self.call('PUT',f'/{n}',json={'resolution_date':'2026-01-01T00:00:00Z'}).status_code,400)
    def test_search_delete_and_fk(self):
        n=self.create()
        for q in ('cve_identifier=CVE-2026-10001','severity_level=Critical','affected_asset_id=1','status=Open'): self.assertEqual(self.call('GET','/search?'+q).json['count'],1)
        for q in ('status=x','affected_asset_id=x','severity_level=x','cve_identifier=x','status=Open&status=Closed'): self.assertEqual(self.call('GET','/search?'+q).status_code,400)
        with self.app.app_context():
            with self.assertRaises(sqlite3.IntegrityError): get_db().execute('DELETE FROM assets WHERE id=1')
        self.assertEqual(self.call('DELETE',f'/{n}').status_code,200);self.assertEqual(self.call('GET',f'/{n}').status_code,404)
        self.assertEqual(len(self.call('GET',f'/{n}/history').json['data']),2)
if __name__=='__main__': unittest.main()
