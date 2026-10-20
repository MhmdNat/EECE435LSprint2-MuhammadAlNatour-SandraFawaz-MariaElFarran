from copy import deepcopy
from datetime import datetime,timedelta,timezone
from pathlib import Path
import tempfile,unittest,jwt
from unittest.mock import patch
from app import create_app,KINDS
from common import APIError
from database import initialize,get_db
from sources import HTTPDataSource
from team_shared.audit import AuditClient
from team_shared.identity import IdentityClient
SECRET='unit-test-secret-at-least-32-characters-long'
class Identity(IdentityClient):
 def __init__(self):
  super().__init__('http://identity.invalid',SECRET,'service','unused')
  self.users={n:{'user_id':n,'username':role,'full_name':role,'role':name,'account_status':'Active'} for n,(role,name) in enumerate({'admin':'Security Administrator','analyst':'Security Analyst','employee':'Regular Employee/User','auditor':'Auditor'}.items(),1)}
 def service_token(self):return 'test-service-token'
 def _get(self,path):
  user=next((u for u in self.users.values() if path=='/users/'+u['username']),None)
  return (200,{'data':user}) if user else (404,{})
 def token(self,role,expired=False):
  u=next(u for u in self.users.values() if u['username']==role);now=datetime.now(timezone.utc)
  return jwt.encode({'sub':str(u['user_id']),'username':role,'role':u['role'],'iat':now,'exp':now+timedelta(minutes=-1 if expired else 60)},SECRET,algorithm='HS256')
class Audit:
 def __init__(self):self.events=[]
 def record(self,action,description,severity='Warning',user_id=None):self.events.append(action)
 def pending(self):return 0
class Source:
 def __init__(self):
  self.data={'users':[{'user_id':n} for n in range(4)],
   'assets':[{'asset_type':'Server','criticality_level':'Critical','status':'Active'},{'asset_type':'Workstation','criticality_level':'Medium','status':'Under Maintenance'}],
   'incidents':[{'severity':l,'status':s} for l,s in [('Critical','Open'),('High','Under Investigation'),('Medium','Mitigated'),('Low','Resolved'),('High','Closed')]],
   'threats':[{'id':n,'threat_type':kind,'severity_level':level,'date_added':f'2026-10-01T0{n}:00:00Z'} for n,(kind,level) in enumerate([('Domain','Critical'),('IP Address','Critical'),('File Hash','High'),('Domain','Low')],1)],
   'vulnerabilities':[{'severity_level':'Critical','status':'Open'},{'severity_level':'High','status':'Closed'},{'severity_level':'Medium','status':'In Progress'}],
   'activity':[{'id':n,'action':a,'created_at':f'2026-10-01T0{n}:00:00Z'} for n,a in enumerate(['Successful login','Failed login','Successful login','Report generation','Report generation'],1)]}
 def collect(self,name):return deepcopy(self.data[name]),{'source':'unit-test-fixture','count':len(self.data[name])}
class Tests(unittest.TestCase):
 def setUp(self):
  self.temp=tempfile.TemporaryDirectory();self.identity=Identity();self.audit=Audit();self.source=Source()
  self.app=create_app({'TESTING':True,'DATABASE':str(Path(self.temp.name)/'reports.db'),'IDENTITY':self.identity,'AUDIT':self.audit,'DATA_SOURCE':self.source})
  with self.app.app_context():initialize()
  self.client=self.app.test_client()
 def tearDown(self):self.temp.cleanup()
 def request(self,kind,role='admin',query=''):
  return self.client.get('/mariaelfarran/reports/'+kind+query,headers={'Authorization':'Bearer '+self.identity.token(role)} if role else {})
 def test_six_reports_and_summary(self):
  for k in KINDS:self.assertEqual(self.request(k).status_code,200)
  d=self.request('summary').json['data'];self.assertEqual((d['users'],d['assets'],d['incidents'],d['open_incidents'],d['active_incidents'],d['critical_threats']),(4,2,5,1,3,2))
  self.assertEqual(d['incidents_by_severity'],{'Low':1,'Medium':1,'High':2,'Critical':1})
 def test_full_role_matrix(self):
  for role in ('admin','auditor','analyst','employee'):
   for kind in KINDS:
    with self.subTest(role=role,kind=kind):self.assertEqual(self.request(kind,role).status_code,200 if role in ('admin','auditor') else 403)
  self.assertEqual(self.audit.events.count('Unauthorized access attempts'),12)
 def test_auth_expiry_and_suspension(self):
  self.assertEqual(self.request('summary',None).status_code,401)
  self.assertEqual(self.client.get('/mariaelfarran/reports/summary',headers={'Authorization':'Bearer '+self.identity.token('admin',True)}).status_code,401)
  self.identity.users[1]['account_status']='Suspended';self.assertEqual(self.request('summary').status_code,403)
 def test_query_validation_and_404(self):
  for kind,q in [('summary','?recent_limit=0'),('threats','?recent_limit=51'),('activity','?top_actions=21'),('activity','?top_actions=abc'),('assets','?recent_limit=2'),('summary','?recent_limit=1&recent_limit=2'),('summary','?source_url=http://example.com')]:self.assertEqual(self.request(kind,query=q).status_code,400)
  self.assertEqual(self.request('unknown').status_code,404)
 def test_failure_does_not_fabricate_zero(self):
  with patch.object(self.source,'collect',side_effect=APIError('Unavailable',502)):
   r=self.request('incidents');self.assertEqual(r.status_code,502);self.assertNotIn('data',r.json)
 def test_groupings_and_recent_order(self):
  self.assertEqual(self.request('assets').json['data']['critical_assets'],1)
  self.assertEqual(self.request('vulnerabilities').json['data']['critical_vulnerabilities'],1)
  d=self.request('activity',query='?recent_limit=2&top_actions=1').json['data'];self.assertEqual((d['login_attempts'],d['failed_login_attempts']),(3,1))
  self.assertEqual(len(d['recent_activities']),2);self.assertEqual(d['recent_activities'][0]['id'],5);self.assertEqual(d['most_performed_actions'],[{'action':'Report generation','count':2}])
 def test_empty_and_invalid_enums(self):
  self.source.data={k:[] for k in self.source.data};self.assertEqual(self.request('incidents').json['data']['by_severity'],dict.fromkeys(('Low','Medium','High','Critical'),0))
  self.source.data['incidents']=[{'severity':'Extreme','status':'Open'}];self.assertEqual(self.request('incidents').status_code,502)
 def test_login_proxy_and_audit(self):
  self.app.config['LOGIN_CALL']=lambda *a,**k:(200,{'data':{'token':'test','user':{'user_id':1}}})
  r=self.client.post('/mariaelfarran/session/login',json={'identifier':'admin','password':'test-only'});self.assertEqual(r.status_code,200);self.assertNotIn('Successful login',self.audit.events)
  self.app.config['LOGIN_CALL']=lambda *a,**k:(401,{})
  self.assertEqual(self.client.post('/mariaelfarran/session/login',json={'identifier':'admin','password':'wrong'}).status_code,401);self.assertNotIn('Failed login',self.audit.events)
  self.assertEqual(self.client.post('/mariaelfarran/session/login',json={}).status_code,400)
 def test_source_normalization_and_pagination(self):
  source=HTTPDataSource()
  with self.app.test_request_context(headers={'Authorization':'Bearer test'}):
   with patch('sources.http_json',return_value=(200,{'data':[{'severity':'Critical'}]})):
    rows,_=source.collect('threats');self.assertEqual(rows[0]['severity_level'],'Critical')
   with patch('sources.http_json',return_value=(200,{'data':[{'log_id':3,'timestamp':'2026-01-01T00:00:00Z'}]})):
    rows,_=source.collect('activity');self.assertEqual(rows[0]['id'],3);self.assertIn('created_at',rows[0])
   for b in ({'data':[],'count':4},{'data':[42]},{'data':{}}):
    with patch('sources.http_json',return_value=(200,b)):
     with self.assertRaises(APIError):source.collect('users')
 def test_audit_retains_rejected_events(self):
  with self.app.app_context():
   audit=AuditClient('http://audit.invalid',self.identity,'Security Reports Service',get_db)
   with patch('team_shared.audit.call',return_value=(400,{})):audit.record('TEST','Unit test only')
   self.assertEqual(audit.pending(),1)
   with patch('team_shared.audit.call',return_value=(201,{})):audit.flush()
   self.assertEqual(audit.pending(),0)
if __name__=='__main__':unittest.main()
