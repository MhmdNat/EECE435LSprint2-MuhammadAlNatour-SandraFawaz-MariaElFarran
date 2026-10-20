"""Developer integration run in temporary databases; never student screenshot evidence."""
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.request import Request,urlopen
from urllib.error import HTTPError,URLError
from zipfile import ZipFile
import json,os,re,secrets,socket,sqlite3,subprocess,sys,time,uuid
from werkzeug.security import generate_password_hash
import argparse
parser=argparse.ArgumentParser(description='Replay collection against real services in isolated temporary databases.')
parser.add_argument('--team-root',type=Path,default=Path(__file__).resolve().parents[3],help='Repository root (default: this checkout)')
parser.add_argument('--assets-root',type=Path)
parser.add_argument('--vulnerabilities-root',type=Path)
args=parser.parse_args()
S6=Path(__file__).resolve().parents[1]
TEAM=args.team_root.resolve()
SERVICES=TEAM/'services'
S2=(args.assets_root or S6.parent/'service2').resolve()
S7=(args.vulnerabilities_root or S6.parent/'service7').resolve()

def free_port():
 with socket.socket() as s:s.bind(('127.0.0.1',0));return s.getsockname()[1]
def http(method,url,token=None,body=None):
 headers={'Accept':'application/json'}
 if token:headers['Authorization']='Bearer '+token
 if body is not None:headers['Content-Type']='application/json'
 req=Request(url,method=method,headers=headers,data=body.encode() if body is not None else None)
 try:r=urlopen(req,timeout=20)
 except HTTPError as e:r=e
 with r:return r.status,json.loads(r.read() or b'{}')
with TemporaryDirectory(prefix='service6-integration-') as temp:
 state=Path(temp);ports={n:free_port() for n in ('identity','assets','incidents','threats','audit','reports','vulnerabilities')}
 urls={n:'http://127.0.0.1:'+str(p) for n,p in ports.items()};team_password=secrets.token_urlsafe(24);local_password=secrets.token_urlsafe(24)
 env=os.environ.copy();env.update(JWT_SECRET=secrets.token_urlsafe(48),SEED_PASSWORD=team_password,AUDIT_ADMIN_USERNAME='seed_admin',SERVICE_USERNAME='seed_admin',SERVICE_PASSWORD=team_password,
  DATABASE_PATH=str(state/'identity.db'),ASSET_DATABASE=str(state/'legacy.db'),SECURITY_DATABASE=str(state/'legacy.db'),INCIDENT_DATABASE=str(state/'incidents.db'),THREAT_DATABASE=str(state/'threats.db'),REPORT_DATABASE=str(state/'reports.db'),
  IDENTITY_URL=urls['identity'],AUDIT_URL=urls['audit'],ASSET_BASE_URL=urls['assets'],LOCAL_LOGIN_URL=urls['assets']+'/mariaelfarran/dev/login',LOCAL_SOURCE_USERNAME='maria_admin',LOCAL_SOURCE_PASSWORD=local_password)
 for name,path in [('users',urls['identity']+'/users'),('assets',urls['assets']+'/mariaelfarran/assets'),('incidents',urls['incidents']+'/muhammadalnatour/incidents'),('threats',urls['threats']+'/muhammadalnatour/threats'),('activity',urls['audit']+'/logs'),('vulnerabilities',urls['vulnerabilities']+'/mariaelfarran/vulnerabilities')]:env['REPORT_'+name.upper()+'_URL']=path
 legacy=sqlite3.connect(state/'legacy.db');legacy.executescript((S2/'schema.sql').read_text());legacy.execute('INSERT INTO users(id,full_name,username,password_hash,role) VALUES(1,?,?,?,?)',('Local integration test','maria_admin',generate_password_hash(local_password),'admin'));legacy.commit();legacy.close()
 def command(cwd,*args):
  r=subprocess.run([sys.executable,*args],cwd=cwd,env=env,capture_output=True,text=True)
  if r.returncode:raise RuntimeError('Initialization failed in '+str(cwd)+': '+r.stderr[-2000:])
 command(SERVICES,'-m','service1.database','--seed-test-users');command(SERVICES,'-m','service5.database')
 for path in (SERVICES/'service3',SERVICES/'service4',S7,S6):command(path,'-m','flask','--app','app','init-db')
 specs=[('identity',SERVICES,'service1.app'),('audit',SERVICES,'service5.app'),('incidents',SERVICES/'service3','app'),('threats',SERVICES/'service4','app'),('assets',S2,'app'),('vulnerabilities',S7,'app'),('reports',S6,'app')];processes=[];logs=[]
 try:
  for name,cwd,module in specs:
   log=(state/(name+'.log')).open('w');logs.append(log)
   proc=subprocess.Popen([sys.executable,'-m','flask','--app',module,'run','--host','127.0.0.1','--port',str(ports[name])],cwd=cwd,env=env,stdout=log,stderr=subprocess.STDOUT);processes.append(proc)
   end=time.monotonic()+15
   while True:
    try:
     with urlopen(urls[name]+'/',timeout=.3):pass
     break
    except HTTPError:break
    except (URLError,TimeoutError):
     if proc.poll() is not None or time.monotonic()>end:raise RuntimeError('Server failed: '+name+' '+(state/(name+'.log')).read_text()[-1500:])
     time.sleep(.1)
  collection=json.loads((TEAM/'postman/Service6-MariaElFarran.postman_collection.json').read_text())
  run_id=str(int(time.time()*1000))+'123';values={name+'_url':url for name,url in urls.items()}
  values.update(team_password=team_password,demo_password=local_password,s6_run_id=run_id,s6_cve_critical='CVE-2026-'+run_id+'1',s6_cve_medium='CVE-2026-'+run_id+'2',s6_hash=uuid.uuid4().hex,s6_invalid_token='deliberately-invalid-token')
  def expand(s):return re.sub(r'\{\{(\w+)\}\}',lambda m:str(values[m[1]]),s)
  count=0
  for folder in collection['item']:
   for item in folder['item']:
    req=item['request'];scripts=next(e['script']['exec'] for e in item['event'] if e['listen']=='test');expected=int(re.search(r'HTTP (\d+)',scripts[0])[1]);token=expand(req['auth']['bearer'][0]['value']) if req['auth']['type']=='bearer' else None
    status,data=http(req['method'],expand(req['url']),token,expand(req['body']['raw']) if 'body' in req else None)
    if status!=expected:raise AssertionError((item['name'],status,'expected',expected))
    for script in scripts:
     for variable,path in re.findall(r"pm.environment.set\('([^']+)',j\.([\w.]+)\)",script):
      value=data
      for field in path.split('.'):value=value[field]
      values[variable]=value
    if 'report' in data:
     for field in ('by_severity','by_status','by_type','by_criticality'):
      if field in data['data']:
       assert sum(data['data'][field].values())==data['sources'][data['report']]['count'],(item['name'],field)
     assert data['audit_pending']==0,item['name']
    count+=1
  # Compare fresh activity report directly with the actual Service 5 database.
  _,activity=http('GET',urls['reports']+'/mariaelfarran/reports/activity',values['s6_token_admin'])
  db=sqlite3.connect(state/'identity.db');counts=dict(db.execute('SELECT action,count(*) FROM logs GROUP BY action'));total=db.execute('SELECT count(*) FROM logs').fetchone()[0]
  assert activity['data']['total_activities']==total
  assert activity['data']['login_attempts']==counts.get('Successful login',0)+counts.get('Failed login',0)
  assert activity['data']['failed_login_attempts']==counts.get('Failed login',0)==1
  db.close()
  _,summary=http('GET',urls['reports']+'/mariaelfarran/reports/summary',values['s6_token_admin'])
  assert {k:summary['data'][k] for k in ('users','assets','incidents','threats','vulnerabilities','open_incidents','critical_threats')}=={'users':6,'assets':1,'incidents':4,'threats':4,'vulnerabilities':2,'open_incidents':4,'critical_threats':1}
  for name,file,table in [('assets','legacy.db','assets'),('incidents','incidents.db','incidents'),('threats','threats.db','threats'),('vulnerabilities','legacy.db','vulnerabilities')]:
   db=sqlite3.connect(state/file);actual=db.execute('SELECT count(*) FROM '+table).fetchone()[0];db.close();assert summary['data'][name]==actual
  print(f'PASS: {count} collection requests matched expected HTTP status codes against seven running Flask services.')
  print('PASS: report groupings, activity login counts, audit delivery and source SQL totals match.')
  print('Temporary isolated databases only; no student screenshots created and existing Service 2/7 records untouched.')
 except Exception:
  for log_file in sorted(state.glob('*.log')):print('---',log_file.name,'---');print(log_file.read_text()[-1200:])
  raise
 finally:
  for proc in processes:
   if proc.poll() is None:proc.terminate()
  for proc in processes:
   try:proc.wait(timeout=5)
   except subprocess.TimeoutExpired:proc.kill()
  for log in logs:log.close()
