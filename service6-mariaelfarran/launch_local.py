"""Mac-friendly local launcher. Starts actual team apps; does not manufacture report data."""
import argparse,getpass,json,os,secrets,socket,subprocess,sys,time
from pathlib import Path

ROOT=Path(__file__).resolve().parent

def listening(port):
    with socket.socket() as connection:
        connection.settimeout(.25)
        return connection.connect_ex(('127.0.0.1',port))==0

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--team-root',type=Path,required=True,help='Folder containing service1, service5 and muhammadalnatour from main')
    parser.add_argument('--assets-root',type=Path,default=ROOT.parent/'service2-mariaelfarran')
    parser.add_argument('--vulnerabilities-root',type=Path,default=ROOT.parent/'service7-mariaelfarran')
    args=parser.parse_args();team=args.team_root.expanduser().resolve()
    assets=args.assets_root.expanduser().resolve();vulnerabilities=args.vulnerabilities_root.expanduser().resolve()
    for path in (team/'service1/app.py',team/'service5/app.py',team/'muhammadalnatour/service3-incidents/app.py',team/'muhammadalnatour/service4-threats/app.py',assets/'app.py',vulnerabilities/'app.py'):
        if not path.is_file():parser.error('Required source file not found: '+str(path))
    for port in (5001,5003,5004,5005,5006):
        if listening(port):parser.error(f'Port {port} is already in use. Stop that local server before using this launcher; it will not terminate your processes.')
    legacy_database=assets/'instance/assets.sqlite3'
    if not legacy_database.is_file():parser.error('Existing Service 2 database missing; finish Service 2 setup first.')
    state=ROOT/'instance/local_state';state.mkdir(parents=True,exist_ok=True)
    settings_file=ROOT/'instance/local_settings.json'
    settings=json.loads(settings_file.read_text()) if settings_file.exists() else {}
    settings['JWT_SECRET']=os.environ.get('JWT_SECRET') or settings.get('JWT_SECRET') or secrets.token_urlsafe(48)
    settings['TEAM_PASSWORD']=os.environ.get('TEAM_PASSWORD') or settings.get('TEAM_PASSWORD') or getpass.getpass('Choose a password (12+ characters) for the NEW local Service 1 test accounts: ')
    if len(settings['TEAM_PASSWORD'])<12:parser.error('The Service 1 test password must have at least 12 characters.')
    settings['LOCAL_SOURCE_PASSWORD']=os.environ.get('LOCAL_SOURCE_PASSWORD') or settings.get('LOCAL_SOURCE_PASSWORD') or getpass.getpass('Enter your EXISTING Service 2 maria_admin password: ')
    if not settings['LOCAL_SOURCE_PASSWORD']:parser.error('Existing Service 2 password is required.')
    fd=os.open(settings_file,os.O_WRONLY|os.O_CREAT|os.O_TRUNC,0o600)
    with os.fdopen(fd,'w') as stream:json.dump(settings,stream)
    os.chmod(settings_file,0o600)
    env=os.environ.copy();env.update(JWT_SECRET=settings['JWT_SECRET'],SEED_PASSWORD=settings['TEAM_PASSWORD'],
        SERVICE_USERNAME='seed_admin',SERVICE_PASSWORD=settings['TEAM_PASSWORD'],LOCAL_SOURCE_USERNAME='maria_admin',
        LOCAL_SOURCE_PASSWORD=settings['LOCAL_SOURCE_PASSWORD'],DATABASE_PATH=str(state/'identity.sqlite3'),
        INCIDENT_DATABASE=str(state/'incidents.sqlite3'),THREAT_DATABASE=str(state/'threats.sqlite3'),
        REPORT_DATABASE=str(ROOT/'instance/reports.sqlite3'),ASSET_DATABASE=str(legacy_database),SECURITY_DATABASE=str(legacy_database),
        IDENTITY_URL='http://127.0.0.1:5001',AUDIT_URL='http://127.0.0.1:5005',ASSET_BASE_URL='http://127.0.0.1:5002')
    def command(cwd,*arguments):subprocess.run([sys.executable,*arguments],cwd=cwd,env=env,check=True)
    command(team,'-m','service1.database','--seed-test-users')
    command(team,'-m','service5.database')
    command(team/'muhammadalnatour/service3-incidents','-m','flask','--app','app','init-db')
    command(team/'muhammadalnatour/service4-threats','-m','flask','--app','app','init-db')
    command(vulnerabilities,'-m','flask','--app','app','init-db')
    command(ROOT,'-m','flask','--app','app','init-db')
    specs=[('identity',team,'service1.app',5001),('audit',team,'service5.app',5005),
        ('incidents',team/'muhammadalnatour/service3-incidents','app',5003),
        ('threats',team/'muhammadalnatour/service4-threats','app',5004)]
    for name,cwd,port in [('assets',assets,5002),('vulnerabilities',vulnerabilities,5007)]:
        if listening(port):print(f'Reusing your running {name} service on {port}.')
        else:specs.append((name,cwd,'app',port))
    specs.append(('reports',ROOT,'app',5006));processes=[];handles=[]
    try:
        for name,cwd,module,port in specs:
            handle=(state/(name+'.log')).open('a');handles.append(handle)
            process=subprocess.Popen([sys.executable,'-m','flask','--app',module,'run','--host','127.0.0.1','--port',str(port)],cwd=cwd,env=env,stdout=handle,stderr=subprocess.STDOUT)
            processes.append(process);deadline=time.monotonic()+15
            while not listening(port):
                if process.poll() is not None or time.monotonic()>deadline:raise RuntimeError(f'{name} failed to start; see {state/(name+".log")}')
                time.sleep(.1)
            print(f'{name}: http://127.0.0.1:{port}')
        print('\nReady. In Postman set team_password to the NEW test password, and demo_password to your EXISTING Service 2 password.')
        print('Run the Service 6 collection folders in order. Source data is created through those API requests.')
        print('Keep this terminal running. Control+C stops only the processes started by this launcher.')
        while all(p.poll() is None for p in processes):time.sleep(.5)
        if any(p.poll() is not None for p in processes):raise RuntimeError('A service stopped; inspect instance/local_state/*.log')
    except KeyboardInterrupt:print('\nStopping launcher-owned local servers.')
    finally:
        for process in processes:
            if process.poll() is None:process.terminate()
        for process in processes:
            try:process.wait(timeout=5)
            except subprocess.TimeoutExpired:process.kill()
        for handle in handles:handle.close()
if __name__=='__main__':main()
