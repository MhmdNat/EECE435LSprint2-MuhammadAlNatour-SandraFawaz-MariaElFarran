"""Recompute reports from the same live HTTP sources; prints counts, never credentials."""
import argparse,getpass,json,os
from urllib.request import Request,urlopen
from collections import Counter

def main():
    p=argparse.ArgumentParser();p.add_argument('--reports-url',default='http://127.0.0.1:5006');p.add_argument('--identity-url',default='http://127.0.0.1:5001');p.add_argument('--legacy-url',default='http://127.0.0.1:5002');a=p.parse_args()
    def call(method,url,token=None,body=None):
        headers={'Accept':'application/json'}
        if token:headers['Authorization']='Bearer '+token
        if body is not None:headers['Content-Type']='application/json'
        with urlopen(Request(url,method=method,headers=headers,data=json.dumps(body).encode() if body else None),timeout=10) as r:return json.loads(r.read())
    token=call('POST',a.identity_url+'/users/login',body={'identifier':'seed_admin','password':getpass.getpass('Service 1 local test password: ')})['data']['token']
    legacy=call('POST',a.legacy_url+'/mariaelfarran/dev/login',body={'username':'maria_admin','password':getpass.getpass('Existing Service 2 password: ')})['data']['access_token']
    def report(kind):return call('GET',a.reports_url+'/mariaelfarran/reports/'+kind,token)
    for kind in ('incidents','assets','threats','vulnerabilities','activity'):
        payload=report(kind);source=payload['sources'][kind]['source'];rows=call('GET',source,legacy if kind in ('assets','vulnerabilities') else token)['data'];data=payload['data']
        total_key={'incidents':'total_incidents','assets':'total_assets','threats':'total_threats','vulnerabilities':'total_vulnerabilities','activity':'total_activities'}[kind]
        assert data[total_key]==len(rows),(kind,'total mismatch')
        group_fields={'incidents':[('severity','by_severity'),('status','by_status')],'assets':[('asset_type','by_type'),('criticality_level','by_criticality'),('status','by_status')],'threats':[('severity','by_severity'),('threat_type','by_type')],'vulnerabilities':[('severity_level','by_severity'),('status','by_status')],'activity':[]}[kind]
        for field,key in group_fields:
            counts=Counter(r[field] for r in rows)
            assert all(value==counts[label] for label,value in data[key].items()),(kind,key)
            assert sum(data[key].values())==len(rows),(kind,key,'sum mismatch')
        if kind=='assets':assert data['critical_assets']==sum(r['criticality_level']=='Critical' for r in rows)
        if kind=='vulnerabilities':assert data['critical_vulnerabilities']==sum(r['severity_level']=='Critical' for r in rows)
        if kind=='activity':
            counts=Counter(r['action'] for r in rows)
            assert data['login_attempts']==counts['Successful login']+counts['Failed login']
            assert data['failed_login_attempts']==counts['Failed login']
            expected=sorted(counts.items(),key=lambda pair:(-pair[1],pair[0]))[:5]
            assert data['most_performed_actions']==[{'action':k,'count':v} for k,v in expected]
        print(f'PASS {kind}: {len(rows)} source records; totals and groupings match.')
    summary=report('summary');data=summary['data']
    totals={n:len(call('GET',summary['sources'][n]['source'],legacy if n in ('assets','vulnerabilities') else token)['data']) for n in ('users','assets','incidents','threats','vulnerabilities')}
    assert all(data[n]==count for n,count in totals.items())
    print('PASS summary: entity totals match all five live source APIs.')
    print('Run with no other client creating/deleting records. This is execution output, not a database screenshot.')
if __name__=='__main__':main()
