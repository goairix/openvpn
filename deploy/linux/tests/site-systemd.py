# Run only inside the disposable Ubuntu systemd validation VM; never on a real deployment.
# Requires the repository units, test-only admin password file and an initial VPN config.
# python3 site-systemd.py prepare; python3 site-systemd.py fault; reboot; python3 site-systemd.py verify
import urllib.request,urllib.error,http.cookiejar,ssl,json,time,sys,pathlib,subprocess,hashlib
if pathlib.Path('/etc/hostname').read_text().strip() != 'openvpn-systemd-test':
 raise SystemExit('Refusing to inject faults outside the disposable openvpn-systemd-test VM')
base='https://127.0.0.1:8443/api/' 
op=urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()),urllib.request.HTTPSHandler(context=ssl._create_unverified_context()))
token=''
def call(path,method='GET',body=None):
 req=urllib.request.Request(base+path,data=json.dumps(body).encode() if body is not None else None,method=method,headers={'Content-Type':'application/json','X-Session-Realm':'admin','X-CSRF-Token':token})
 with op.open(req,timeout=40) as r:
  b=r.read();return b.decode() if r.headers.get_content_type()=='application/x-openvpn-profile' else json.loads(b)
login=call('session','POST',{'Username':'admin','Password':pathlib.Path('/etc/openvpn-management/admin-password').read_text().strip()});token=login['CSRF']
phase=sys.argv[1]; saved=pathlib.Path('/var/lib/openvpn-site-acceptance.json')
if phase=='prepare':
 for previous in call('sites')['Sites']:
  if previous['Name']=='systemd-home':
   call('sites/'+previous['ID']+'/profile','DELETE')
   call('sites/'+previous['ID'],'DELETE')
 call('sites','POST',{'Name':'systemd-home','Prefixes':['10.77.0.0/24'],'Enabled':True})
 rows=call('sites')['Sites'];site=next(s for s in rows if s['Name']=='systemd-home')
 profile=call('sites/'+site['ID']+'/profile','POST');assert 'route-nopull' in profile.splitlines()
 assert 'route 10.77.0.0 255.255.255.0' in pathlib.Path('/var/lib/openvpn-management/server.conf').read_text()
 data={'id':site['ID'],'ca':hashlib.sha256(pathlib.Path('/var/lib/openvpn-management/ca.crt').read_bytes()).hexdigest()}
 saved.write_text(json.dumps(data));saved.chmod(0o600)
 print('PASS: API site issuance, policy publication, real systemd OpenVPN restart')
elif phase=='fault':
 data=json.loads(saved.read_text());before=pathlib.Path('/var/lib/openvpn-management/server.conf').read_bytes()
 fault=pathlib.Path('/run/systemd/system/openvpn-managed.service.d/site-fault.conf');fault.parent.mkdir(parents=True,exist_ok=True);fault.write_text('[Service]\nExecStart=\nExecStart=/bin/false\nRestart=no\n')
 subprocess.run(['systemctl','daemon-reload'],check=True)
 try:
  try:call('sites/'+data['id'],'PUT',{'Name':'systemd-home','Prefixes':['10.78.0.0/24'],'Enabled':True});raise AssertionError('publication accepted failed restart')
  except urllib.error.HTTPError as e: assert e.code==502
  assert pathlib.Path('/var/lib/openvpn-management/server.conf').read_bytes()==before
  assert pathlib.Path('/var/lib/openvpn-management/sites.pending').exists()
  subprocess.run(['nft','list','table','inet','openvpn_config_barrier'],check=True,stdout=subprocess.DEVNULL)
  print('PASS: failed real restart rolls server.conf back and preserves deny barrier')
 finally:
  fault.unlink();subprocess.run(['systemctl','daemon-reload'],check=True);subprocess.run(['systemctl','reset-failed','openvpn-managed'],check=True)
 for n in range(20):
  try:call('publish','POST');break
  except urllib.error.HTTPError:time.sleep(1)
 else:raise AssertionError('recovery failed')
 assert 'route 10.78.0.0 255.255.255.0' in pathlib.Path('/var/lib/openvpn-management/server.conf').read_text()
 assert not pathlib.Path('/var/lib/openvpn-management/sites.pending').exists()
 print('PASS: retry restores desired route and clears barrier')
elif phase=='verify':
 data=json.loads(saved.read_text());assert data['ca']==hashlib.sha256(pathlib.Path('/var/lib/openvpn-management/ca.crt').read_bytes()).hexdigest()
 assert 'route 10.78.0.0 255.255.255.0' in pathlib.Path('/var/lib/openvpn-management/server.conf').read_text()
 for n in range(20):
  state=call('state');
  if state['Policy']['State']=='applied':break
  time.sleep(1)
 else:raise AssertionError('policy not restored')
 assert not pathlib.Path('/var/lib/openvpn-management/sites.pending').exists()
 print('PASS: reboot preserves CA, site routes and restores policy')
 call('sites/'+data['id']+'/profile','DELETE')
 call('sites/'+data['id'],'DELETE')
 print('PASS: site credential revocation and deletion')
