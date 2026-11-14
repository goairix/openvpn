#!/usr/bin/env python3
"""Destructive fault/reboot acceptance ONLY in the disposable systemd VM.
Run prepare/reboot/verify, or mapping-prepare/hard power-cycle/mapping-verify.
Never run on a deployment.
"""
import hashlib, http.client, http.cookiejar, json, os, pathlib, socket, ssl, subprocess, sys, time, urllib.error, urllib.request
if pathlib.Path('/etc/hostname').read_text().strip() != 'openvpn-systemd-test':
    raise SystemExit('Requires disposable openvpn-systemd-test VM')
ROOT=pathlib.Path('/var/lib/openvpn-management')
TEST=pathlib.Path('/var/lib/openvpn-wireguard-test')
TEST.mkdir(mode=0o700,exist_ok=True)
SAVED=TEST/'acceptance.json'
FAULT=TEST/'fault'
DROP=pathlib.Path('/etc/systemd/system/openvpn-gateway.service.d/wireguard-test.conf')
phase=sys.argv[1]
op=urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()),urllib.request.HTTPSHandler(context=ssl._create_unverified_context()))
token=''
def run(*args):
    return subprocess.check_output(args,text=True).strip()
def call(path,method='GET',body=None):
    req=urllib.request.Request('https://127.0.0.1:8443/api/'+path,data=json.dumps(body).encode() if body is not None else None,method=method,headers={'Content-Type':'application/json','X-Session-Realm':'admin','X-CSRF-Token':token})
    with op.open(req,timeout=45) as r:
        b=r.read();return b.decode() if r.headers.get_content_type() in ['text/plain','application/x-openvpn-profile'] else json.loads(b)
def login():
    global token
    for _ in range(40):
        try:token=call('session','POST',{'Username':'admin','Password':pathlib.Path('/etc/openvpn-management/admin-password').read_text().strip()})['CSRF'];return
        except (OSError,urllib.error.URLError):time.sleep(.5)
    raise AssertionError('admin failed to start')
def applied():
    for _ in range(25):
        s=call('state')['Policy']
        if s['State']=='applied':return s
        try:call('publish','POST')
        except urllib.error.HTTPError:pass
        time.sleep(.5)
    raise AssertionError('policy failed to recover: '+s['State'])
def sock(path,method='GET',body=None,socketpath='/run/openvpn-management/gateway.sock'):
    conn=http.client.HTTPConnection('localhost')
    for _ in range(40):
        conn.sock=socket.socket(socket.AF_UNIX);conn.sock.settimeout(30)
        try:conn.sock.connect(socketpath);break
        except (FileNotFoundError,ConnectionRefusedError):conn.sock.close();time.sleep(.1)
    else:raise AssertionError('gateway socket not ready')
    conn.request(method,path,json.dumps(body).encode() if body is not None else None,{'Content-Type':'application/json'})
    response=conn.getresponse();data=response.read();conn.close();assert response.status==200,(response.status,data[:200]);return json.loads(data)['Status']
def keyhash():return hashlib.sha256((ROOT/'wireguard/server.key').read_bytes()).hexdigest()
def install_fault_tools():
    bindir=TEST/'bin';bindir.mkdir(exist_ok=True)
    # Wrappers affect this service only; they never log command input (which can contain keys).
    for name,real in [('wg','/usr/bin/wg'),('ip','/usr/sbin/ip'),('nft','/usr/sbin/nft')]:
        wrapper=bindir/name
        wrapper.write_text('''#!/usr/bin/python3
import pathlib,os,sys,subprocess
fault=pathlib.Path('/var/lib/openvpn-wireguard-test/fault')
stage=fault.read_text().strip() if fault.exists() else ''
args=sys.argv[1:];name=pathlib.Path(sys.argv[0]).name
if name=='wg' and stage=='peer' and args[:1]==['syncconf']:sys.exit(1)
if name=='ip' and stage=='mapping' and 'link' in args and 'netns' in args:sys.exit(1)
if name=='ip' and stage=='route' and 'route' in args and 'replace' in args:sys.exit(1)
if name=='nft' and args==['-f','-']:
 data=sys.stdin.buffer.read()
 if stage=='nft' and b'table inet openvpn_management {' in data:sys.exit(1)
 if stage=='barrier' and data.strip()==b'delete table inet openvpn_config_barrier':sys.exit(1)
 sys.exit(subprocess.run(['REAL']+args,input=data).returncode)
os.execv('REAL',['REAL']+args)
'''.replace('REAL',real));wrapper.chmod(0o700)
    DROP.parent.mkdir(parents=True,exist_ok=True);DROP.write_text('[Service]\nEnvironment="PATH='+str(bindir)+':/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"\n')
    run('systemctl','daemon-reload');run('systemctl','restart','openvpn-gateway');run('systemctl','start','openvpn-admin');login()
def only_test():
    root=TEST/'only';root.mkdir(exist_ok=True)
    unit='openvpn-wireguard-only-test'
    subprocess.run(['systemctl','stop',unit],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    # A separate service and network namespace prove WG-only doesn't depend on an OpenVPN listener.
    run('systemd-run','--unit='+unit,'--property=PrivateNetwork=yes','/usr/local/bin/openvpn-gateway','serve','tun-vpn',str(root/'gateway.sock'),str(root),'203.0.113.9')
    for _ in range(40):
        try:sock('/policy',socketpath=str(root/'gateway.sock'));break
        except OSError:time.sleep(.1)
    cfg={'Enabled':True,'PublicHost':'203.0.113.9','Port':51821,'TunnelNetwork':'10.99.0.0/24','MTU':1420}
    snap={'Version':1,'WireGuard':{'Config':cfg,'Peers':[]}}
    sock('/policy','POST',snap,str(root/'gateway.sock'))
    status=sock('/policy',socketpath=str(root/'gateway.sock'));assert not status['Runtime']['Pending']
    assert not (root/'server.conf').exists()
    run('systemctl','restart',unit)
    time.sleep(.5)
    status=sock('/policy',socketpath=str(root/'gateway.sock'));assert status['Blocked'] or status['Version']==0
    sock('/policy','POST',snap,str(root/'gateway.sock'));assert not sock('/policy',socketpath=str(root/'gateway.sock'))['Runtime']['Pending']
    run('systemctl','stop',unit)
    print('PASS: real systemd WG-only startup/restart without OpenVPN configuration')
if phase=='prepare':
    run('systemctl','start','openvpn-admin');login()
    install_fault_tools();applied()
    config={'Enabled':True,'Port':51821,'PublicHost':'203.0.113.9','TunnelNetwork':'10.90.0.0/24','MTU':1420}
    call('wireguard','PUT',config);applied()
    if not any(s['Name']=='wg-systemd-home' for s in call('sites')['Sites']):
        call('sites','POST',{'Name':'wg-systemd-home','Prefixes':['10.79.0.0/24'],'Enabled':True,'Protocol':'wireguard'})
    site=next(s for s in call('sites')['Sites'] if s['Name']=='wg-systemd-home')
    profile=call('sites/'+site['ID']+'/profile','POST');assert 'PersistentKeepalive = 25' in profile
    current=call('state')['Data'];binding=next(d for d in current['Devices'] if d.get('SiteID')==site['ID'] and not d['Revoked'])
    tunnel_name='wg-systemd-tunnel'
    if not any(n['Name']==tunnel_name for n in call('sites')['Sites']):
        call('sites','POST',{'Name':tunnel_name,'AccessMode':'tunnel','Enabled':True,'Protocol':'wireguard'})
    node=next(n for n in call('sites')['Sites'] if n['Name']==tunnel_name)
    call('sites/'+node['ID']+'/profile','POST');applied()
    reserved=node['TunnelAddress'];deployment=node['DeploymentID']
    active=next(d for d in call('state')['Data']['Devices'] if d.get('SiteID')==node['ID'] and not d['Revoked'])
    assert active['TunnelIP']==reserved
    before=keyhash();oldkey=binding['PublicKey']
    for stage in ['peer','route','nft','barrier']:
        FAULT.write_text(stage);config['MTU']-=1
        try:
            try:call('wireguard','PUT',config);raise AssertionError(stage+' unexpectedly succeeded')
            except urllib.error.HTTPError as e:assert e.code==502,(stage,e.code)
            status=sock('/policy');assert status['ConfigPaused'] and status['Runtime']['Pending'],stage
            barrier=run('nft','list','table','inet','openvpn_config_barrier');assert 'wg-vpn' in barrier and 'tun-vpn' in barrier
        finally:FAULT.unlink(missing_ok=True)
        applied();assert keyhash()==before
        print('PASS: '+stage+' fault keeps both protocols blocked; same-version retry recovers')
    # Send a complete request and discard the response; retry/readback must recover the outcome.
    snap=json.loads((ROOT/'publication.json').read_text())['Snapshot']
    body=json.dumps(snap).encode();conn=socket.socket(socket.AF_UNIX);conn.connect('/run/openvpn-management/gateway.sock')
    conn.sendall(b'POST /policy HTTP/1.1\r\nHost: gateway\r\nContent-Type: application/json\r\nContent-Length: '+str(len(body)).encode()+b'\r\n\r\n'+body);conn.close();time.sleep(.5);applied()
    call('sites/'+site['ID']+'/profile','DELETE');applied();assert oldkey not in run('wg','show','wg-vpn','peers')
    call('sites/'+site['ID']+'/profile','POST');applied();assert oldkey not in run('wg','show','wg-vpn','peers')
    # Rotation must preserve the dedicated address while replacing the key.
    call('sites/'+node['ID']+'/profile','DELETE');applied()
    call('sites/'+node['ID']+'/profile','POST');applied()
    active_new=next(d for d in call('state')['Data']['Devices'] if d.get('SiteID')==node['ID'] and not d['Revoked'])
    assert active_new['TunnelIP']==reserved and active_new['PublicKey']!=active['PublicKey']
    assert active['PublicKey'] not in run('wg','show','wg-vpn','peers')
    # A failed deletion must retain its reservation until cleanup is confirmed.
    call('sites','POST',{'Name':'wg-systemd-delete','AccessMode':'tunnel','Enabled':True,'Protocol':'wireguard'})
    doomed=next(n for n in call('sites')['Sites'] if n['Name']=='wg-systemd-delete')
    call('sites/'+doomed['ID']+'/profile','POST');applied()
    FAULT.write_text('peer')
    try:
        try:call('sites/'+doomed['ID'],'DELETE');raise AssertionError('delete unexpectedly succeeded')
        except urllib.error.HTTPError as e:assert e.code in [409,502],e.code
        # Persistent state survives the failed request and the following process restart.
        run('systemctl','stop','openvpn-admin');run('systemctl','restart','openvpn-gateway')
    finally:FAULT.unlink(missing_ok=True)
    run('systemctl','start','openvpn-admin');login();applied()
    call('sites/'+doomed['ID'],'DELETE');applied()
    only_test()
    SAVED.write_text(json.dumps({'hash':before,'revokedKey':oldkey,'site':site['ID'],'node':node['ID'],'reserved':reserved,'deployment':deployment,'tunnelKey':active_new['PublicKey'],'boot':pathlib.Path('/proc/sys/kernel/random/boot_id').read_text()}));SAVED.chmod(0o600)
    run('systemctl','stop','openvpn-admin');run('systemctl','restart','openvpn-gateway')
    status=sock('/policy');assert status['Blocked'];rules=run('nft','list','table','inet','openvpn_management');assert 'wg-vpn' in rules and 'tun-vpn' in rules
    # Preserve default deny across reboot until verify explicitly starts the controller.
    run('systemctl','disable','openvpn-admin')
    print('PASS: peer revoked/rotated, discarded response reconciled, startup default deny; now reboot VM then verify')
elif phase=='verify':
    data=json.loads(SAVED.read_text());assert data['boot']!=pathlib.Path('/proc/sys/kernel/random/boot_id').read_text(),'VM was not rebooted'
    status=sock('/policy');assert status['Blocked'] or status['Version']==0
    assert data['hash']==keyhash()
    run('systemctl','enable','--now','openvpn-admin');login();applied()
    assert data['revokedKey'] not in run('wg','show','wg-vpn','peers')
    node=next(n for n in call('sites')['Sites'] if n['ID']==data['node'])
    assert node['TunnelAddress']==data['reserved'] and node['DeploymentID']==data['deployment']
    assert data['tunnelKey'] in run('wg','show','wg-vpn','peers')
    snapshot=json.loads((ROOT/'publication.json').read_text())['Snapshot']
    peer=next(p for p in snapshot['WireGuard']['Peers'] if p.get('SiteID')==data['node'])
    assert peer['AccessMode']=='tunnel' and not peer.get('SitePrefixes')
    assert data['reserved'] in run('nft','list','table','inet','openvpn_management')
    assert '10.79.0.0/24' in run('ip','route','show','dev','wg-vpn')
    assert run('systemctl','is-active','openvpn-managed')=='active'
    DROP.unlink();run('systemctl','daemon-reload');run('systemctl','restart','openvpn-gateway');run('systemctl','start','openvpn-admin');login();applied()
    print('PASS: real reboot, key persistence, no revoked peer resurrection, route/policy restore and OpenVPN service regression')
elif phase=='mapping-prepare':
    run('systemctl','start','openvpn-admin');login();applied()
    install_fault_tools();applied()
    baseline=call('state')['Data']
    stablekeys={str(p):hashlib.sha256(p.read_bytes()).hexdigest() for p in (ROOT/'wireguard').glob('*.key')}
    nodes=[]
    for index in range(2):
        call('sites','POST',dict(Name='mapping-systemd-'+str(index),Protocol='wireguard',AccessMode='lan',Enabled=True,Prefixes=['10.77.0.0/24'],Mappings=[dict(Real='10.77.0.0/24',Access=f'172.22.{102+index}.0/24')],MappingPort=52000+index))
        node=next(n for n in call('sites')['Sites'] if n['Name']=='mapping-systemd-'+str(index));nodes.append(node['ID'])
        if index==0:
            FAULT.write_text('mapping')
            try:
                try:call('sites/'+node['ID']+'/profile','POST');raise AssertionError('partial creation unexpectedly succeeded')
                except urllib.error.HTTPError as e:assert e.code in [409,502],e.code
                status=sock('/policy');assert status['ConfigPaused']
                assert 'wgm-*' in run('nft','list','table','inet','openvpn_config_barrier')
                run('systemctl','stop','openvpn-admin');run('systemctl','restart','openvpn-gateway')
                assert sock('/policy')['Blocked']
            finally:FAULT.unlink(missing_ok=True)
            run('systemctl','start','openvpn-admin');login()
        profile=call('sites/'+node['ID']+'/profile','POST');assert ':5200'+str(index) in profile
        applied()
    for key,value in stablekeys.items():assert hashlib.sha256(pathlib.Path(key).read_bytes()).hexdigest()==value
    current=call('state')['Data']
    for field in ['Users','Resources','ResourceNames','Grants']:assert current.get(field)==baseline.get(field),field
    snapshot=json.loads((ROOT/'publication.json').read_text())['Snapshot']
    body=json.dumps(snapshot).encode();connection=socket.socket(socket.AF_UNIX);connection.connect('/run/openvpn-management/gateway.sock')
    connection.sendall(b'POST /policy HTTP/1.1\r\nHost: gateway\r\nContent-Type: application/json\r\nContent-Length: '+str(len(body)).encode()+b'\r\n\r\n'+body);connection.close();applied()
    # Keep one deletion pending across a hard power cycle. Block namespace removal before peer cleanup.
    wrapper=TEST/'bin'/'ip';text=wrapper.read_text()
    text=text.replace("if name=='wg'", "if name=='ip' and stage=='mapping-delete' and args[:2]==['netns','exec'] and 'link' in args and 'del' in args:sys.exit(1)\nif name=='wg'")
    wrapper.write_text(text)
    FAULT.write_text('mapping-delete')
    try:
        try:call('sites/'+nodes[0],'DELETE');raise AssertionError('delete unexpectedly succeeded')
        except urllib.error.HTTPError as e:assert e.code in [409,502],e.code
        pending=next(n for n in call('sites')['Sites'] if n['ID']==nodes[0]);assert pending['Deleted'] and pending['MappingPort']==52000
    finally:FAULT.unlink(missing_ok=True)
    saved=dict(nodes=nodes,keys=stablekeys,baseline={k:baseline.get(k) for k in ['Users','Resources','ResourceNames','Grants']},boot=pathlib.Path('/proc/sys/kernel/random/boot_id').read_text())
    mapping_saved=TEST/'mapping.json';mapping_saved.write_text(json.dumps(saved));mapping_saved.chmod(0o600)
    run('systemctl','disable','--now','openvpn-admin')
    run('sync')
    print('PASS: partial namespace creation failed closed and recovered after service restart; old accounts/grants/keys preserved; deletion reservation pending. Hard power-cycle VM then mapping-verify.')
elif phase=='mapping-verify':
    data=json.loads((TEST/'mapping.json').read_text());assert data['boot']!=pathlib.Path('/proc/sys/kernel/random/boot_id').read_text()
    status=sock('/policy');assert status['Blocked'] or status['Version']==0
    rules=run('nft','list','table','inet','openvpn_management');assert 'wgm-*' in rules
    run('systemctl','enable','--now','openvpn-admin');login();applied()
    for key,value in data['keys'].items():assert hashlib.sha256(pathlib.Path(key).read_bytes()).hexdigest()==value
    current=call('state')['Data']
    for field,value in data['baseline'].items():assert current.get(field)==value,field
    call('sites/'+data['nodes'][0],'DELETE');applied()
    assert 'openvpn-map-52000' not in run('ip','netns','list')
    assert 'openvpn-map-52001' in run('ip','netns','list')
    assert '172.22.103.0/24' in run('ip','route','show')
    assert '10.77.0.0/24' not in run('wg','show','wg-vpn','allowed-ips')
    ports=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);ports.bind(('0.0.0.0',52000));ports.close()
    node=next(n for n in call('sites')['Sites'] if n['ID']==data['nodes'][1]);assert node['MappingPort']==52001
    profile=call('sites/'+node['ID']+'/profile','POST');assert ':52001' in profile
    DROP.unlink();run('systemctl','daemon-reload');run('systemctl','restart','openvpn-gateway');run('systemctl','start','openvpn-admin');login();applied()
    assert run('systemctl','is-active','openvpn-managed')=='active'
    print('PASS: hard reboot default deny, pending deletion/socket release, other mapped node recovered, accounts/grants/old keys unchanged')
else:raise SystemExit('Use prepare, verify, mapping-prepare or mapping-verify')
