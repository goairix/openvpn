#!/usr/bin/env python3
"""Destructive acceptance in NEW, uniquely named Compose containers/volumes only.
Build the image first, then: python3 deploy/docker/tests/smoke.py IMAGE
No existing deployment or local demo is used. Requires Docker, Compose, openssl.
"""
import http.cookiejar
import json
import os
from pathlib import Path
import secrets
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

ROOT = Path(__file__).resolve().parents[3]
PROJECT = 'openvpn-docker-test-' + secrets.token_hex(4)
IMAGE = sys.argv[1] if len(sys.argv) == 2 else 'openvpn-management:docker-test'


def run(*args, **kwargs):
    return subprocess.check_output(args, text=True, **kwargs).strip()


def main():
    scratch = ROOT / '.superpowers'
    scratch.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='compose-test-', dir=scratch) as directory:
        folder = Path(directory)
        secret_dir = folder / 'secrets'
        secret_dir.mkdir(mode=0o700)
        password = secrets.token_urlsafe(24)
        (secret_dir / 'admin-password').write_text(password)
        run('openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
            '-subj', '/CN=localhost', '-keyout', str(secret_dir / 'tls.key'),
            '-out', str(secret_dir / 'tls.crt'), stderr=subprocess.DEVNULL)
        for path in secret_dir.iterdir():
            path.chmod(0o600)
        override = folder / 'override.json'
        override.write_text(json.dumps({'services': {
            'admin': {'image': IMAGE, 'volumes': [str(secret_dir) + ':/run/input-secrets:ro']},
            'gateway': {'image': IMAGE}}}))
        environment = dict(os.environ, VPN_PUBLIC_HOST='127.0.0.1', HTTPS_PORT='18445',
                           HTTPS_BIND_IP='127.0.0.1', VPN_BIND_IP='127.0.0.1',
                           OPENVPN_PORT='1196', WIREGUARD_PORT='51829', MAPPING_PORT_RANGE='52200-52201')
        compose = ['docker', 'compose', '-p', PROJECT, '-f', str(ROOT / 'deploy/docker/compose.yaml'), '-f', str(override)]

        def dc(*args):
            return run(*compose, *args, env=environment)

        def gw(*args):
            return dc('exec', '-T', 'gateway', *args)

        opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()),
            urllib.request.HTTPSHandler(context=ssl._create_unverified_context()))
        csrf = ''

        def api(path, method='GET', body=None, headers=None):
            request = urllib.request.Request('https://127.0.0.1:18445/api/' + path,
                data=json.dumps(body).encode() if body is not None else None, method=method,
                headers={'Content-Type': 'application/json', 'X-Session-Realm': 'admin',
                         'X-CSRF-Token': csrf, **(headers or {})})
            with opener.open(request, timeout=45) as response:
                data = response.read()
                return json.loads(data) if response.headers.get_content_type() == 'application/json' else data

        def login():
            nonlocal csrf
            csrf = api('session', 'POST', {'Username': 'admin', 'Source': 'local', 'Password': password})['CSRF']

        def applied():
            for _ in range(30):
                if api('state')['Policy']['State'] == 'applied':
                    return
                time.sleep(.5)
            raise AssertionError('policy not applied')

        def configure(config):
            revision = api('config/preview', 'POST', config)['Revision']
            return api('config', 'PUT', config, {'X-Config-Revision': revision})

        def fingerprint():
            return gw('sh', '-c', 'sha256sum /var/lib/openvpn-management/ca.crt /var/lib/openvpn-management/server.key /var/lib/openvpn-management/wireguard/server.key')

        try:
            dc('up', '-d', '--no-build', '--wait', '--wait-timeout', '180')
            login(); applied()
            # Verify the API actually dropped root, rather than just documenting it.
            uid_check = """from pathlib import Path
matches = [p for p in Path('/proc').glob('[0-9]*') if (p/'comm').read_text().strip() == 'openvpn-admin']
assert len(matches) == 1
status = (matches[0]/'status').read_text()
assert 'Uid:\\t10001\\t10001\\t10001\\t10001' in status
"""
            dc('exec', '-T', 'admin', 'python3', '-c', uid_check)
            gw('ip', 'netns', 'add', 'docker-capability-probe')
            gw('ip', 'netns', 'del', 'docker-capability-probe')
            assert gw('stat', '-c', '%a:%g', '/run/openvpn-management/gateway.sock') == '660:10001'
            print('PASS: clean boot, real login, restricted gateway socket and namespace permissions', flush=True)

            api('wireguard', 'PUT', {'Enabled': True, 'PublicHost': '127.0.0.1', 'Port': 51829,
                'TunnelNetwork': '10.89.0.0/24', 'MTU': 1420, 'MappingPorts': {'Start': 52200, 'End': 52201}})
            applied()
            # WG-only must survive recreation with no OpenVPN configuration.
            dc('up', '-d', '--no-build', '--force-recreate', '--wait', '--wait-timeout', '180')
            login(); applied()
            assert 'wg-vpn' in gw('ip', 'link', 'show', 'wg-vpn')
            print('PASS: WireGuard-only recovery', flush=True)

            config = {'ListenIP': '0.0.0.0', 'Port': 1196, 'TunnelNetwork': '10.87.0.0/24',
                      'PublicHost': '127.0.0.1', 'Protocol': 'udp', 'Forwarding': 'nat'}
            configure(config); applied()
            user = api('users', 'POST', {'Username': 'docker-user', 'DisplayName': 'Docker test', 'Password': password})
            api('sites', 'POST', {'Name': 'mapped-node', 'Protocol': 'wireguard', 'AccessMode': 'lan',
                'Prefixes': ['192.0.2.0/24'], 'Mappings': [{'Real': '192.0.2.0/24', 'Access': '198.51.100.0/24'}],
                'MappingPort': 52200, 'Enabled': True})
            node = next(n for n in api('sites')['Sites'] if n['Name'] == 'mapped-node')
            profile = api('sites/' + node['ID'] + '/profile', 'POST')
            assert b'PrivateKey' in profile
            del profile
            api('resources', 'POST', {'Name': 'mapped-resource', 'SiteID': node['ID'], 'Addresses': ['192.0.2.10/32']})
            state = api('state')['Data']
            resource = next(k for k, v in state['ResourceNames'].items() if v == 'mapped-resource')
            api('users/' + user['ID'] + '/resources', 'PUT', {'ResourceIDs': [resource]})
            applied()
            csrf = api('session', 'POST', {'Username': 'docker-user', 'Source': 'local', 'Password': password})['CSRF']
            user_profile = api('me/wireguard/profile', 'POST')
            assert b'198.51.100.10/32' in user_profile and b'PrivateKey' in user_profile
            del user_profile
            login()
            before = fingerprint()
            before_devices = api('state')['Data']['Devices']
            before_grants = api('state')['Data']['Grants']
            assert '52200' in gw('ip', 'netns', 'list')
            print('PASS: OpenVPN publish, mapped WireGuard node, account and resource grant', flush=True)

            # Force a real UDP bind failure; the previous configuration must recover.
            dc('exec', '-T', '-d', 'gateway', 'python3', '-c',
               "import socket,time; s=socket.socket(type=socket.SOCK_DGRAM); s.bind(('0.0.0.0',1197)); time.sleep(40)")
            for _ in range(20):
                if ':1197' in gw('ss', '-uln'):
                    break
                time.sleep(.1)
            else:
                raise AssertionError('fault listener did not start')
            try:
                configure(dict(config, Port=1197))
            except urllib.error.HTTPError as error:
                assert error.code in (409, 502), error.code
            else:
                raise AssertionError('conflicting OpenVPN configuration unexpectedly accepted')
            assert 'port 1196\n' in gw('cat', '/var/lib/openvpn-management/server.conf')
            gw('healthcheck.py', 'gateway')
            applied()
            print('PASS: real OpenVPN startup failure rolls back to the working listener', flush=True)

            dc('up', '-d', '--no-build', '--force-recreate', '--wait', '--wait-timeout', '180')
            login(); applied()
            assert fingerprint() == before
            state = api('state')['Data']
            assert any(u['ID'] == user['ID'] for u in state['Users'])
            assert resource in state['Resources']
            assert state['Devices'] == before_devices
            assert state['Grants'] == before_grants
            assert '52200' in gw('ip', 'netns', 'list')
            print('PASS: recreation preserves accounts, resources, credential identity and mapping runtime', flush=True)

            # A gateway crash must restart the container, then restore policy.
            gw('sh', '-c', 'kill -KILL $(pidof openvpn-gateway)')
            for _ in range(60):
                try:
                    gw('healthcheck.py', 'gateway')
                    if api('state')['Policy']['State'] == 'applied':
                        break
                except (subprocess.CalledProcessError, OSError, urllib.error.URLError):
                    pass
                time.sleep(1)
            else:
                raise AssertionError('gateway did not recover')
            dc('exec', '-T', 'admin', 'healthcheck.py', 'admin')
            assert fingerprint() == before
            print('PASS: gateway crash restarts container and reapplies saved policy', flush=True)
        except Exception:
            print(dc('logs', '--tail=60', 'admin', 'gateway'), file=sys.stderr)
            raise
        finally:
            dc('down', '-v', '--remove-orphans')


if __name__ == '__main__':
    main()
