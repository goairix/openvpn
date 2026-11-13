#!/usr/bin/env python3
"""Verify the local demo's actual gateway, applied policy, VPN and HTTPS listener."""
import http.client
import json
import socket
import sqlite3
import ssl
import sys
import urllib.error
import urllib.request


class Gateway(http.client.HTTPConnection):
    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX)
        self.sock.settimeout(3)
        self.sock.connect('/run/openvpn-demo/gateway.sock')


def query(path):
    connection = Gateway('gateway')
    try:
        connection.request('GET', path)
        response = connection.getresponse()
        body = response.read()
        if response.status != 200:
            raise RuntimeError(f'{path}: HTTP {response.status}')
        return json.loads(body)
    finally:
        connection.close()


def main():
    policy = query('/policy')['Status']
    if sys.argv[1:] == ['--gateway-only']:
        return
    with sqlite3.connect('file:/demo/openvpn.db?mode=ro', uri=True) as database:
        desired = database.execute('SELECT COALESCE(MAX(version), 0) FROM desired_policies').fetchone()[0]
    if policy['Version'] != desired or policy.get('Blocked') or policy.get('ConfigPaused') or policy.get('Isolated'):
        raise RuntimeError('desired policy is not fully applied')
    configured = query('/config')['Config'] is not None
    if configured:
        query('/ready')
        query('/sessions')
    # The local demonstration intentionally uses a self-signed certificate.
    context = ssl._create_unverified_context()
    with urllib.request.urlopen('https://127.0.0.1:8443/', context=context, timeout=3) as response:
        if response.status != 200:
            raise RuntimeError('web listener unavailable')
    try:
        urllib.request.urlopen('https://127.0.0.1:8443/api/session', context=context, timeout=3)
    except urllib.error.HTTPError as error:
        if error.code != 401:
            raise
    else:
        raise RuntimeError('unauthenticated API unexpectedly accepted')
    print(f'healthy: policy {desired} applied; VPN {"ready" if configured else "not configured"}; HTTPS available')


if __name__ == '__main__':
    try:
        main()
    except Exception as error:
        print(f'unhealthy: {error}', file=sys.stderr)
        sys.exit(1)
