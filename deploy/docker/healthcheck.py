#!/usr/bin/env python3
"""Probe gateway readiness separately from full policy application to avoid a boot dependency cycle."""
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
        self.sock.settimeout(2)
        self.sock.connect('/run/openvpn-management/gateway.sock')


def query(path):
    connection = Gateway('gateway', timeout=2)
    try:
        connection.request('GET', path)
        response = connection.getresponse()
        data = json.loads(response.read())
        if response.status != 200:
            raise RuntimeError(f'{path}: HTTP {response.status}')
        return data
    finally:
        connection.close()


def main(mode):
    policy = query('/policy')['Status']
    if mode == 'socket':
        return
    if query('/config')['Config'] is not None:
        query('/ready')
    if mode == 'gateway':
        return
    if mode != 'admin':
        raise ValueError('Expected socket, gateway or admin')
    with sqlite3.connect('file:/var/lib/openvpn-admin/openvpn.db?mode=ro', uri=True) as db:
        desired = db.execute('SELECT COALESCE(MAX(version), 0) FROM desired_policies').fetchone()[0]
    if (policy['Version'] != desired
            or any(policy.get(k) for k in ('Blocked', 'ConfigPaused', 'Isolated'))
            or (policy.get('Runtime') or {}).get('Pending')):
        raise RuntimeError('Desired policy not fully applied')
    # Loopback liveness only: the public certificate is for the user's domain.
    context = ssl._create_unverified_context()
    with urllib.request.urlopen('https://127.0.0.1:8443/', context=context, timeout=2) as response:
        if response.status != 200:
            raise RuntimeError('Web listener unavailable')
    try:
        urllib.request.urlopen('https://127.0.0.1:8443/api/session', context=context, timeout=2)
    except urllib.error.HTTPError as error:
        if error.code != 401:
            raise
    else:
        raise RuntimeError('Unauthenticated API accepted')


if __name__ == '__main__':
    try:
        main(sys.argv[1])
    except Exception as error:
        print(f'unhealthy: {error}', file=sys.stderr)
        sys.exit(1)
