#!/usr/bin/env python3
"""Probe gateway readiness separately from full policy application to avoid a boot dependency cycle."""
import http.client
import json
import os
import socket
import ssl
import subprocess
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


def desired_version():
    driver = os.environ.get('DB_DRIVER', 'sqlite').strip() or 'sqlite'
    if driver == 'sqlite':
        command = [
            'openvpn-admin',
            '-db-driver', 'sqlite',
            '-db', '/var/lib/openvpn-admin/openvpn.db',
            '-print-desired-version',
        ]
    elif driver == 'postgres':
        command = [
            'openvpn-admin',
            '-db-driver', 'postgres',
            '-db-dsn-file', '/run/admin-private/db-dsn',
            '-print-desired-version',
        ]
    else:
        raise ValueError(f'Unsupported DB_DRIVER: {driver}')
    if os.geteuid() == 0:
        command = ['gosu', '10001:10001', *command]
    result = subprocess.run(command, capture_output=True, text=True, timeout=5)
    if result.returncode != 0:
        detail = result.stderr.strip() or f'exit {result.returncode}'
        raise RuntimeError(f'Desired policy version check failed: {detail}')
    return int(result.stdout.strip())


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
    desired = desired_version()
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
