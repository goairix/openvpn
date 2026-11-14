#!/usr/bin/env python3
"""Real overlapping-subnet proof, ONLY in a disposable privileged Linux container.
This tests the proposed kernel topology, not the production implementation.
"""
import pathlib
import select
import socket
import subprocess
import sys
import tempfile


def run(*args, ns=None, data=None):
    command = ['ip', 'netns', 'exec', ns] if ns else []
    return subprocess.check_output(command + list(args), input=data, text=True).strip()


def probe():
    # Identical source ports and payloads distinguish routing from a lucky first connection.
    tcp, udp = [], []
    for target in ['172.22.102.10', '172.22.103.10', '192.168.20.10']:
        s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.settimeout(2); s.bind(('10.68.0.3', 41000)); s.connect((target, 3389)); tcp.append(s)
        u = socket.socket(type=socket.SOCK_DGRAM); u.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        u.settimeout(1); u.bind(('10.68.0.3', 41001)); u.connect((target, 3389)); udp.append(u)
    for _ in range(3):
        for sockets in [tcp, udp]:
            for s, expected in zip(sockets, [b'A', b'B', b'D']):
                s.send(b'probe'); assert s.recv(16) == expected
    print('READY: independent TCP/UDP replies on overlapping targets', flush=True)
    sys.stdin.readline()
    for sockets in [tcp, udp]:
        sockets[0].send(b'revoked')
        try:
            reply = sockets[0].recv(16)
        except socket.timeout:
            pass
        else:
            raise AssertionError('revoked flow received ' + repr(reply))
        for s, expected in zip(sockets[1:], [b'B', b'D']):
            s.send(b'still allowed'); assert s.recv(16) == expected
    print('PASS: existing TCP/UDP revoked; other grants retained', flush=True)


def echo(label):
    t = socket.socket(); t.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    t.bind(('0.0.0.0', 3389)); t.listen()
    u = socket.socket(type=socket.SOCK_DGRAM); u.bind(('0.0.0.0', 3389))
    all_sockets = [t, u]
    print('READY', flush=True)
    while True:
        ready, _, _ = select.select(all_sockets, [], [])
        for s in ready:
            if s is t:
                c, _ = t.accept(); all_sockets.append(c)
            elif s is u:
                _, source = u.recvfrom(1024); u.sendto(label.encode(), source)
            elif s.recv(1024):
                s.sendall(label.encode())
            else:
                all_sockets.remove(s); s.close()


def main():
    if pathlib.Path('/etc/hostname').read_text().strip() != 'openvpn-overlap-test':
        raise SystemExit('Requires disposable openvpn-overlap-test container')
    namespaces, links, processes = [], [], []
    table = 'overlap_proof'
    def namespace(name):
        name = 'ovp-' + name
        run('ip', 'netns', 'add', name); namespaces.append(name)
        run('ip', 'link', 'set', 'lo', 'up', ns=name)
        run('sysctl', '-qw', 'net.ipv4.ip_forward=1', ns=name)
        return name
    def addr(ns, dev, value):
        run('ip', 'addr', 'add', value, 'dev', dev, ns=ns)
        run('ip', 'link', 'set', dev, 'up', ns=ns)
    def route(ns, prefix, *args):
        run('ip', 'route', 'add', prefix, *args, ns=ns)
    def pair(leftns, rightns, name, leftip, rightip):
        other = name + 'p'
        run('ip', 'link', 'add', name, 'type', 'veth', 'peer', 'name', other)
        links.append(name)
        if leftns: run('ip', 'link', 'set', name, 'netns', leftns)
        run('ip', 'link', 'set', other, 'netns', rightns)
        addr(leftns, name, leftip); addr(rightns, other, rightip)
        return name, other
    keys = {}
    def wg(ns, dev, port, ip):
        private = run('wg', 'genkey'); public = run('wg', 'pubkey', data=private)
        keys[dev] = public
        run('ip', 'link', 'add', dev, 'type', 'wireguard'); links.append(dev)
        # Birth in root namespace keeps UDP reachable on the public socket after move.
        with tempfile.NamedTemporaryFile(mode='w') as key:
            key.write(private); key.flush()
            run('wg', 'set', dev, 'private-key', key.name, 'listen-port', str(port))
        if ns: run('ip', 'link', 'set', dev, 'netns', ns)
        addr(ns, dev, ip)
    def peer(ns, dev, remote, allowed, port):
        run('wg', 'set', dev, 'peer', keys[remote], 'allowed-ips', allowed,
            'endpoint', '127.0.0.1:' + str(port), 'persistent-keepalive', '1', ns=ns)
    def policy(revoke=False):
        rules = ['flush table inet ' + table, 'table inet ' + table + ' {',
                 'chain forward { type filter hook forward priority -100; policy drop;']
        for dev, prefix in [('ovp-v0', '172.22.102.0/24'), ('ovp-v1', '172.22.103.0/24'), ('ovp-main', '192.168.20.0/24')]:
            if revoke and dev == 'ovp-v0': continue
            rules += [f'iifname "ovp-main" oifname "{dev}" ip saddr 10.68.0.3 ip daddr {prefix} accept',
                      f'iifname "{dev}" oifname "ovp-main" ip saddr {prefix} ip daddr 10.68.0.3 ct direction reply ct state established accept']
        rules += ['counter drop', '}', '}']
        run('nft', '-f', '-', data='\n'.join(rules) + '\n')
    try:
        run('sysctl', '-qw', 'net.ipv4.ip_forward=1')
        run('nft', 'add', 'table', 'inet', table)
        user = namespace('user'); direct = namespace('direct')
        wg(None, 'ovp-main', 51820, '10.68.0.1/32')
        wg(user, 'ovp-user', 53000, '10.68.0.3/32')
        wg(direct, 'ovp-direct', 53001, '10.68.0.2/32')
        peer(None, 'ovp-main', 'ovp-user', '10.68.0.3/32', 53000)
        peer(None, 'ovp-main', 'ovp-direct', '10.68.0.2/32,192.168.20.0/24', 53001)
        peer(user, 'ovp-user', 'ovp-main', '10.68.0.0/24,172.22.102.0/24,172.22.103.0/24,192.168.20.0/24,192.168.10.0/24', 51820)
        peer(direct, 'ovp-direct', 'ovp-main', '10.68.0.0/24', 51820)
        route(None, '10.68.0.0/24', 'dev', 'ovp-main')
        route(None, '192.168.20.0/24', 'dev', 'ovp-main')
        for prefix in ['10.68.0.0/24', '172.22.102.0/24', '172.22.103.0/24', '192.168.20.0/24', '192.168.10.0/24']:
            route(user, prefix, 'dev', 'ovp-user')
        route(direct, '10.68.0.0/24', 'dev', 'ovp-direct')
        for index, label in enumerate(['A', 'B', 'D']):
            network = '192.168.20' if label == 'D' else '192.168.10'
            node = direct if label == 'D' else namespace('node' + str(index))
            target = namespace('target' + str(index))
            pair(node, target, 'ovp-l' + str(index), network + '.1/24', network + '.10/24')
            route(target, '10.68.0.0/24', 'via', network + '.1')
            if label != 'D':
                isolated = namespace('map' + str(index))
                rootif, inside = pair(None, isolated, 'ovp-v' + str(index), f'198.19.150.{64+index*2}/31', f'198.19.150.{65+index*2}/31')
                route(None, f'172.22.{102+index}.0/24', 'via', f'198.19.150.{65+index*2}', 'dev', rootif)
                route(isolated, '10.68.0.0/24', 'via', f'198.19.150.{64+index*2}', 'dev', inside)
                serverdev, nodedev = 'ovp-s' + str(index), 'ovp-n' + str(index)
                wg(isolated, serverdev, 52000 + index, '10.68.0.1/32')
                wg(node, nodedev, 53002 + index, f'10.68.0.{4+index}/32')
                peer(isolated, serverdev, nodedev, f'10.68.0.{4+index}/32,192.168.10.0/24', 53002+index)
                peer(node, nodedev, serverdev, '10.68.0.0/24', 52000+index)
                route(isolated, '192.168.10.0/24', 'dev', serverdev)
                route(node, '10.68.0.0/24', 'dev', nodedev)
                if '--without-nat' not in sys.argv:
                    run('nft', '-f', '-', ns=isolated, data=f'''table ip mapping {{
chain prerouting {{ type nat hook prerouting priority dstnat; policy accept;
iifname "{inside}" dnat ip prefix to ip daddr map {{ 172.22.{102+index}.0/24 : 192.168.10.0/24 }}
}}
chain forward {{ type filter hook forward priority filter; policy drop;
iifname "{inside}" oifname "{serverdev}" ip saddr 10.68.0.3 ip daddr 192.168.10.0/24 accept
iifname "{serverdev}" oifname "{inside}" ip saddr 192.168.10.0/24 ip daddr 10.68.0.3 ct direction reply ct state established accept
}}
}}\n''')
            p = subprocess.Popen(['ip', 'netns', 'exec', target, sys.executable, __file__, 'echo', label], stdout=subprocess.PIPE, text=True)
            processes.append(p); assert p.stdout.readline().strip() == 'READY'
        policy()
        p = subprocess.Popen(['ip', 'netns', 'exec', user, sys.executable, __file__, 'probe'], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        processes.append(p)
        ready = p.stdout.readline().strip(); assert ready.startswith('READY'), ready
        print(ready)
        policy(revoke=True); p.stdin.write('\n'); p.stdin.flush()
        output = p.communicate(timeout=15)[0]; assert p.returncode == 0, output
        print(output.strip())
        assert '192.168.10.0/24' not in run('wg', 'show', 'ovp-main', 'allowed-ips')
        assert '192.168.10.0/24' not in run('ip', 'route', 'show')
        # A real node sends unsolicited traffic towards another node/user; neither may pass.
        for ns, target in [(direct, '10.68.0.3'), (direct, '10.68.0.4'), (user, '192.168.10.10')]:
            result = subprocess.run(['ip','netns','exec',ns,'ping','-c','1','-W','1',target], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            assert result.returncode != 0, (ns, target)
        rules = run('nft', 'list', 'chain', 'inet', table, 'forward')
        import re
        drops = re.search(r'counter packets (\d+) bytes \d+ drop', rules)
        assert drops and int(drops.group(1)) >= 3, rules
        print('PASS: no shared real prefix; unsolicited node traffic and unaliased targets denied')
        print(run('uname', '-r'), run('nft', '--version'), run('wg', '--version'))
    finally:
        for p in processes:
            if p.poll() is None: p.terminate()
            p.wait(timeout=5)
        # Delete WG links before unmounting namespaces: their birth sockets can keep namespaces alive.
        for ns in namespaces:
            for name in links:
                subprocess.run(['ip','-n',ns,'link','del',name], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for ns in reversed(namespaces):
            subprocess.run(['ip','netns','del',ns], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for name in reversed(links):
            subprocess.run(['ip','link','del',name], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        subprocess.run(['nft','delete','table','inet',table], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


if __name__ == '__main__':
    if len(sys.argv) > 1 and sys.argv[1] == 'echo': echo(sys.argv[2])
    elif len(sys.argv) > 1 and sys.argv[1] == 'probe': probe()
    else: main()
