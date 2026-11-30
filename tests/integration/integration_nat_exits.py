"""Root/server-only: two NAT44-EI exits on an isolated VPP, before and with vpp-firewall's exits.

Run with --firewall (a vpp-firewall binary for this machine) and --workers 1 and 2 (the context
needs workers), and --workers 0 (the refusal).

LAN hosts 10.1.2.1 and 11.1.2.1 pick different pool addresses under EI (first octet mod 2), so
with both exits registered ("add interface address") each reaches only one of the two servers.
Once vpp-firewall has given every exit a pool of its own, all four paths work with the exit's
own address, and the port forward and IKE's identity mapping written with the interfaces are
resolved again. Then exit 2's address changes (a redial) and the pool and mappings follow; then
it stops being an exit and its pool, loopback and table go, its identity mapping left a request.
"""
import argparse
import json
from pathlib import Path
import socket
import subprocess
import tempfile
import time

RUNTIME = Path('/run/vpp-nat-exits-test')
NAMES = ['nx-lan', 'nx-wan1', 'nx-wan2']
SERVERS = {'nx-wan1': '203.0.113.1', 'nx-wan2': '198.51.100.1'}
HOSTS = ['10.1.2.1', '11.1.2.1']

ECHO = '''import socket, json
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("0.0.0.0", 40000))
while True:
    d, p = s.recvfrom(2048); s.sendto(json.dumps(p[0]).encode(), p)
'''
CLIENT = '''import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind((sys.argv[1], 0)); s.settimeout(1.5)
if len(sys.argv) > 3:
    s.connect((sys.argv[2], 40000))
for _ in range(2):
    s.sendto(b"x", (sys.argv[2], 40000))
    try:
        print(s.recv(2048).decode()); break
    except OSError:  # a timeout, or an ICMP error back
        pass
else:
    print("null")
'''


def run(*args):
    return subprocess.check_output(args, text=True, stderr=subprocess.STDOUT)


def vpp(command):
    return run('vppctl', '-s', str(RUNTIME / 'cli.sock'), command)


def paths():
    """{(host, exit): source the server saw, or None}."""
    return {(host, name): json.loads(run('ip', 'netns', 'exec', 'nx-lan', 'python3', '-c', CLIENT, host, server))
            for host in HOSTS for name, server in SERVERS.items()}


def firewall(path):
    """GET /firewall over the firewall's socket."""
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(5)
        s.connect(str(path))
        s.sendall(b'GET /firewall HTTP/1.0\r\nHost: firewall\r\n\r\n')
        data = b''
        while chunk := s.recv(65536):
            data += chunk
    return json.loads(data.split(b'\r\n\r\n', 1)[1])


def wait(what, check, seconds):
    deadline = time.monotonic() + seconds
    while True:
        value = check()
        if value:
            return value
        if time.monotonic() > deadline:
            raise AssertionError('timed out waiting for ' + what)
        time.sleep(.5)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--plugin-path', default='/usr/local/lib/vpp-router/vpp_plugins')
    parser.add_argument('--workers', type=int, default=1, help='worker threads (cores 2..); 0 checks the refusal')
    parser.add_argument('--firewall', required=True, help='vpp-firewall binary')
    args = parser.parse_args()
    assert not RUNTIME.exists(), 'isolated runtime already exists'
    for name in NAMES:
        assert name not in run('ip', 'netns', 'list'), 'test namespace already exists'
    process, fw, servers = None, None, []
    try:
        for name in NAMES:
            run('ip', 'netns', 'add', name)
            run('ip', '-n', name, 'link', 'set', 'lo', 'up')
        RUNTIME.mkdir(mode=0o700)
        with tempfile.TemporaryDirectory(prefix='vpp-nat-exits-') as directory:
            root = Path(directory)
            commands = [
                'create tap id 3200 host-ns nx-lan host-if-name lan0 host-ip4-addr 10.1.2.1/24',
                'set interface ip address tap3200 10.1.2.254/24', 'set interface ip address tap3200 11.1.2.254/24',
                'create tap id 3201 host-ns nx-wan1 host-if-name wan0 host-ip4-addr 10.250.1.2/24',
                'set interface ip address tap3201 10.250.1.1/24',
                'create tap id 3202 host-ns nx-wan2 host-if-name wan0 host-ip4-addr 10.250.2.2/24',
                'set interface ip address tap3202 10.250.2.1/24',
            ] + [f'set interface state tap{i} up' for i in (3200, 3201, 3202)] + [
                'ip route add 203.0.113.1/32 via 10.250.1.2 tap3201',
                'ip route add 198.51.100.1/32 via 10.250.2.2 tap3202',
                # As the installer and the panel write two exits.
                'nat44 ei plugin enable sessions 4096',
                'nat44 ei add interface address tap3201', 'set interface nat44 ei out tap3201 output-feature',
                'nat44 ei add interface address tap3202', 'set interface nat44 ei out tap3202 output-feature',
                # A port forward and IKE's identity mappings, written with the interface as
                # vpp-firewall and the installer write them.
                'nat44 ei add static mapping udp local 10.1.2.1 5000 external tap3201 5000',
                'nat44 ei add identity mapping external tap3202 udp 500',
            ]
            (root / 'commands.conf').write_text('\n'.join(commands) + '\n')
            (root / 'startup.conf').write_text(f'''
unix {{ nodaemon runtime-dir {RUNTIME} cli-listen {RUNTIME}/cli.sock exec {root}/commands.conf }}
api-segment {{ prefix nat-exits-test }}
socksvr {{ socket-name {RUNTIME}/api.sock }}
statseg {{ socket-name {RUNTIME}/stats.sock }}
buffers {{ buffers-per-numa 8192 page-size 4k }}
{f'cpu {{ main-core 1 corelist-workers 2-{1 + args.workers} }}' if args.workers else ''}
plugins {{ path {args.plugin_path}
plugin default {{ disable }}
plugin tap_plugin.so {{ enable }}
plugin nat44_ei_plugin.so {{ enable }}
plugin nat_ei_context_plugin.so {{ enable }}
plugin acl_plugin.so {{ enable }}
}}
''')
            log = (root / 'vpp.log').open('w+')
            process = subprocess.Popen(['vpp', '-c', str(root / 'startup.conf')], stdout=log, stderr=log)
            for _ in range(100):
                if process.poll() is not None:
                    log.seek(0)
                    raise RuntimeError(log.read()[-3000:])
                try:
                    if 'output-feature' in vpp('show nat44 ei interfaces').split('tap3202', 1)[-1]:
                        break
                except subprocess.CalledProcessError:
                    pass
                time.sleep(.1)
            run('ip', '-n', 'nx-lan', 'address', 'add', '11.1.2.1/24', 'dev', 'lan0')
            run('ip', '-n', 'nx-lan', 'route', 'add', 'default', 'via', '10.1.2.254')
            for name, server in SERVERS.items():
                run('ip', '-n', name, 'address', 'add', server + '/32', 'dev', 'lo')
                servers.append(subprocess.Popen(['ip', 'netns', 'exec', name, 'python3', '-c', ECHO]))
            servers.append(subprocess.Popen(['ip', 'netns', 'exec', 'nx-lan', 'python3', '-c', ECHO.replace('40000', '5000')]))
            servers.append(subprocess.Popen(['ip', 'netns', 'exec', 'nx-lan', 'python3', '-c', '''import socket
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("0.0.0.0", 5001)); s.listen()
while True:
    c, _ = s.accept()
    with c:
        c.sendall(c.recv(64))
''']))
            time.sleep(.5)
            own = {'nx-wan1': '10.250.1.1', 'nx-wan2': '10.250.2.1'}

            before = paths()
            failed = sorted(k for k, v in before.items() if v is None)
            print('registered only:', before)
            # The defect: each host reaches only the exit whose address it picks.
            assert failed == [('10.1.2.1', 'nx-wan1'), ('11.1.2.1', 'nx-wan2')], failed

            # vpp-firewall without --vpp-unit applies 30 seconds after VPP's socket appeared.
            sock = root / 'firewall.sock'
            (root / 'firewall.json').write_text(json.dumps({'forwards': [{
                'id': 1, 'name': 'TCP echo', 'protocol': 'tcp', 'interface': 'tap3201',
                'external_port': 5001, 'internal_ip': '10.1.2.1', 'internal_port': 5001}],
                'next_id': 2}))
            fw = subprocess.Popen([args.firewall, '--socket', str(sock), '--config', str(root / 'firewall.json'),
                                   '--api-socket', str(RUNTIME / 'api.sock'), '--routes-file', '',
                                   '--exits-state', str(root / 'exits.json')], stdout=log, stderr=log)
            def exits():
                try:
                    return firewall(sock).get('nat_exits') or {}
                except OSError:
                    return {}
            state = wait('the exits', lambda: (s := exits()).get('status') not in (None, '', 'single') and s, 60)
            print('nat_exits:', state)
            if not args.workers:
                # nat-ei-context-exit drops what EI translates without workers: nothing is changed.
                assert state['status'] == 'needs-workers', state
                assert paths() == before
                print('PASS (no workers: left alone)')
                return
            assert state['exits'] == {'tap3201': {'table': 100, 'address': '10.250.1.1'},
                                      'tap3202': {'table': 101, 'address': '10.250.2.1'}}, state
            after = paths()
            print('own pools:', after)
            if any(v is None for v in after.values()):
                for command in ('show errors', 'show nat44 ei sessions detail', 'show interface features tap3201'):
                    print('==', command)
                    print(vpp(command)[-3000:])
            assert after == {(h, n): own[n] for h in HOSTS for n in SERVERS}, after
            # The mappings resolved to the exits' addresses are back, and the forward works.
            mappings = vpp('show nat44 ei static mappings')
            assert 'udp local 10.1.2.1:5000 external 10.250.1.1:5000' in mappings, mappings
            assert 'identity mapping udp 10.250.2.1:500' in mappings, mappings
            forward = json.loads(run('ip', 'netns', 'exec', 'nx-wan1', 'python3', '-c', CLIENT.replace('40000', '5000'),
                                     '10.250.1.2', '10.250.1.1', 'connected'))
            assert forward == '10.250.1.2', forward
            # Connected UDP rejects a reply from a dynamically rewritten source port;
            # TCP must also finish its handshake and exchange data through a panel forward.
            tcp = run('ip', 'netns', 'exec', 'nx-wan1', 'python3', '-c', '''import socket
with socket.create_connection(("10.250.1.1", 5001), timeout=3) as s:
    s.sendall(b"static-forward")
    print(s.recv(64).decode())
''')
            assert tcp.strip() == 'static-forward', tcp
            # Settled: the next passes change nothing.
            settled = vpp('show nat44 ei static mappings') + vpp('show nat44 ei addresses')
            time.sleep(5)
            assert vpp('show nat44 ei static mappings') + vpp('show nat44 ei addresses') == settled

            # Exit 2 gets another address, as after a PPPoE redial or a new DHCP lease.
            vpp('set interface ip address del tap3202 10.250.2.1/24')
            vpp('set interface ip address tap3202 10.250.3.1/24')
            vpp('ip route del 198.51.100.1/32 via 10.250.2.2 tap3202')
            vpp('ip route add 198.51.100.1/32 via 10.250.3.2 tap3202')
            run('ip', '-n', 'nx-wan2', 'address', 'add', '10.250.3.2/24', 'dev', 'wan0')
            wait('the new address', lambda: exits().get('exits', {}).get('tap3202', {}).get('address') == '10.250.3.1', 15)
            mappings = vpp('show nat44 ei static mappings')
            assert 'identity mapping udp 10.250.3.1:500' in mappings and '10.250.2.1' not in mappings, mappings
            moved = paths()
            print('after the address change:', moved)
            if any(v is None for v in moved.values()):
                for command in ('show errors', 'show nat44 ei addresses', 'show nat44 ei sessions detail', 'show ip neighbors', 'show ip fib 198.51.100.1/32'):
                    print('==', command)
                    print(vpp(command)[-4000:])
            assert moved == {(h, n): {'nx-wan1': '10.250.1.1', 'nx-wan2': '10.250.3.1'}[n]
                             for h in HOSTS for n in SERVERS}, moved

            # Exit 2 is no longer an exit: its context, pool, loopback and table go.
            vpp('set interface nat44 ei out tap3202 output-feature del')
            wait('exit 2 to go', lambda: list(exits().get('exits', {})) == ['tap3201'], 15)
            assert 'loop101' not in vpp('show interface'), 'loop101 left'
            assert 'table_id:101' not in vpp('show ip table'), 'table 101 left'
            assert '10.250.3.1' not in vpp('show nat44 ei addresses')
            # As EI leaves an unregistered interface: the identity mapping stays a request on
            # tap3202 (EI puts a mapping with a port only on a pool address).
            left = vpp('show nat44 ei static mappings')
            assert 'external tap3202:500' in left and '10.250.3.1' not in left, left
            assert paths()[('11.1.2.1', 'nx-wan1')] == '10.250.1.1'
            print('PASS')
    finally:
        if process and process.poll() is not None:
            print('VPP exited with', process.returncode)
        for child in servers + ([fw] if fw else []):
            child.kill()
        if process:
            process.terminate()
            process.wait(10)
        for name in NAMES:
            subprocess.run(['ip', 'netns', 'del', name], capture_output=True)
        subprocess.run(['rm', '-rf', str(RUNTIME)])


if __name__ == '__main__':
    main()
