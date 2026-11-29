"""Root/server-only: two NAT44-EI exits on an isolated VPP, with and without vpp-router-sync's nat_exits.

Run with --workers 1 and 2 (the context needs workers) and --workers 0 (the refusal).

LAN hosts 10.1.2.1 and 11.1.2.1 pick different pool addresses under EI (first octet mod 2), so
with both exits registered ("add interface address") each reaches only one of the two servers.
After NatExits.sync() every exit has a pool of its own: all four paths work with the exit's
own address. Then exit 2's address changes (a redial) and the pool follows; then it stops
being an exit and its loopback and table go.
"""
import argparse
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).parents[2] / 'deploy/sync'))
from routersync import daemon, natexits, snapshot as snap  # noqa: E402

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


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--plugin-path', default='/usr/local/lib/vpp-router/vpp_plugins')
    parser.add_argument('--workers', type=int, default=1, help='worker threads (cores 2..); 0 checks the refusal')
    args = parser.parse_args()
    assert not RUNTIME.exists(), 'isolated runtime already exists'
    for name in NAMES:
        assert name not in run('ip', 'netns', 'list'), 'test namespace already exists'
    process, servers = None, []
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
            time.sleep(.5)
            own = {'nx-wan1': '10.250.1.1', 'nx-wan2': '10.250.2.1'}

            before = paths()
            failed = sorted(k for k, v in before.items() if v is None)
            print('registered only:', before)
            # The defect: each host reaches only the exit whose address it picks.
            assert failed == [('10.1.2.1', 'nx-wan1'), ('11.1.2.1', 'nx-wan2')], failed

            cli = daemon.vpp_cli(str(RUNTIME / 'cli.sock'))
            exits = natexits.NatExits({'config_dir': str(root)}, cli)
            generation = (RUNTIME / 'cli.sock').stat().st_ino
            state = exits.sync(snap.Snapshot(cli, generation))
            print('nat_exits:', state)
            if not args.workers:
                # nat-ei-context-exit drops what EI translates without workers: nothing is changed.
                assert state == {'status': 'needs-workers'}, state
                assert paths() == before
                print('PASS (no workers: left alone)')
                return
            assert state['exits'] == {'tap3201': {'table': 100, 'address': '10.250.1.1'},
                                      'tap3202': {'table': 101, 'address': '10.250.2.1'}}, state
            vpp('clear errors')
            vpp('trace add virtio-input 40')
            after = paths()
            print('own pools:', after)
            if any(v is None for v in after.values()):
                for command in ('show errors', 'show nat44 ei sessions detail', 'show interface features tap3201'):
                    print('==', command)
                    print(vpp(command)[-3000:])
                log.flush()
                print('== vpp.log', (root / 'vpp.log').read_text()[-3000:])
            assert after == {(h, n): own[n] for h in HOSTS for n in SERVERS}, after
            # Settled: another pass sends nothing.
            sent = []
            def counting(command):
                if not command.startswith('show '):
                    sent.append(command)
                return cli(command)
            exits.cli = counting
            exits.checked = -100
            exits.sync(snap.Snapshot(exits.cli, generation))
            assert sent == [], sent

            # Exit 2 gets another address, as after a PPPoE redial or a new DHCP lease.
            vpp('set interface ip address del tap3202 10.250.2.1/24')
            vpp('set interface ip address tap3202 10.250.3.1/24')
            vpp('ip route del 198.51.100.1/32 via 10.250.2.2 tap3202')
            vpp('ip route add 198.51.100.1/32 via 10.250.3.2 tap3202')
            run('ip', '-n', 'nx-wan2', 'address', 'add', '10.250.3.2/24', 'dev', 'wan0')
            exits.cli = cli
            state = exits.sync(snap.Snapshot(cli, generation))
            assert state['exits']['tap3202']['address'] == '10.250.3.1', state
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
            state = exits.sync(snap.Snapshot(cli, generation))
            assert list(state['exits']) == ['tap3201'], state
            assert 'loop101' not in vpp('show interface'), 'loop101 left'
            assert 'table_id:101' not in vpp('show ip table'), 'table 101 left'
            assert '10.250.3.1' not in vpp('show nat44 ei addresses')
            assert paths()[('11.1.2.1', 'nx-wan1')] == '10.250.1.1'
            print('PASS')
    finally:
        if process and process.poll() is not None:
            print('VPP exited with', process.returncode)
        for server in servers:
            server.kill()
        if process:
            process.terminate()
            process.wait(10)
        for name in NAMES:
            subprocess.run(['ip', 'netns', 'del', name], capture_output=True)
        subprocess.run(['rm', '-rf', str(RUNTIME)])


if __name__ == '__main__':
    main()
