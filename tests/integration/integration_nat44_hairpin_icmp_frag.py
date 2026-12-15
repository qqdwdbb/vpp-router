"""Root only: NAT44 hairpinning of fragmented UDP and of ICMP.

An isolated VPP gets an inside and an outside TAP, NAT44-EI (`--nat ei`) or
NAT44-ED (`--nat ed`) with the output feature on the outside one, and either
`hairpinning` on the inside interface (`--mode hairpin`, the classify node of
0043/0044, as the installer and panel set it up) or the inside interface as
NAT inside (`--mode mixed`, where in2out hairpins whatever is addressed to a
NAT address). An inside client, 10.254.243.2, then reaches inside services
through the router's outside addresses:

- frag: a 4000-byte UDP datagram to a mapped port, sent as three fragments,
  reaches the inside service whole, and its 3000-byte answer comes back whole
  from the mapped port. Non-first fragments have no UDP header; they must be
  steered and translated like the first one, from the reassembly state.
- echo: a ping to the external address of an address-only static mapping,
  whose local address 10.254.243.3 is a second address in the same namespace,
  is answered by that address and the answer finds its way back.
- error: a datagram to a mapped port with no listener draws a port
  unreachable from the inside host, which must be hairpinned to the client
  (the connected socket then reports ECONNREFUSED).

`--workers N` runs VPP with N workers, so in2out, the hairpin and the
reassembly state go through worker handoff.

NAT44-ED only (patch 0044). NAT44-EI hairpins neither non-first fragments nor
ICMP errors and is left so: its TCP/UDP hairpin rewrites the destination at
ip4-local, after ip4-lookup, by then the reassembly ports share their memory
with the flow hash, and its in2out translates an ICMP error only with a
session, which a service reached through a static mapping does not have
(see docs/nat44-offload-hairpin.md). Echo works under both.
"""
import argparse
import os
from pathlib import Path
import subprocess
import tempfile
import time

INSIDE, INSIDE2 = '10.254.243.2', '10.254.243.3'
OUTSIDE = '10.254.244.2'
VPP_IN, VPP_OUT = '10.254.243.1', '10.254.244.1'
SM_EXTERNAL = '10.254.244.100'
FRAG_LOCAL, FRAG_EXTERNAL = 7100, 6100
DEAD_LOCAL, DEAD_EXTERNAL = 7200, 6200

CLI = {
    'ed': {
        'plugin': 'nat_plugin.so',
        'enable': 'nat44 plugin enable sessions 1024',
        'address': 'nat44 add interface address tap2',
        'output': 'set interface nat44 out tap2 output-feature',
        'inside': 'set interface nat44 in tap1',
        'hairpin': 'set interface nat44 hairpinning tap1',
        'static': 'nat44 add static mapping',
        'pool': None,
    },
}

SERVER = f'''
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("{INSIDE}", {FRAG_LOCAL}))
s.settimeout(15)
print("ready", flush=True)
d, peer = s.recvfrom(65535)
s.sendto(b"r" * 3000, peer)
print(len(d), peer[0], flush=True)
'''

CLIENT = f'''
import errno, socket, subprocess, sys
def step(n):
    print(n, file=sys.stderr, flush=True)
res = []
step("frag")
c = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
c.bind(("{INSIDE}", 0)); c.settimeout(5)
c.sendto(b"q" * 4000, ("{VPP_OUT}", {FRAG_EXTERNAL}))
try:
    d, src = c.recvfrom(65535)
    res.append(f"frag={{len(d)}}@{{src[0]}}:{{src[1]}}")
except socket.timeout:
    res.append("frag=timeout")
step("echo")
p = subprocess.run(["ping", "-n", "-c", "3", "-i", "0.2", "-W", "2", "-I", "{INSIDE}", "{SM_EXTERNAL}"],
                   capture_output=True, text=True)
got = [l for l in p.stdout.splitlines() if "bytes from" in l]
res.append(f"echo={{len(got)}}@{{got[0].split()[3].rstrip(':') if got else '-'}}")
step("error")
e = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
e.bind(("{INSIDE}", 0)); e.settimeout(3)
e.connect(("{VPP_OUT}", {DEAD_EXTERNAL}))
e.send(b"x" * 100)
try:
    e.recv(100)
    res.append("error=data")
except ConnectionRefusedError:
    res.append("error=refused")
except socket.timeout:
    e.send(b"x" * 100)
    try:
        e.recv(100)
        res.append("error=data")
    except ConnectionRefusedError:
        res.append("error=refused")
    except socket.timeout:
        res.append("error=timeout")
print(" ".join(res))
'''


def run(*args, check=True):
    return subprocess.run(args, check=check, capture_output=True, text=True, timeout=30).stdout


def case(args, mode):
    pid = os.getpid()
    ns_in, ns_out = f'hpif-in-{pid}', f'hpif-out-{pid}'
    cmd = CLI[args.nat]
    process = server = None
    with tempfile.TemporaryDirectory(prefix='nat44-hairpin-icmp-frag-') as tmp:
        root = Path(tmp)
        sock = str(root / 'cli.sock')
        plugins = root / 'plugins'
        plugins.mkdir()
        for name in (cmd['plugin'], 'tap_plugin.so', 'ping_plugin.so'):
            (plugins / name).symlink_to(args.plugins / name)

        def cli(command):
            text = run(str(args.vppctl), '-s', sock, *command.split()).strip()
            assert not any(s in text.lower() for s in ('unknown input', 'failed', 'returned')), (command, text)
            return text

        workers = f'corelist-workers {args.workers_cores}' if args.workers else ''
        config = root / 'startup.conf'
        config.write_text(f'''unix {{ nodaemon runtime-dir {root}/run cli-listen {sock} }}
api-segment {{ prefix hpif-{pid} }}
socksvr {{ socket-name {root}/api.sock }}
statseg {{ socket-name {root}/stats.sock size 16M page-size 4k }}
cpu {{ main-core {args.main_core} {workers} }}
memory {{ main-heap-size 256M main-heap-page-size 4k }}
buffers {{ buffers-per-numa 8192 page-size 4k }}
plugins {{ path {plugins}
plugin default {{ disable }}
plugin tap_plugin.so {{ enable }}
plugin ping_plugin.so {{ enable }}
plugin {cmd['plugin']} {{ enable }}
}}
''')
        try:
            for ns in (ns_in, ns_out):
                run('ip', 'netns', 'add', ns)
                run('ip', '-n', ns, 'link', 'set', 'lo', 'up')
            with (root / 'vpp.log').open('w') as log:
                process = subprocess.Popen([str(args.vpp), '-c', str(config)], stdout=log, stderr=log)
            for _ in range(100):
                if process.poll() is not None:
                    raise RuntimeError((root / 'vpp.log').read_text())
                if Path(sock).exists():
                    break
                time.sleep(.1)
            time.sleep(.5)
            cli(f'create tap id 1 host-ns {ns_in} host-if-name hpif-in host-ip4-addr {INSIDE}/24')
            cli(f'create tap id 2 host-ns {ns_out} host-if-name hpif-out host-ip4-addr {OUTSIDE}/24')
            run('ip', '-n', ns_in, 'addr', 'add', f'{INSIDE2}/24', 'dev', 'hpif-in')
            for ns, dev in ((ns_in, 'hpif-in'), (ns_out, 'hpif-out')):
                run('ip', '-n', ns, 'link', 'set', dev, 'up')
            run('ip', '-n', ns_in, 'route', 'add', 'default', 'via', VPP_IN)
            cli(f'set interface ip address tap1 {VPP_IN}/24')
            cli(f'set interface ip address tap2 {VPP_OUT}/24')
            cli('set interface state tap1 up')
            cli('set interface state tap2 up')
            cli(f'ip route add 0.0.0.0/0 via {OUTSIDE} tap2')
            cli(cmd['enable'])
            cli(cmd['address'])
            if cmd['pool']:
                cli(cmd['pool'])
            cli(cmd['output'])
            cli(cmd['inside'] if mode == 'mixed' else cmd['hairpin'])
            cli(f"{cmd['static']} udp local {INSIDE} {FRAG_LOCAL} external {VPP_OUT} {FRAG_EXTERNAL}")
            cli(f"{cmd['static']} udp local {INSIDE} {DEAD_LOCAL} external {VPP_OUT} {DEAD_EXTERNAL}")
            cli(f"{cmd['static']} local {INSIDE2} external {SM_EXTERNAL}")
            # resolve both inside addresses first: the first packet hairpinned
            # to one would wait for ARP, and VPP drops a packet (or every
            # fragment of a datagram) that has to wait
            cli(f'ping {INSIDE} repeat 1')
            cli(f'ping {INSIDE2} repeat 1')

            if args.trace:
                cli('trace add tap-input 300')
            server = subprocess.Popen(['ip', 'netns', 'exec', ns_in, 'python3', '-c', SERVER],
                                      stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            assert server.stdout.readline().strip() == 'ready'
            client = subprocess.run(['ip', 'netns', 'exec', ns_in, 'python3', '-c', CLIENT],
                                    capture_output=True, text=True, timeout=60)
            server.kill()
            got = server.stdout.read().split()
            result = dict(item.split('=', 1) for item in client.stdout.split())
            errors = cli('show errors')
            expected = {
                'frag': f'3000@{VPP_OUT}:{FRAG_EXTERNAL}',
                'echo': f'3@{SM_EXTERNAL}',
                'error': 'refused',
            }
            failed = {k: (result.get(k), v) for k, v in expected.items() if result.get(k) != v}
            served = got[:2] == ['4000', VPP_OUT]
            label = f'{args.nat} {mode} workers={args.workers}'
            print(f'{label}: {client.stdout.strip()} server={" ".join(got) or "-"}')
            if failed or not served:
                print(errors)
            if args.trace:
                print(cli('show trace max 300'))
            return label, failed, served
        finally:
            if server and server.poll() is None:
                server.kill()
            if process and process.poll() is not None:
                print('VPP exited early:', (root / 'vpp.log').read_text()[-3000:])
            if process:
                process.terminate()
                try:
                    process.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    process.kill()
            for ns in (ns_in, ns_out):
                subprocess.run(['ip', 'netns', 'del', ns], capture_output=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--nat', choices=('ed',), default='ed')
    parser.add_argument('--plugins', type=Path, default=Path('/usr/local/lib/vpp-router/vpp_plugins'),
                        help='directory with the NAT, tap and ping plugins')
    parser.add_argument('--vpp', type=Path, default=Path('/usr/local/bin/vpp'))
    parser.add_argument('--vppctl', type=Path, default=Path('/usr/local/bin/vppctl'))
    parser.add_argument('--mode', choices=('hairpin', 'mixed'), action='append')
    parser.add_argument('--workers', type=int, default=0)
    parser.add_argument('--main-core', type=int, default=0)
    parser.add_argument('--trace', action='store_true', help='print the packet trace of each case')
    args = parser.parse_args()
    args.workers_cores = ','.join(str(args.main_core + 1 + i) for i in range(args.workers))
    bad = []
    for mode in args.mode or ('hairpin', 'mixed'):
        label, failed, served = case(args, mode)
        if failed or not served:
            bad.append((label, failed, served))
    if bad:
        raise SystemExit(f'FAILED: {bad}')
    print('PASS')


if __name__ == '__main__':
    main()
