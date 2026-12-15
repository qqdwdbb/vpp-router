"""Root only: vpp-firewall's LAN filter (lan_deny) in an isolated VPP.

VPP gets two TAPs into namespaces: tap1 the LAN (10.254.250.0/24), tap2 the WAN
(10.254.251.0/24, VPP's default route). vpp-firewall, built from
tools/vpp-firewall, runs against VPP's API socket with one rule: UDP from the
LAN to 10.254.251.2 is dropped. Checked:

- the input classify table on tap1 has the bucket count vpp-firewall asks for
  (lanBuckets, read from lan.go);
- UDP from the LAN namespace to 10.254.251.2 is dropped, UDP to 10.254.251.3
  and ping to 10.254.251.2 pass;
- with `--previous BINARY` (a vpp-firewall built before a change of the bucket
  count) that binary runs first; the tables it made must be replaced, not
  kept, and none of them left behind.

`--plugins` is a directory with the tap, ping, acl and nat44_ei plugins.
"""
import argparse
import os
from pathlib import Path
import re
import subprocess
import tempfile
import time

REPO = Path(__file__).resolve().parents[2]
VPP_LAN, LAN_HOST = '10.254.250.1', '10.254.250.2'
VPP_WAN, WAN_HOST, WAN_OTHER = '10.254.251.1', '10.254.251.2', '10.254.251.3'
PORT = 7300


def run(*args, check=True, timeout=30):
    return subprocess.run(args, check=check, capture_output=True, text=True, timeout=timeout).stdout


def lan_buckets():
    return int(re.search(r'^\s*lanBuckets\s*=\s*(\d+)', (REPO / 'tools/vpp-firewall/lan.go').read_text(), re.M)[1])


class Lab:
    def __init__(self, args, root):
        self.args, self.root = args, root
        self.sock = str(root / 'cli.sock')
        self.api = str(root / 'api.sock')
        self.lan, self.wan = f'fwl-{os.getpid()}', f'fww-{os.getpid()}'
        self.vpp = None

    def cli(self, command):
        text = run(str(self.args.vppctl), '-s', self.sock, *command.split()).strip()
        assert not any(s in text.lower() for s in ('unknown input', 'failed')), (command, text)
        return text

    def start(self):
        plugins = self.root / 'plugins'
        plugins.mkdir()
        for name in ('tap', 'ping', 'acl', 'nat44_ei'):
            (plugins / f'{name}_plugin.so').symlink_to(self.args.plugins / f'{name}_plugin.so')
        config = self.root / 'startup.conf'
        config.write_text(f'''unix {{ nodaemon runtime-dir {self.root}/run cli-listen {self.sock} }}
api-segment {{ prefix fwl-{os.getpid()} }}
socksvr {{ socket-name {self.api} }}
statseg {{ socket-name {self.root}/stats.sock size 16M page-size 4k }}
cpu {{ main-core {self.args.main_core} }}
memory {{ main-heap-size 256M main-heap-page-size 4k }}
buffers {{ buffers-per-numa 8192 page-size 4k }}
plugins {{ path {plugins}
plugin default {{ disable }}
plugin tap_plugin.so {{ enable }}
plugin ping_plugin.so {{ enable }}
plugin acl_plugin.so {{ enable }}
plugin nat44_ei_plugin.so {{ enable }}
}}
''')
        for ns in (self.lan, self.wan):
            run('ip', 'netns', 'add', ns)
            run('ip', '-n', ns, 'link', 'set', 'lo', 'up')
        with (self.root / 'vpp.log').open('w') as log:
            self.vpp = subprocess.Popen([str(self.args.vpp), '-c', str(config)], stdout=log, stderr=log)
        for _ in range(100):
            if self.vpp.poll() is not None:
                raise RuntimeError((self.root / 'vpp.log').read_text())
            if Path(self.sock).exists() and Path(self.api).exists():
                break
            time.sleep(.1)
        time.sleep(.5)
        for n, ns, host, vpp, other in ((1, self.lan, LAN_HOST, VPP_LAN, None), (2, self.wan, WAN_HOST, VPP_WAN, WAN_OTHER)):
            self.cli(f'create tap id {n} host-ns {ns} host-if-name fwt{n} host-ip4-addr {host}/24 host-ip4-gw {vpp}')
            run('ip', '-n', ns, 'link', 'set', f'fwt{n}', 'up')
            if other:
                run('ip', '-n', ns, 'addr', 'add', f'{other}/24', 'dev', f'fwt{n}')
            self.cli(f'set interface ip address tap{n} {vpp}/24')
            self.cli(f'set interface state tap{n} up')
        self.cli(f'ip route add 0.0.0.0/0 via {WAN_HOST} tap2')
        for host in (LAN_HOST, WAN_HOST, WAN_OTHER):
            self.cli(f'ping {host} repeat 1')

    def firewall(self, binary, name):
        config = self.root / 'firewall.json'
        if not config.exists():
            config.write_text('{"block_ping": false, "ipv6_firewall": false, "forwards": [], "ports": [], '
                              '"ipv6_rules": [], "next_id": 1, "wan_interfaces": ["tap2"], '
                              f'"lan_deny": [{{"interface": "tap1", "destination": "{WAN_HOST}/32", "protocol": "udp"}}]}}\n')
        log = (self.root / f'{name}.log').open('w')
        return subprocess.Popen([str(binary), '-socket', str(self.root / f'{name}.sock'), '-config', str(config),
                                 '-api-socket', self.api, '-routes-file', '', '-exits-state', str(self.root / 'exits.json')],
                                stdout=log, stderr=subprocess.STDOUT)

    def tables(self):
        """Classify tables as {index: (buckets, sessions)}, the full listing and the input ACL binding."""
        text = self.cli('show classify tables verbose')
        out = {}
        # each table: "<index> <sessions> <next> <miss>" in the header columns, then its details
        for m in re.finditer(r'^\s+(\d+)\s+(\d+)\s+-?\d+\s+-?\d+\s*$(.*?)nbuckets (\d+)', text, re.S | re.M):
            out[int(m[1])] = (int(m[4]), int(m[2]))
        return out, text, self.cli('show inacl type ip4')

    def wait_tables(self, proc, buckets, timeout):
        deadline = time.time() + timeout
        while time.time() < deadline:
            if proc.poll() is not None:
                raise AssertionError('vpp-firewall exited')
            tables, _, _ = self.tables()
            if tables and all(b == buckets for b, _ in tables.values()):
                return tables
            time.sleep(1)
        raise AssertionError(f'no tables with {buckets} buckets: {self.tables()[1]}')

    def udp(self, dst):
        """Whether a UDP datagram from the LAN namespace reaches dst in the WAN namespace."""
        listener = subprocess.Popen(['ip', 'netns', 'exec', self.wan, 'python3', '-c', f'''
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("{dst}", {PORT}))
s.settimeout(3)
print("ready", flush=True)
try:
    s.recvfrom(100); print("got")
except socket.timeout:
    print("none")
'''], stdout=subprocess.PIPE, text=True)
        listener.stdout.readline()
        run('ip', 'netns', 'exec', self.lan, 'python3', '-c',
            f'import socket\ns = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)\n'
            f'for _ in range(3): s.sendto(b"x", ("{dst}", {PORT}))')
        return listener.communicate(timeout=10)[0].strip() == 'got'

    def ping(self, dst):
        return ' 0% packet loss' in run('ip', 'netns', 'exec', self.lan, 'ping', '-n', '-c', '2', '-i', '0.3',
                                        '-W', '2', dst, check=False)

    def stop(self):
        if self.vpp:
            self.vpp.terminate()
            try:
                self.vpp.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.vpp.kill()
        for ns in (self.lan, self.wan):
            subprocess.run(['ip', 'netns', 'del', ns], capture_output=True)


def stop(proc):
    proc.terminate()
    try:
        proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        proc.kill()


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--plugins', type=Path, required=True)
    parser.add_argument('--vpp', type=Path, required=True)
    parser.add_argument('--vppctl', type=Path, required=True)
    parser.add_argument('--firewall', type=Path, help='vpp-firewall binary; built from the repo when omitted')
    parser.add_argument('--previous', type=Path, help='an earlier vpp-firewall to run first')
    parser.add_argument('--main-core', type=int, default=0)
    args = parser.parse_args()
    want = lan_buckets()
    with tempfile.TemporaryDirectory(prefix='vpp-firewall-lan-') as tmp:
        root = Path(tmp)
        if not args.firewall:
            args.firewall = root / 'vpp-firewall'
            subprocess.run(['go', 'build', '-o', str(args.firewall), '.'], cwd=REPO / 'tools/vpp-firewall', check=True)
        lab = Lab(args, root)
        try:
            lab.start()
            if not lab.udp(WAN_HOST):
                raise AssertionError('UDP does not pass before any filter')
            old = {}
            if args.previous:
                proc = lab.firewall(args.previous, 'previous')
                deadline = time.time() + 60
                while not old and time.time() < deadline:
                    old = lab.tables()[0]
                    time.sleep(1)
                stop(proc)
                if not old:
                    print((root / 'previous.log').read_text(), lab.tables()[1])
                    raise AssertionError('the previous vpp-firewall made no table')
                print(f'previous: tables {old}, UDP to {WAN_HOST} passes: {lab.udp(WAN_HOST)}')
            proc = lab.firewall(args.firewall, 'current')
            try:
                tables = lab.wait_tables(proc, want, 60)
                leftover = set(old) & set(tables)
                udp_blocked, udp_other, ping = lab.udp(WAN_HOST), lab.udp(WAN_OTHER), lab.ping(WAN_HOST)
                print(f'current: tables {tables}; UDP to {WAN_HOST} passes: {udp_blocked}, '
                      f'to {WAN_OTHER}: {udp_other}; ping {WAN_HOST}: {ping}')
                print(lab.tables()[2])
                if len(tables) != 1 or leftover or udp_blocked or not udp_other or not ping:
                    print((root / 'current.log').read_text())
                    raise SystemExit('FAILED')
            finally:
                stop(proc)
        finally:
            lab.stop()
    print('PASS')


if __name__ == '__main__':
    main()
