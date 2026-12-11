#!/usr/bin/env python3
"""Check that a TAP with gro-coalesce delivers lone segments and goes idle.

Requires root. Runs its own VPP in a temporary runtime directory with the
given tap_plugin.so, and three network namespaces; never attaches a physical
interface or changes production VPP state.

    A --tap3001-- VPP --tap3002 (gso gro-coalesce)-- B --veth (cake)-- C

B forwards to C over a veth with cake (split-gso) and TX checksum offload
off, so a GSO packet Linux cannot segment is dropped there, and every
checksum is complete when C captures it. Checks:

- a lone bulk segment (ACK, no PSH) reaches C once, with a valid checksum;
  VPP holds it for merging and flushes it at the timeout (patch 0056);
- a burst of consecutive segments reaches C whole, with valid checksums
  (merged by GRO, cut again by Linux; patch 0057);
- a 16 MiB TCP transfer from A to C completes intact and cake drops nothing
  (without 0056 it drops the GSO packets Linux will not segment and the
  transfer stalls);
- GRO holds the lone segment once: the first 0056 left a flushed lone packet
  unmarked, so the TX node held it again and flushed it again every 10 us
  for as long as the thread kept running;
- afterwards the GRO table on tap3002 is empty and its TX node is idle.
"""
import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import time

A_ADDR, B_ADDR, C_ADDR = '198.18.1.2', '198.18.2.2', '198.18.3.2'

SEND = r'''
import socket, struct, sys
src, dst, sport, count, size = sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4]), int(sys.argv[5])
def csum(data):
    if len(data) % 2:
        data += b'\0'
    s = sum(struct.unpack('!%dH' % (len(data) // 2), data))
    while s >> 16:
        s = (s & 0xffff) + (s >> 16)
    return ~s & 0xffff
s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)
payload = bytes(range(256)) * (size // 256 + 1)
seq = 1000000
packets = []
for i in range(count):
    data = payload[:size]
    tcp = struct.pack('!HHIIBBHHH', sport, 5001, seq, 1, 5 << 4, 0x10, 65535, 0, 0) + data
    pseudo = socket.inet_aton(src) + socket.inet_aton(dst) + struct.pack('!BBH', 0, 6, len(tcp))
    c = csum(pseudo + tcp)
    packets.append(tcp[:16] + struct.pack('!H', c) + tcp[18:])
    seq += size
for p in packets:
    s.sendto(p, (dst, 0))
'''

CAPTURE = r'''
import json, socket, struct, sys, time
dev, seconds = sys.argv[1], float(sys.argv[2])
def csum(data):
    if len(data) % 2:
        data += b'\0'
    s = sum(struct.unpack('!%dH' % (len(data) // 2), data))
    while s >> 16:
        s = (s & 0xffff) + (s >> 16)
    return ~s & 0xffff
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0800))
s.bind((dev, 0))
s.settimeout(0.1)
print('ready', flush=True)
seen = {}
end = time.monotonic() + seconds
while time.monotonic() < end:
    try:
        frame = s.recv(70000)
    except socket.timeout:
        continue
    ip = frame[14:]
    if ip[9] != 6:
        continue
    ihl = (ip[0] & 15) * 4
    total = struct.unpack('!H', ip[2:4])[0]
    tcp = ip[ihl:total]
    sport, dport = struct.unpack('!HH', tcp[:4])
    if dport != 5001 or not 40000 <= sport < 40100:
        continue
    pseudo = ip[12:20] + struct.pack('!BBH', 0, 6, len(tcp))
    entry = seen.setdefault(str(sport), dict(packets=0, payload=0, bad_checksum=0, flags=[]))
    entry['packets'] += 1
    entry['payload'] += len(tcp) - (tcp[12] >> 4) * 4
    entry['bad_checksum'] += csum(pseudo + tcp) != 0
    entry['flags'].append(tcp[13])
print(json.dumps(seen), flush=True)
'''

SERVER = r'''
import hashlib, socket, sys
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind((sys.argv[1], 5002)); s.listen(1); s.settimeout(30)
print('ready', flush=True)
c, _ = s.accept(); c.settimeout(30); h = hashlib.sha256(); n = 0
while True:
    d = c.recv(1 << 16)
    if not d:
        break
    h.update(d); n += len(d)
print(n, h.hexdigest(), flush=True)
'''

CLIENT = r'''
import hashlib, socket, sys
data = (bytes(range(256)) * 4096) * 16
s = socket.create_connection((sys.argv[1], 5002), timeout=30)
s.sendall(data); s.close()
print(len(data), hashlib.sha256(data).hexdigest())
'''


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--plugins', type=Path, required=True, help='directory holding the tap_plugin.so to test')
    parser.add_argument('--workers', type=int, choices=(0, 1, 2), default=0)
    parser.add_argument('--report', type=Path, required=True)
    parser.add_argument('--vpp', type=Path, default=Path('/usr/local/bin/vpp'))
    parser.add_argument('--vppctl', type=Path, default=Path('/usr/local/bin/vppctl'))
    parser.add_argument('--cpus', default='',
                        help='main core and worker cores, e.g. 5,6-7; keep off the live VPP cores')
    args = parser.parse_args()
    assert os.geteuid() == 0

    def run(*command, timeout=30):
        result = subprocess.run(list(map(str, command)), text=True, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, timeout=timeout)
        if result.returncode:
            raise RuntimeError(' '.join(map(str, command)) + ': ' + result.stdout)
        return result.stdout

    cpu = []
    if args.cpus:
        main_core, _, workers = args.cpus.partition(',')
        cpu.append(f'main-core {main_core}')
        if args.workers:
            cpu.append(f'corelist-workers {workers}')
    elif args.workers:
        cpu.append(f'workers {args.workers}')

    with tempfile.TemporaryDirectory(prefix='tap-gro-', dir='/run') as temporary:
        root = Path(temporary)
        ns = {name: f'{root.name}-{name}' for name in 'abc'}
        plugin_dir = root/'plugins'
        plugin_dir.mkdir()
        (plugin_dir/'tap_plugin.so').symlink_to(args.plugins.resolve()/'tap_plugin.so')
        config = root/'startup.conf'
        config.write_text(f'''unix {{ nodaemon runtime-dir {root} cli-listen {root}/cli.sock }}
api-segment {{ prefix {root.name} }}
socksvr {{ socket-name {root}/api.sock }}
statseg {{ socket-name {root}/stats.sock }}
cpu {{ {' '.join(cpu)} }}
memory {{ main-heap-size 128M }}
buffers {{ buffers-per-numa 16384 page-size 4k }}
plugins {{ path {plugin_dir}
plugin default {{ disable }}
plugin tap_plugin.so {{ enable }}
}}
''')
        log = (root/'vpp.log').open('w')
        process = subprocess.Popen([str(args.vpp), '-c', str(config)], stdout=log, stderr=log)

        def cli(command):
            text = run(args.vppctl, '-s', root/'cli.sock', command)
            if not command.startswith('show ') and re.search(r'unknown|failed|invalid|error:', text, re.I):
                raise RuntimeError(text)
            return text

        def netns(name, *command, **kwargs):
            return run('ip', 'netns', 'exec', ns[name], *command, **kwargs)

        def background(name, script, *argv):
            proc = subprocess.Popen(['ip', 'netns', 'exec', ns[name], 'python3', '-c', script, *map(str, argv)],
                                    text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            assert proc.stdout.readline().strip() == 'ready'
            return proc

        def flow_table():
            # The TX virtqueue the data path uses holds the GRO table that matters;
            # report the largest one.
            sizes = [int(m) for m in re.findall(r'flow-table: size (\d+)', cli('show tap tap3002'))]
            return max(sizes) if sizes else None

        def tx_calls(seconds=1.0):
            cli('clear runtime')
            time.sleep(seconds)
            calls = 0
            for match in re.finditer(r'^tap3002-tx\s+\S+\s+(\d+)\s', cli('show runtime'), re.M):
                calls += int(match[1])
            return calls

        def send(sport, count, size=1000):
            netns('a', 'python3', '-c', SEND, A_ADDR, C_ADDR, sport, count, size)

        report = dict(workers=args.workers, plugins=str(args.plugins))
        failures = []
        try:
            for _ in range(100):
                if process.poll() is not None:
                    raise RuntimeError((root/'vpp.log').read_text()[-3000:])
                if (root/'cli.sock').exists():
                    break
                time.sleep(.1)
            else:
                raise RuntimeError('VPP startup timeout')
            for name in 'abc':
                run('ip', 'netns', 'add', ns[name])
                run('ip', '-n', ns[name], 'link', 'set', 'lo', 'up')
            cli(f'create tap id 3001 host-ns {ns["a"]} host-if-name test0 host-ip4-addr {A_ADDR}/24')
            cli(f'create tap id 3002 host-ns {ns["b"]} host-if-name test0 host-ip4-addr {B_ADDR}/24 gso gro-coalesce')
            for name in 'ab':
                run('ip', '-n', ns[name], 'link', 'set', 'test0', 'up')
            netns('a', 'ethtool', '-K', 'test0', 'tx', 'off')
            run('ip', '-n', ns['a'], 'route', 'add', 'default', 'via', '198.18.1.1')
            run('ip', '-n', ns['b'], 'route', 'add', 'default', 'via', '198.18.2.1')
            run('ip', 'link', 'add', 'gro-b1', 'netns', ns['b'], 'type', 'veth', 'peer', 'gro-c1', 'netns', ns['c'])
            run('ip', '-n', ns['b'], 'addr', 'add', '198.18.3.1/24', 'dev', 'gro-b1')
            run('ip', '-n', ns['c'], 'addr', 'add', f'{C_ADDR}/24', 'dev', 'gro-c1')
            run('ip', '-n', ns['b'], 'link', 'set', 'gro-b1', 'up')
            run('ip', '-n', ns['c'], 'link', 'set', 'gro-c1', 'up')
            run('ip', '-n', ns['c'], 'route', 'add', 'default', 'via', '198.18.3.1')
            netns('b', 'sysctl', '-qw', 'net.ipv4.ip_forward=1')
            # No checksum or segmentation offload on the way to C: Linux completes
            # checksums and segments GSO packets in software, as cake's split-gso does.
            netns('b', 'ethtool', '-K', 'gro-b1', 'tx', 'off')
            netns('b', 'tc', 'qdisc', 'replace', 'dev', 'gro-b1', 'root', 'cake', 'split-gso')
            netns('c', 'ethtool', '-K', 'gro-c1', 'gro', 'off')
            for i, tap in ((1, 'tap3001'), (2, 'tap3002')):
                cli(f'set interface ip address {tap} 198.18.{i}.1/24')
                cli(f'set interface state {tap} up')
                cli(f'set interface rx-mode {tap} interrupt')
            cli('ip route add 198.18.3.0/24 via 198.18.2.2 tap3002')
            netns('a', 'ping', '-c', '2', '-W', '1', C_ADDR)
            report['rx_placement'] = cli('show interface rx-placement').strip()

            def snapshot():
                runtime = cli('show runtime')
                nodes = {}
                for name in ('tap-pre-input', 'tap3002-tx'):
                    calls = vectors = 0
                    for match in re.finditer(rf'^{re.escape(name)}\s+\S+\s+(\d+)\s+(\d+)\s', runtime, re.M):
                        calls += int(match[1])
                        vectors += int(match[2])
                    nodes[name] = dict(calls=calls, vectors=vectors)
                return dict(gro=re.findall(r'flow-table: size \d+ gro-total-vectors \d+ gro-n-vectors \d+',
                                           cli('show tap tap3002')), nodes=nodes)

            capture = background('c', CAPTURE, 'gro-c1', 3)
            cli('clear runtime')
            send(40001, 1)                 # lone bulk segment
            time.sleep(.5)
            report['after_lone'] = snapshot()
            send(40002, 8)                 # a burst GRO can merge
            seen = json.loads(capture.communicate(timeout=15)[0].strip().splitlines()[-1])
            lone = seen.get('40001', dict(packets=0, payload=0, bad_checksum=0))
            burst = seen.get('40002', dict(packets=0, payload=0, bad_checksum=0))
            report['lone'] = lone
            # Only the lone segment has crossed tap3002 as TCP so far: GRO must have
            # held it once and flushed it once, not taken the flushed packet back.
            held = max(int(m) for m in re.findall(r'gro-total-vectors (\d+)', ' '.join(report['after_lone']['gro'])))
            report['lone_times_held'] = held
            if held != 1:
                failures.append(f'lone segment held {held} times by GRO')
            report['burst'] = burst
            if lone['packets'] != 1 or lone['payload'] != 1000 or lone['bad_checksum']:
                failures.append(f'lone segment: {lone}')
            if burst['payload'] != 8000 or burst['bad_checksum']:
                failures.append(f'burst: {burst}')

            server = background('c', SERVER, C_ADDR)
            try:
                sent = netns('a', 'python3', '-c', CLIENT, C_ADDR, timeout=60).split()
            except (RuntimeError, subprocess.TimeoutExpired) as error:
                sent = ['client failed', str(error).strip().splitlines()[-1]]
            try:
                received = server.communicate(timeout=60)[0].split()
            except subprocess.TimeoutExpired:
                server.kill()
                received = ['server timed out']
            report['transfer'] = dict(sent=sent, received=received)
            if sent != received:
                failures.append(f'transfer: sent {sent} received {received}')

            time.sleep(.5)
            report['gro_flow_table_after'] = flow_table()
            report['tap3002_tx_calls_idle_1s'] = tx_calls()
            report['show_tap'] = cli('show tap tap3002')
            report['errors'] = cli('show errors')
            report['b_cake'] = netns('b', 'tc', '-s', 'qdisc', 'show', 'dev', 'gro-b1')
            dropped = sum(int(n) for n in re.findall(r'dropped (\d+)', report['b_cake']))
            report['b_cake_dropped'] = dropped
            if dropped:
                # A GSO packet Linux would not segment (gso_size not below its payload).
                failures.append(f'cake on B dropped {dropped} packets')
            if report['gro_flow_table_after']:
                failures.append(f'GRO table not empty: {report["gro_flow_table_after"]}')
            if report['tap3002_tx_calls_idle_1s'] > 100:
                failures.append(f'tap3002-tx keeps running when idle: {report["tap3002_tx_calls_idle_1s"]} calls/s')
            report['failures'] = failures
            report['passed'] = not failures
            args.report.write_text(json.dumps(report, indent=2) + '\n')
            print(json.dumps({k: v for k, v in report.items()
                              if k not in ('rx_placement', 'show_tap', 'errors', 'b_cake')}))
            if failures:
                raise SystemExit(1)
        finally:
            process.terminate()
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
            for name in 'abc':
                subprocess.run(['ip', 'netns', 'delete', ns[name]], capture_output=True)
            log.close()


if __name__ == '__main__':
    main()
