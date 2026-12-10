#!/usr/bin/env python3
"""Reproduce an empty interrupt RX ring under deterministic allocation failure.

Requires root and an isolated, fault-injection TAP build (a tap_plugin.so
with the `test tap-refill-fail <0|1>` CLI hook, never a production build).
Runs its own VPP in a temporary runtime directory and network namespace;
never attaches a physical interface or changes production VPP state.

Checks, with no new host traffic and no RX-mode toggle after each fault:
three drain/recover cycles refill the ring; a queue drained while its
interface is admin down refills once the interface is up; the retry
process goes back to waiting for an event when nothing is pending; and
deleting an interface with a pending retry is safe. --expect-stall runs
a control build that must not recover (each cycle is then rescued by
polling).
"""
import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import time


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--plugins', type=Path, required=True,
                        help='directory holding the fault-injection tap_plugin.so')
    parser.add_argument('--workers', type=int, choices=(0, 2), required=True)
    parser.add_argument('--expect-stall', action='store_true')
    parser.add_argument('--report', type=Path, required=True)
    parser.add_argument('--vpp', type=Path, default=Path('/usr/local/bin/vpp'))
    parser.add_argument('--vppctl', type=Path, default=Path('/usr/local/bin/vppctl'))
    parser.add_argument('--plugin-path', type=Path,
                        default=Path('/usr/local/lib/vpp-router/vpp_plugins'),
                        help='installed plugins, for ping_plugin.so')
    parser.add_argument('--cpus', default='',
                        help='main core and worker cores, e.g. 5,6-7; keep off the live VPP cores')
    args = parser.parse_args()
    assert os.geteuid() == 0

    def run(*command, timeout=15):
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

    with tempfile.TemporaryDirectory(prefix='tap-refill-', dir='/run') as temporary:
        root = Path(temporary)
        namespace = root.name
        plugin_dir = root/'plugins'
        plugin_dir.mkdir()
        (plugin_dir/'tap_plugin.so').symlink_to(args.plugins.resolve()/'tap_plugin.so')
        (plugin_dir/'ping_plugin.so').symlink_to(args.plugin_path/'ping_plugin.so')
        config = root/'startup.conf'
        config.write_text(f'''unix {{ nodaemon runtime-dir {root} cli-listen {root}/cli.sock }}
api-segment {{ prefix {namespace} }}
socksvr {{ socket-name {root}/api.sock }}
statseg {{ socket-name {root}/stats.sock }}
cpu {{ {' '.join(cpu)} }}
memory {{ main-heap-size 128M }}
buffers {{ buffers-per-numa 8192 page-size 4k }}
plugins {{ path {plugin_dir}
plugin default {{ disable }}
plugin tap_plugin.so {{ enable }}
plugin ping_plugin.so {{ enable }}
}}
''')
        log = (root/'vpp.log').open('w')
        process = subprocess.Popen([str(args.vpp), '-c', str(config)], stdout=log, stderr=log)

        def cli(command):
            text = run(args.vppctl, '-s', root/'cli.sock', command)
            if not command.startswith('show ') and re.search(r'unknown|failed|invalid|error:', text, re.I):
                raise RuntimeError(text)
            return text

        def ring():
            match = re.search(r'Virtqueue \(RX\) 0\s+qsz \d+, last_used_idx \d+, desc_next \d+, desc_in_use (\d+)',
                              cli('show tap'))
            assert match
            return int(match[1])

        def drain(payload=64):
            cli('test tap-refill-fail 1')
            run('ip', 'netns', 'exec', namespace, 'python3', '-c',
                'import socket,time; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); '
                f'[(s.sendto(b"x"*{payload},("198.18.99.1",45000)),time.sleep(.0005)) for _ in range(700)]')
            assert ring() == 0, 'Fault did not drain the RX descriptors'

        def wait_refill(seconds=1):
            deadline = time.monotonic() + seconds
            while time.monotonic() < deadline:
                restored = ring()
                if restored:
                    return restored
                time.sleep(.02)
            return 0

        def rescue():
            cli('set interface rx-mode tap3999 polling')
            time.sleep(.1)
            cli('set interface rx-mode tap3999 interrupt')

        def retry_idle():
            # Nothing pending: the process must wait for an event, not poll.
            cli('clear runtime')
            time.sleep(.5)
            runs = re.search(r'^tap-refill-retry\s+\S+.*?\s(\d+)\s+(\d+)\s+(\d+)\s', cli('show runtime'), re.M)
            state = re.search(r'state "([^"]+)"', cli('show node tap-refill-retry'))
            return dict(state=state[1] if state else None,
                        suspends_in_half_second=int(runs[3]) if runs else 0)

        report = dict(workers=args.workers, expect_stall=args.expect_stall, cycles=[])
        try:
            for _ in range(100):
                if process.poll() is not None:
                    raise RuntimeError((root/'vpp.log').read_text()[-3000:])
                if (root/'cli.sock').exists():
                    break
                time.sleep(.1)
            else:
                raise RuntimeError('VPP startup timeout')
            run('ip', 'netns', 'add', namespace)
            run('ip', '-n', namespace, 'link', 'set', 'lo', 'up')
            cli(f'create tap id 3999 host-ns {namespace} host-if-name test0 host-ip4-addr 198.18.99.2/24')
            run('ip', '-n', namespace, 'link', 'set', 'test0', 'up')
            run('ip', 'netns', 'exec', namespace, 'ethtool', '-K', 'test0', 'tx', 'off')
            cli('set interface ip address tap3999 198.18.99.1/24')
            cli('set interface state tap3999 up')
            cli('set interface rx-mode tap3999 interrupt')
            report['rx_placement'] = cli('show interface rx-placement').strip()
            run('ip', 'netns', 'exec', namespace, 'ping', '-c', '2', '-W', '1', '198.18.99.1')
            report['idle_before'] = retry_idle()
            for _ in range(3):
                drain()
                cli('test tap-refill-fail 0')
                restored = wait_refill()
                assert bool(restored) != args.expect_stall, (args.expect_stall, restored)
                report['cycles'].append(dict(drained=True, automatic_refill=bool(restored)))
                if args.expect_stall:
                    rescue()
                run('ip', 'netns', 'exec', namespace, 'ping', '-c', '3', '-W', '1', '198.18.99.1')
            report['idle_after'] = retry_idle()
            if not args.expect_stall:
                for key in ('idle_before', 'idle_after'):
                    assert report[key]['state'] == 'event wait', report[key]
                    assert report[key]['suspends_in_half_second'] == 0, report[key]

                # Pending while admin down: allocation comes back before the
                # interface does; no signal follows, so the process must keep
                # polling and refill the queue once it is up.
                drain()
                cli('set interface state tap3999 down')
                cli('test tap-refill-fail 0')
                time.sleep(.3)
                cli('set interface state tap3999 up')
                restored = wait_refill()
                report['admin_down_refill'] = bool(restored)
                assert restored, 'queue drained while admin down did not refill once up'
                run('ip', 'netns', 'exec', namespace, 'ping', '-c', '3', '-W', '1', '198.18.99.1')
                report['idle_after_admin_down'] = retry_idle()
                assert report['idle_after_admin_down']['state'] == 'event wait'

            report['errors'] = cli('show errors')
            # Destroy an interface with a pending retry; no retained queue
            # pointer/index may survive deletion in the process scan.
            drain(payload=1)
            cli('delete tap tap3999')
            cli('test tap-refill-fail 0')
            time.sleep(.1)
            cli('show version')
            report['delete_pending_passed'] = True
            report['passed'] = True
            args.report.write_text(json.dumps(report, indent=2) + '\n')
            print(json.dumps({k: v for k, v in report.items() if k not in ('errors', 'rx_placement')}))
        except Exception:
            if (root/'cli.sock').exists() and process.poll() is None:
                print(cli('show tap'))
                print(cli('show interface rx-placement'))
                print(cli('show errors'))
            raise
        finally:
            process.terminate()
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
            subprocess.run(['ip', 'netns', 'delete', namespace], capture_output=True)
            log.close()


if __name__ == '__main__':
    main()
