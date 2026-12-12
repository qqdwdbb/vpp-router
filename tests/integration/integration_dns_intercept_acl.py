#!/usr/bin/env python3
"""Gate's DNS interception and vpp-firewall's IPv4 skip against real VPP processes.

Starts throwaway VPP instances that own only packet generator interfaces (no NIC, TAP or
namespace, so no root either) and runs the live Go tests of tools/vpp-egress-gate and
tools/vpp-firewall against them: once with the dns_intercept plugin, once without it, where
Gate falls back to ABF. Needs a VPP built with the abf, acl, dns_intercept, nat44_ei
and nat_ei_context plugins of this repository, and go (or test binaries made with "go test -c").
"""
import argparse
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time

TOOLS = Path(__file__).resolve().parents[2] / 'tools'


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--vpp', type=Path, required=True)
    parser.add_argument('--plugins', type=Path, required=True)
    parser.add_argument('--library-path', default='')
    parser.add_argument('--gate-test', type=Path, help='prebuilt test binary of tools/vpp-egress-gate')
    parser.add_argument('--firewall-test', type=Path, help='prebuilt test binary of tools/vpp-firewall')
    args = parser.parse_args()
    env = dict(os.environ, LD_LIBRARY_PATH=args.library_path)

    def go(tool, binary, test, **extra):
        command = ([str(binary.resolve())] if binary else ['go', 'test', '-count=1', '.']) + \
            (['-test.v', f'-test.run={test}'] if binary else ['-v', f'-run={test}'])
        done = subprocess.run(command, cwd=TOOLS / tool, env=dict(os.environ, **extra), text=True,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=300)
        # A skipped test passes too: ask for this one by name.
        if done.returncode or f'--- PASS: {test}' not in done.stdout:
            raise RuntimeError(f'{tool} {test} {extra}:\n{done.stdout}')

    def with_vpp(name, plugins, test):
        with tempfile.TemporaryDirectory(prefix='vpp-hijack-') as tmp:
            root = Path(tmp)
            enabled = '\n'.join(f'plugin {p}_plugin.so {{ enable }}' for p in plugins)
            (root / 'startup.conf').write_text(f'''unix {{ nodaemon runtime-dir {root} cli-listen {root}/cli.sock }}
api-segment {{ prefix {root.name} }}
socksvr {{ socket-name {root}/api.sock }}
statseg {{ socket-name {root}/stats.sock }}
memory {{ main-heap-size 512M }}
buffers {{ buffers-per-numa 4096 page-size 4k }}
plugins {{ path {args.plugins}
plugin default {{ disable }}
{enabled}
}}
''')
            with (root / 'vpp.log').open('w') as log:
                vpp = subprocess.Popen([str(args.vpp), '-c', str(root / 'startup.conf')], env=env, stdout=log, stderr=log)
                try:
                    for _ in range(150):
                        if vpp.poll() is not None or (root / 'api.sock').exists():
                            break
                        time.sleep(.1)
                    if vpp.poll() is not None or not (root / 'api.sock').exists():
                        raise RuntimeError('VPP did not start:\n' + (root / 'vpp.log').read_text()[-3000:])
                    try:
                        test(str(root / 'api.sock'))
                    finally:
                        time.sleep(.2)
                        if vpp.poll() is not None:
                            print('VPP died:\n' + (root / 'vpp.log').read_text()[-3000:], flush=True)
                    if vpp.poll() is not None:
                        raise RuntimeError('VPP died')
                finally:
                    if vpp.poll() is None:
                        vpp.terminate()
                        try:
                            vpp.wait(timeout=10)
                        except subprocess.TimeoutExpired:
                            vpp.kill()
                            vpp.wait()
            print(f'PASS {name}', flush=True)

    with_vpp('DNS interception by dns_intercept', ('acl', 'abf', 'dns_intercept'),
             lambda sock: go('vpp-egress-gate', args.gate_test, 'TestLiveHijackVPP', GATE_LIVE_HIJACK_SOCK=sock))
    with_vpp('DNS interception by ABF', ('acl', 'abf'),
             lambda sock: go('vpp-egress-gate', args.gate_test, 'TestLiveHijackVPP', GATE_LIVE_HIJACK_SOCK=sock, GATE_LIVE_HIJACK_ABF='1'))
    with_vpp('IPv4 skips the outbound ACL', ('acl', 'nat44_ei', 'nat_ei_context'),
             lambda sock: go('vpp-firewall', args.firewall_test, 'TestLiveIPv4SkipsOutboundACL', FIREWALL_LIVE_SOCK=sock))


if __name__ == '__main__':
    sys.exit(main())
