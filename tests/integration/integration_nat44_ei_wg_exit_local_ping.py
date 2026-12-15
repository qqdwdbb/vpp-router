"""Root only: the far end of a WireGuard exit pings the router's tunnel address.

An isolated VPP and a network namespace share a TAP (the underlay, 192.0.2.0/24).
Kernel WireGuard in the namespace is the peer of VPP's wg1 (10.253.95.1 there,
10.253.95.2 on wg1), as a VPN provider's server is for a router that leaves
through it. The namespace pings 10.253.95.2 through the tunnel, the way the
provider's side checks that a client is up. The set-ups:

- plain: no NAT on wg1 (the control);
- chain: wg1 is the only NAT44-EI exit, with `nat44 ei output-chain wg1`;
- multi: the TAP and wg1 are both exits and each has a pool of its own, as
  tools/vpp-firewall sets up two or more exits: table 101 with loop101, wg1's
  address `tenant-vrf 101`, `pool receive` and `nat44 ei context wg1 loop101`
  (plugins/nat-ei-context, which needs a worker), plus the identity mapping of
  the tunnel's port on the underlay exit that vpp-wireguard adds;
- single (only when asked for): wg1 the only exit with neither context nor
  output chain. It fails, and not only for the ping: EI's output feature then
  goes on to interface-output, past WireGuard's encryption further down the
  arc, so nothing that leaves by wg1 gets through. A tunnel exit needs the
  context or the output chain.

Every reply must come back from 10.253.95.2 with the ping's identifier.
`--wg-nat-order` also loads plugins/wg-nat-order (NAT before WireGuard on the
output arc, as on the RK3588 board); `--workers` sets the number of workers.

Up to 2026-11 a ping of a WireGuard exit's address from the tunnel side went
unanswered in a multi-exit lab; with the current plugins it is answered in
every set-up above, with and without wg-nat-order, with one or two workers.
"""
import argparse
import os
from pathlib import Path
import re
import subprocess
import tempfile
import time

VPP_UNDER, PEER_UNDER = '192.0.2.1', '192.0.2.2'
VPP_WG, PEER_WG = '10.253.95.2', '10.253.95.1'
VPP_PORT, PEER_PORT = 51820, 51821


def run(*args, check=True, input=None):
    return subprocess.run(args, check=check, capture_output=True, text=True, timeout=30, input=input).stdout


def keypair():
    private = run('wg', 'genkey').strip()
    return private, run('wg', 'pubkey', input=private).strip()


def case(args, setup):
    pid = os.getpid()
    ns = f'wgxp-{pid}'
    process = None
    with tempfile.TemporaryDirectory(prefix='nat44-ei-wg-exit-ping-') as tmp:
        root = Path(tmp)
        sock = str(root / 'cli.sock')
        plugins = root / 'plugins'
        plugins.mkdir()
        names = ['nat44_ei', 'nat_ei_context', 'tap', 'ping', 'wireguard']
        if args.wg_nat_order:
            names.append('wg_nat_order')
        for name in names:
            (plugins / f'{name}_plugin.so').symlink_to(args.plugins / f'{name}_plugin.so')

        def cli(command):
            text = run(str(args.vppctl), '-s', sock, *command.split()).strip()
            assert not any(s in text.lower() for s in ('unknown input', 'failed', 'returned')), (command, text)
            return text

        config = root / 'startup.conf'
        config.write_text(f'''unix {{ nodaemon runtime-dir {root}/run cli-listen {sock} }}
api-segment {{ prefix wgxp-{pid} }}
socksvr {{ socket-name {root}/api.sock }}
statseg {{ socket-name {root}/stats.sock size 16M page-size 4k }}
cpu {{ main-core {args.main_core} corelist-workers {args.main_core + 1}-{args.main_core + args.workers} }}
memory {{ main-heap-size 256M main-heap-page-size 4k }}
buffers {{ buffers-per-numa 8192 page-size 4k }}
plugins {{ path {plugins}
plugin default {{ disable }}
plugin tap_plugin.so {{ enable }}
plugin ping_plugin.so {{ enable }}
plugin wireguard_plugin.so {{ enable }}
plugin nat44_ei_plugin.so {{ enable }}
plugin nat_ei_context_plugin.so {{ enable }}
{'plugin wg_nat_order_plugin.so { enable }' if args.wg_nat_order else ''}
}}
''')
        try:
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
            cli(f'create tap id 1 host-ns {ns} host-if-name wgxp-under host-ip4-addr {PEER_UNDER}/24')
            run('ip', '-n', ns, 'link', 'set', 'wgxp-under', 'up')
            cli(f'set interface ip address tap1 {VPP_UNDER}/24')
            cli('set interface state tap1 up')
            cli(f'ping {PEER_UNDER} repeat 1')

            vpp_key, vpp_pub = keypair()
            peer_key, peer_pub = keypair()
            cli(f'wireguard create instance 1 listen-port {VPP_PORT} private-key {vpp_key} src {VPP_UNDER}')
            cli(f'set interface ip address wg1 {VPP_WG}/24')
            cli('set interface state wg1 up')
            cli(f'wireguard peer add wg1 public-key {peer_pub} endpoint {PEER_UNDER} dst-port {PEER_PORT} '
                f'allowed-ip {PEER_WG}/32 persistent-keepalive 1')
            # wg1 is NBMA: its connected prefix does not forward, the peer needs a route
            cli(f'ip route add {PEER_WG}/32 via {PEER_WG} wg1')
            peer_conf = (f'[Interface]\nPrivateKey = {peer_key}\nListenPort = {PEER_PORT}\n'
                         f'[Peer]\nPublicKey = {vpp_pub}\nEndpoint = {VPP_UNDER}:{VPP_PORT}\n'
                         f'AllowedIPs = {VPP_WG}/32\nPersistentKeepalive = 1\n')
            run('ip', '-n', ns, 'link', 'add', 'wgxp', 'type', 'wireguard')
            # through stdin: AppArmor may keep wg from reading files in /tmp
            run('ip', 'netns', 'exec', ns, 'wg', 'setconf', 'wgxp', '/dev/stdin', input=peer_conf)
            run('ip', '-n', ns, 'addr', 'add', f'{PEER_WG}/24', 'dev', 'wgxp')
            run('ip', '-n', ns, 'link', 'set', 'wgxp', 'up')

            if setup != 'plain':
                cli('nat44 ei plugin enable sessions 1024')
            if setup in ('single', 'chain'):
                cli('nat44 ei add interface address wg1')
                cli('set interface nat44 ei out wg1 output-feature')
                if setup == 'chain':
                    cli('nat44 ei output-chain wg1')
            elif setup == 'multi':
                cli(f'nat44 ei add address {VPP_UNDER}')
                cli('set interface nat44 ei out tap1 output-feature')
                # the tunnel's own port on the underlay exit, as vpp-wireguard maps it
                cli(f'nat44 ei add identity mapping {VPP_UNDER} udp {VPP_PORT}')
                cli('nat44 ei output-chain tap1')
                for line in ('ip table add 101', 'create loopback interface instance 101',
                             'set interface ip table loop101 101', 'set interface state loop101 up',
                             'ip route add 0.0.0.0/0 table 101 via ip4-lookup-in-table 0',
                             f'nat44 ei add address {VPP_WG} tenant-vrf 101',
                             'set interface nat44 ei out wg1 output-feature',
                             f'nat44 ei pool receive {VPP_WG} wg1',
                             'nat44 ei context wg1 loop101'):
                    cli(line)

            for _ in range(50):
                hs = run('ip', 'netns', 'exec', ns, 'wg', 'show', 'wgxp', 'latest-handshakes')
                if any(int(line.split()[-1]) > 0 for line in hs.splitlines()):
                    break
                time.sleep(.2)
            else:
                raise AssertionError('no WireGuard handshake')
            if args.trace:
                cli('trace add tap-input 50')
            ping = run('ip', 'netns', 'exec', ns, 'ping', '-n', '-c', '3', '-i', '0.3', '-W', '2', VPP_WG,
                       check=False)
            got = re.findall(r'bytes from ([\d.]+): icmp_seq', ping)
            ok = len(got) == 3 and set(got) == {VPP_WG}
            print(f'{setup}: {len(got)}/3 replies' + (f' from {sorted(set(got))}' if got else ''))
            if not ok or args.trace:
                if setup != 'plain':
                    print(cli('show nat44 ei sessions detail'))
                print(cli('show errors'))
                if args.trace:
                    print(cli('show trace max 50'))
            return ok
        finally:
            if process and process.poll() is not None:
                print('VPP exited early:', (root / 'vpp.log').read_text()[-3000:])
            if process:
                process.terminate()
                try:
                    process.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    process.kill()
            subprocess.run(['ip', 'netns', 'del', ns], capture_output=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--plugins', type=Path, default=Path('/usr/local/lib/vpp-router/vpp_plugins'))
    parser.add_argument('--vpp', type=Path, default=Path('/usr/local/bin/vpp'))
    parser.add_argument('--vppctl', type=Path, default=Path('/usr/local/bin/vppctl'))
    parser.add_argument('--setup', choices=('plain', 'single', 'chain', 'multi'), action='append')
    parser.add_argument('--main-core', type=int, default=0)
    parser.add_argument('--workers', type=int, default=1, help='at least 1: nat-ei-context needs a worker')
    parser.add_argument('--trace', action='store_true')
    parser.add_argument('--wg-nat-order', action='store_true',
                        help='also load plugins/wg-nat-order, which puts NAT before WireGuard on output')
    args = parser.parse_args()
    bad = [s for s in args.setup or ('plain', 'chain', 'multi') if not case(args, s)]
    if bad:
        raise SystemExit(f'FAILED: {bad}')
    print('PASS')


if __name__ == '__main__':
    main()
