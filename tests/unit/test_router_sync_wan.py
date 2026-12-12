import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).parents[2] / 'deploy/sync'))
from routersync import ipsec, snapshot as s, wan  # noqa: E402


def route(interface):
    return 'ipv4-VRF:0, fib_index:0\n0.0.0.0/0\n  forwarding:\n    ipv4 via 192.0.2.1 ' + interface + ': mtu:1500\n'


def snapshot(addresses, default, generation=1):
    replies = {'show interface address': addresses, 'show ip fib 0.0.0.0/0': default}
    queries = []
    def cli(command):
        queries.append(command)
        return replies[command]
    value = s.Snapshot(cli, generation)
    value.queries = queries
    return value


class SnapshotTests(unittest.TestCase):
    def test_routes_ignore_other_tables_and_ambiguous_paths(self):
        select = s.default4_interface
        self.assertEqual(select(route('wan0') + 'ipv4-VRF:1,\n forwarding:\n ipv4 via 1.1.1.1 wg0: \n'), 'wan0')
        self.assertIsNone(select('ipv4-VRF:0,\n forwarding:\n drop\n'))
        self.assertIsNone(select(route('wan0') + ' ipv4 via 192.0.2.2 backup0: \n'))
        self.assertEqual(select(route('wan0') + ' ipv4 via 192.0.2.2 backup0: \n', 'wan0'), 'wan0')

    def test_each_command_runs_once_per_pass(self):
        value = snapshot('wan0 (up):\n  L3 192.0.2.1/24\n  L3 2001:db8::1/64\nlan (dn):\n  L3 10.0.0.1/24\n', route('wan0'))
        self.assertEqual(s.up_addresses(value.addresses, 'wan0', 4), ['192.0.2.1'])
        self.assertEqual(s.up_addresses(value.addresses, 'lan'), [])
        self.assertEqual(value.queries, ['show interface address'])
        self.assertEqual(s.pppoe_session(
            '[0] access-interface wan0\n runtime pppox-interface pppoe0 sw-if-index 6\n'
            ' runtime session-state PPPOE_CLIENT_SESSION session-id 7\n'
            ' runtime ipv6cp-link-local local fe80::1 peer fe80::2\n', 'pppoe0'), ('7', 'fe80::1'))


class RoutesFileTests(unittest.TestCase):
    def test_all_paths_of_both_families_written_only_on_change(self):
        from routersync import daemon
        v4 = route('pppoe0') + '    [1] ipv4 via 192.0.2.9 wan0: mtu:1500\nipv4-VRF:1,\n forwarding:\n ipv4 via 1.1.1.1 wg0: \n'
        v6 = ('ipv6-VRF:0, fib_index:0\n::/0\n  forwarding:\n    [0] ipv6 via fe80::1 pppoe0: mtu:1492\n')
        self.assertEqual(s.default_interfaces(v4, 4), ['pppoe0', 'wan0'])
        self.assertEqual(s.default_interfaces(v6, 6), ['pppoe0'])
        self.assertEqual(s.default_interfaces('ipv6-VRF:0,\n forwarding:\n [0] dpo-drop ip6\n', 6), [])
        # A table with a name of its own (Gate's DNS interception) is not table 0: taking its
        # route for an uplink put the WAN firewall on the LAN.
        for family, text in ((4, v4.split('ipv4-VRF:1,')[0]), (6, v6)):
            gate = ('gate-dns-530%d, fib_index:7, flow hash:[src dst] locks:[API:1, ]\n' % (family == 6) +
                    ('::/0' if family == 6 else '0.0.0.0/0') + ' fib:7 index:9 locks:3\n forwarding:   unicast-chain\n'
                    '    [0] [@5]: ipv%d via 192.0.2.2 loop0: mtu:1500\n' % family)
            self.assertNotIn('loop0', s.default_interfaces(text + gate, family))
            self.assertTrue(s.default_interfaces(text + gate, family))
            no_default = 'ipv%d-VRF:0, fib_index:0\n forwarding:\n [0] dpo-drop\n' % family
            self.assertEqual(s.default_interfaces(no_default + gate, family), [])
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            socket = root / 'cli.sock'
            socket.touch()
            replies = {'show ip fib 0.0.0.0/0': v4, 'show ip6 fib ::/0': v6}
            d = daemon.Daemon({'vpp_socket': str(socket), 'state_file': '/run/test-sync/state.json',
                               'routes_file': str(root / 'routes.json')}, replies.get)
            d.state_path = root / 'state.json'
            d.sync(0)
            written = json.loads(d.routes_path.read_text())
            self.assertEqual((written['default4'], written['default6']), (['pppoe0', 'wan0'], ['pppoe0']))
            self.assertEqual(written['cli_inode'], socket.stat().st_ino)
            stamp = d.routes_path.stat().st_mtime_ns
            d.sync(1)
            self.assertEqual(d.routes_path.stat().st_mtime_ns, stamp)
            replies['show ip fib 0.0.0.0/0'] = route('wan0')
            d.sync(2)
            self.assertEqual(json.loads(d.routes_path.read_text())['default4'], ['wan0'])


class WANSyncTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.conf = conf = Path(directory.name)
        (conf / 'wireguard').mkdir()
        (conf / 'router.env').write_text('WAN_INTERFACE=wan0\nIPSEC=1\nIPSEC_WAN=wan0\n')
        (conf / 'router.vpp').write_text('nat44 ei add interface address pppoe0\nnat44 ei add interface address wan0\nip punt redirect rx wan0 via 10.0.0.2 tap2082\nip6 punt redirect rx wan0 via fd00::2 tap2082\nnat44 ei add identity mapping external wan0 udp 500\nnat44 ei add identity mapping external backup0 udp 22\n')
        self.fw = conf / 'firewall.json'
        self.fw.write_text(json.dumps(dict(wan_interfaces=['wan0', 'backup0'])))
        self.wg = conf / 'wireguard/wireguard.json'
        self.wg.write_text(json.dumps(dict(configs=[dict(source='192.0.2.10', source_interface='wan0')])))

    def test_live_route_follow_and_retry_without_rewriting_ipv6_or_other_wans(self):
        commands, cli = [], []
        stop_failed = [True]
        def run(command, **kwargs):
            commands.append(command)
            if command[:2] == ['systemctl', 'stop'] and stop_failed[0]:
                stop_failed[0] = False
                raise subprocess.CalledProcessError(1, command)
        sync = wan.Controller(dict(config_dir=str(self.conf), state_dir=str(self.conf / 'runtime'),
            wireguard_unit='lab-wg'), cli.append, run=run)
        live = 'wan0 (up):\n L3 192.0.2.10/24\npppoe0 (up):\n L3 198.51.100.2/32\n'
        with self.assertRaises(subprocess.CalledProcessError):
            sync.sync(snapshot(live, route('pppoe0')), 'wan0')
        self.assertEqual(commands[-1], ['systemctl', 'restart', 'lab-wg'])
        self.assertIn('WAN_INTERFACE=wan0', (self.conf / 'router.env').read_text())
        sync.sync(snapshot(live, route('pppoe0')), 'wan0')
        self.assertEqual(json.loads(self.fw.read_text())['wan_interfaces'], ['wan0', 'backup0'])
        self.assertEqual(json.loads(self.wg.read_text())['configs'][0]['source_interface'], 'pppoe0')
        env = (self.conf / 'router.env').read_text()
        self.assertIn('WAN_INTERFACE=pppoe0', env)
        self.assertIn('IPSEC_WAN6=wan0', env)
        self.assertIn('ip punt redirect rx pppoe0 via 10.0.0.2 tap2082', cli)
        self.assertIn('ip6 punt redirect rx pppoe0 via fd00::2 tap2082', cli)
        self.assertNotIn('nat44 ei add identity mapping external pppoe0 udp 22', cli)
        # Settled: unchanged input plans nothing and touches nothing.
        sync.sync(snapshot(live, route('pppoe0')), 'wan0')
        count = len(commands), len(cli)
        for _ in range(3):
            sync.sync(snapshot(live, route('pppoe0')), 'wan0')
        self.assertEqual((len(commands), len(cli)), count)
        self.assertIsNotNone(sync.applied)
        # Edited config files are new input even with the same routes (here a
        # restored backup that still names the old WAN).
        env = self.conf / 'router.env'
        env.write_text(env.read_text().replace('WAN_INTERFACE=pppoe0', 'WAN_INTERFACE=wan0'))
        self.wg.write_text(json.dumps(dict(configs=[dict(source='192.0.2.10', source_interface='wan0')])))
        sync.sync(snapshot(live, route('pppoe0')), 'wan0')
        self.assertEqual(json.loads(self.wg.read_text())['configs'][0]['source_interface'], 'pppoe0')
        # The deleted PPPoE interface's last address still identifies its tunnels.
        sync.sync(snapshot('wan0 (up):\n L3 192.0.2.11/24\n', route('wan0')), 'wan0')
        self.assertEqual(sync.state['interface'], 'wan0')
        self.assertEqual(json.loads(self.wg.read_text())['configs'][0]['source_interface'], 'wan0')
        sync.sync(snapshot('', route('wan0')), 'wan0')
        self.assertEqual(sync.state['status'], 'waiting-for-wan')
        self.assertEqual(sync.state['interface'], 'wan0')


    def test_hook_on_switch_vpp_restart_and_start_retried_when_it_fails(self):
        calls, failed = [], [True]
        def run(command, **kwargs):
            if command == ['site-hook']:
                env = kwargs['env']
                calls.append((env['WAN'], env['PREVIOUS_WAN'], env['REASON']))
                if failed[0]:
                    failed[0] = False
                    raise subprocess.CalledProcessError(1, command)
        sync = wan.Controller(dict(config_dir=str(self.conf), state_dir=str(self.conf / 'runtime'),
                                   on_change=['site-hook']), lambda line: None, run=run)
        live = 'wan0 (up):\n L3 192.0.2.10/24\npppoe0 (up):\n L3 198.51.100.2/32\n'
        with self.assertRaises(subprocess.CalledProcessError):
            sync.sync(snapshot(live, route('wan0')), 'wan0')
        sync.sync(snapshot(live, route('wan0')), 'wan0')
        self.assertEqual(calls, [('wan0', '', 'start')] * 2)
        sync.sync(snapshot(live, route('wan0')), 'wan0')
        self.assertEqual(len(calls), 2)
        sync.sync(snapshot(live, route('pppoe0')), 'wan0')
        self.assertEqual(calls[-1], ('pppoe0', 'wan0', 'switch'))
        sync.sync(snapshot(live, route('pppoe0'), generation=2), 'wan0')
        self.assertEqual(calls[-1], ('pppoe0', 'pppoe0', 'vpp-restart'))
        self.assertEqual(len(calls), 4)


class IpsecEndpointTests(unittest.TestCase):
    def test_endpoints_from_env_and_retry(self):
        with tempfile.TemporaryDirectory() as directory:
            env = Path(directory) / 'router.env'
            env.write_text('IPSEC=1\nIPSEC_WAN=pppoe0\nIPSEC_WAN6=wan0\n')
            calls, failed = [], [True]
            def run(command, **kwargs):
                calls.append(command)
                if failed[0]:
                    raise subprocess.CalledProcessError(1, command)
            endpoint = ipsec.IpsecEndpoint(['update-ipsec'], env, ('wan0',), run=run)
            live = 'wan0 (up):\n L3 2001:db8::2/64\npppoe0 (up):\n L3 198.51.100.2/32\n'
            with self.assertRaises(subprocess.CalledProcessError):
                endpoint.sync(snapshot(live, ''))
            failed[0] = False
            self.assertEqual(endpoint.sync(snapshot(live, ''))['endpoints'], ['pppoe0', 'wan0'])
            endpoint.sync(snapshot(live, ''))
            self.assertEqual(len(calls), 2)
            endpoint.sync(snapshot(live.replace('100.2', '100.3'), ''))
            self.assertEqual(len(calls), 3)
            endpoint.sync(snapshot(live.replace('100.2', '100.3'), '', generation=2))
            self.assertEqual(len(calls), 4)
            env.write_text('IPSEC=0\n')
            self.assertEqual(endpoint.sync(snapshot(live, ''))['status'], 'disabled')
            self.assertEqual(len(calls), 4)


if __name__ == '__main__':
    unittest.main()
