import importlib.util
import json
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('vrouter_pd', Path(__file__).parents[2] / 'deploy/ipv6/pd-sync.py')
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


class PrefixPublisherTests(unittest.TestCase):
    def test_pppoe_pd_waits_for_ipv6cp_and_rebinds_once_per_session(self):
        config = dict(state_file='/run/pd-test/state.json', pppoe_pd=True,
                      wan_interface='uplink', prefix_group='wan-pd')
        detail = ['[0] access-interface wan0\n runtime pppox-interface uplink sw-if-index 6\n']
        commands = []
        def cli(command):
            if command == 'show pppoe client detail':
                return detail[0]
            commands.append(command)
            return ''
        publisher = m.Publisher(config, cli)
        self.assertFalse(publisher.sync_pppoe_pd(''))
        self.assertEqual(commands, [])
        detail[0] += (' runtime session-state PPPOE_CLIENT_SESSION session-id 10\n'
                      ' runtime ipv6cp-link-local local fe80::1 peer fe80::2\n')
        self.assertTrue(publisher.sync_pppoe_pd(''))
        self.assertEqual(commands, ['dhcp6 pd client uplink disable',
                                    'dhcp6 pd client uplink prefix group wan-pd'])
        self.assertFalse(publisher.sync_pppoe_pd(''))
        self.assertEqual(len(commands), 2)
        lease = 'prefix: 2001:db8::/60, prefix group: wan-pd, preferred lifetime: 120'
        restarted = m.Publisher(config, cli)
        self.assertFalse(restarted.sync_pppoe_pd(lease))
        self.assertEqual(len(commands), 2)
        detail[0] = detail[0].replace('session-id 10', 'session-id 11')
        self.assertTrue(restarted.sync_pppoe_pd(lease))
        self.assertEqual(len(commands), 4)
        self.assertFalse(restarted.sync_pppoe_pd(lease))
        restarted.generation = 123
        self.assertTrue(restarted.sync_pppoe_pd(''))
        self.assertEqual(len(commands), 6)

    def test_pppoe_pd_failed_enable_is_retried(self):
        config = dict(state_file='/run/pd-test/state.json', pppoe_pd=True,
                      wan_interface='pppoe0', prefix_group='wan-pd')
        detail = ('[0] access-interface wan0\n runtime pppox-interface pppoe0 sw-if-index 6\n'
                  ' runtime session-state PPPOE_CLIENT_SESSION session-id 10\n'
                  ' runtime ipv6cp-link-local local fe80::1 peer fe80::2\n')
        failed = [True]
        def cli(command):
            if command == 'show pppoe client detail':
                return detail
            if 'prefix group' in command and failed[0]:
                raise RuntimeError('VPP unavailable')
            return ''
        publisher = m.Publisher(config, cli)
        with self.assertRaises(RuntimeError):
            publisher.sync_pppoe_pd('')
        self.assertIsNone(publisher.pppoe_pd_identity)
        failed[0] = False
        self.assertTrue(publisher.sync_pppoe_pd(''))

    def test_shutdown_interrupts_long_poll_interval(self):
        # Exercise real signals while main() waits between reconciliations.
        child = '''
import importlib.util, os, signal, sys, threading
spec = importlib.util.spec_from_file_location('pd', sys.argv[1])
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
signum = int(sys.argv[3])
class Publisher:
    def __init__(self, config, cli):
        pass
    def sync(self):
        timer = threading.Timer(0.1, lambda: os.kill(os.getpid(), signum))
        timer.daemon = True
        timer.start()
m.Publisher = Publisher
sys.argv = ['pd-sync', '--config', sys.argv[2]]
m.main()
'''
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            config = root / 'config.json'
            config.write_text(json.dumps(dict(
                interval_seconds=30, withdraw_seconds=60, ra_max_interval_seconds=30,
                lan_interface='loop0', wan_interface='wan0.100', prefix_group='wan-pd',
                state_file=str(root / 'state.json'))))
            for signum in (signal.SIGTERM, signal.SIGINT):
                with self.subTest(signal=signum):
                    result = subprocess.run(
                        [sys.executable, '-c', child, str(spec.origin), str(config), str(int(signum))],
                        capture_output=True, text=True, timeout=3)
                    self.assertEqual(result.returncode, 0, result.stderr)

    def test_host_address_follows_selected_pool_and_withdrawal(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); socket = root/'cli.sock'; socket.touch()
            config = dict(vpp_socket=str(socket), state_file='/run/pd-test/state.json',
                          lan_interface='loop0', wan_interface='wan0.100', prefix_group='wan-pd',
                          withdraw_seconds=5, host_interface='vpp-host')
            active = [True]
            def cli(command):
                if command == 'show ip6 prefixes':
                    return ('prefix: 2001:db8:1::/64, prefix group: wan-pd, preferred lifetime: 120, '
                            'valid lifetime: 180 (179.0 remaining)') if active[0] else ''
                if command == 'show interface address': return 'loop0 (up):\n L3 2001:db8:1::1/64\n'
                if command == 'show ip6 fib ::/0': return 'ipv6 via fe80::1 wan0.100: mtu:1500'
                return ''
            def path(value): return root/'state.json' if str(value)==config['state_file'] else Path(value)
            with patch.object(m, 'Path', side_effect=path), patch.object(m.subprocess, 'run') as run:
                publisher=m.Publisher(config,cli)
                publisher.sync(0); publisher.sync(6)
                self.assertEqual(publisher.host_address,'2001:db8:1::2/128')
                self.assertEqual(run.call_args.args[0], ['ip','-6','addr','replace','2001:db8:1::2/128','dev','vpp-host','nodad'])
                active[0]=False; publisher.sync(7)
                self.assertIsNone(publisher.host_address)
                self.assertEqual(run.call_args.args[0], ['ip','-6','addr','del','2001:db8:1::2/128','dev','vpp-host'])

    def test_ra_only_does_not_require_ipsec_tools(self):
        config = dict(state_file='/run/pd-test/state.json')
        with patch.object(m, '_shared_tool', side_effect=AssertionError('unexpected IPsec dependency')):
            publisher = m.Publisher(config, lambda command: '')
        self.assertIsNone(publisher.pools)

    def test_only_consumed_live_prefixes_and_deprecated_lifetimes(self):
        text = ('opaque_data: 4, prefix: 2001:db8:1::/64, prefix group: wan-pd, '
                'preferred lifetime: 100, valid lifetime: 200 (80.0 remaining)')
        addresses = 'loop200 (up):\n L3 2001:db8:1::1/64\nwan100 (up):\n L3 2001:db8:9::1/64\n'
        self.assertEqual(m.consumed(text, addresses, 'loop200', 'wan-pd'), {'2001:db8:1::/64': (80, 0)})
        self.assertFalse(m.consumed(text.replace('wan-pd', 'other'), addresses, 'loop200', 'wan-pd'))
        self.assertFalse(m.consumed(text.replace('80.0', '0.0'), addresses, 'loop200', 'wan-pd'))
        self.assertFalse(m.consumed(text, addresses, 'missing', 'wan-pd'))

    def test_pool_lifecycle_restart_and_failed_snapshot(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            sock = root / 'cli.sock'
            sock.touch()
            pool = root / 'ipsec.conf'
            pool.write_text('conn %default\n rightsourceip=10.62.50.0/24,fd00::/64\nconn eap-mschapv2\n rightsourceip=10.62.20.0/24,fd01::/64\n rightauth=eap-mschapv2\n')
            config = dict(vpp_socket=str(sock), state_file='/run/pd-test/state.json',
                          lan_interface='loop200', wan_interface='wan100', prefix_group='wan-pd',
                          withdraw_seconds=5, deprecate_seconds=6, deprecate_max_seconds=6,
                          ipsec_config=str(pool), dhcp_lease_file=str(root/'leases'),
                          ipsec_pool_routes=True, host_interface='vpp-host',
                          ipsec_host_gateway='fd42::1')
            snapshot = {'network': '2001:db8:1::', 'default': True, 'fail': False, 'gateway': 'fe80::1'}
            commands = []
            def cli(command):
                if snapshot['fail']:
                    raise RuntimeError('VPP unavailable')
                network = snapshot['network']
                if command == 'show ip6 prefixes':
                    return '' if network is None else f'prefix: {network}/64, prefix group: wan-pd, preferred lifetime: 120, valid lifetime: 180 (179.0 remaining)'
                if command == 'show interface address':
                    return '' if network is None else f'loop200 (up):\n L3 {network}1/64\n'
                if command == 'show ip6 fib ::/0':
                    return f"ipv6 via {snapshot['gateway']} wan100: mtu:1500" if snapshot['default'] else 'drop'
                commands.append(command)
                return ''
            def path(value):
                return root/'state.json' if str(value) == config['state_file'] else Path(value)
            with patch.object(m, 'Path', side_effect=path), patch.object(m.subprocess, 'run') as execute:
                publisher = m.Publisher(config, cli)
                self.assertIsNone(publisher.sync(0)['pool_prefix'])
                self.assertEqual(publisher.sync(6)['pool_prefix'], '2001:db8:1::/64')
                self.assertIn('2001:db8:1::100-2001:db8:1::200', pool.read_text())
                self.assertIn('10.62.20.0/24,fd01::/64', pool.read_text())
                self.assertNotIn('10.62.20.0/24,2001:db8:1::100-2001:db8:1::200', pool.read_text())
                self.assertIn('ip route add 2001:db8:1::100/120 via fe80::1 wan100', commands)
                self.assertIn('ip route add 2001:db8:1::200/128 via fe80::1 wan100', commands)
                host_route = ['ip', '-6', 'route', 'replace', '2001:db8:1::100/120',
                              'via', 'fd42::1', 'dev', 'vpp-host', 'metric', '100']
                self.assertIn(host_route, [c.args[0] for c in execute.call_args_list])
                self.assertEqual(publisher.status['ipsec_host_routes']['2001:db8:1::100/120'],
                                 ['fd42::1', 'vpp-host'])
                route_count = len([c for c in commands if c.startswith('ip route')])
                stamp = pool.stat().st_mtime_ns
                publisher.sync(7)
                self.assertEqual([c.args[0] for c in execute.call_args_list].count(host_route), 1)
                self.assertEqual(pool.stat().st_mtime_ns, stamp)
                self.assertEqual(len([c for c in commands if c.startswith('ip route')]), route_count)
                restarted = m.Publisher(config, cli)
                self.assertEqual(restarted.sync(8)['pool_prefix'], '2001:db8:1::/64')
                self.assertEqual([c.args[0] for c in execute.call_args_list].count(host_route), 2)
                self.assertEqual(pool.stat().st_mtime_ns, stamp)
                snapshot['gateway'] = 'fe80::2'
                restarted.sync(8.5)
                self.assertIn('ip route add 2001:db8:1::100/120 via fe80::2 wan100', commands)
                self.assertIn('ip route del 2001:db8:1::100/120 via fe80::1 wan100', commands)
                self.assertEqual(pool.stat().st_mtime_ns, stamp)
                snapshot['fail'] = True
                with self.assertRaises(RuntimeError):
                    restarted.sync(9)
                self.assertEqual(pool.stat().st_mtime_ns, stamp)
                snapshot.update(fail=False, default=False)
                self.assertIsNone(restarted.sync(10)['pool_prefix'])
                self.assertEqual(restarted.status['ipsec_host_routes'], {})
                self.assertIn(host_route[:3]+['del']+host_route[4:],
                              [c.args[0] for c in execute.call_args_list])
                self.assertNotIn('2001:db8', pool.read_text())
                self.assertIn('ip route del 2001:db8:1::100/120 via fe80::2 wan100', commands)
                self.assertIn('ip6 nd loop200 prefix 2001:db8:1::/64 16 0', commands)
                self.assertNotIn('ip6 nd loop200 prefix 2001:db8:1::/64 0 0', commands)
                restarted.sync(16)
                self.assertIn('ip6 nd loop200 no prefix 2001:db8:1::/64', commands)
                snapshot.update(network='2001:db8:2::', default=True)
                restarted.sync(17)
                self.assertIn('ip6 nd loop200 prefix 2001:db8:2::/64 10 0 no-autoconfig', commands)
                self.assertEqual(restarted.sync(23)['pool_prefix'], '2001:db8:2::/64')
                self.assertIn('2001:db8:2::100/120', restarted.status['ipsec_host_routes'])
                self.assertNotIn('2001:db8:1::100/120', restarted.status['ipsec_host_routes'])
                self.assertIn('rightauth=eap-mschapv2', pool.read_text())
                replacement = root / 'replacement.sock'
                replacement.touch()
                replacement.replace(sock)
                self.assertIsNone(restarted.sync(24)['pool_prefix'])
                self.assertEqual(restarted.sync(30)['pool_prefix'], '2001:db8:2::/64')


class WithdrawalTests(unittest.TestCase):
    """A withdrawn prefix is announced deprecated for as long as clients may prefer it."""

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.socket = self.root / 'cli.sock'
        self.socket.touch()
        self.config = dict(vpp_socket=str(self.socket), state_file='/run/pd-test/state.json',
                           lan_interface='loop0', wan_interface='pppoe0', prefix_group='wan-pd',
                           withdraw_seconds=5, deprecate_seconds=100, deprecate_refresh_seconds=30)
        self.network = '2001:db8:1::'
        self.commands = []
        path = patch.object(m, 'Path', side_effect=lambda value: self.root/'state.json'
                            if str(value) == self.config['state_file'] else Path(value))
        path.start()
        self.addCleanup(path.stop)

    def cli(self, command):
        network = self.network
        if command == 'show ip6 prefixes':
            return '' if network is None else (f'prefix: {network}/64, prefix group: wan-pd, '
                                               'preferred lifetime: 120, valid lifetime: 180 (179.0 remaining)')
        if command == 'show interface address':
            return '' if network is None else f'loop0 (up):\n L3 {network}1/64\n'
        if command == 'show ip6 fib ::/0':
            return 'ipv6 via :: pppoe0: mtu:1492'
        self.commands.append(command)
        return ''

    def old(self):
        return [c for c in self.commands if '2001:db8:1::/64' in c]

    def published(self):
        publisher = m.Publisher(self.config, self.cli)
        publisher.sync(0)
        publisher.sync(6)  # cleared, then published with preferred lifetime 119
        self.assertIn('ip6 nd loop0 prefix 2001:db8:1::/64 179 119 off-link', self.commands)
        self.commands.clear()
        return publisher

    def test_announced_until_the_preferred_lifetime_and_refreshed(self):
        publisher = self.published()
        self.network = '2001:db8:2::'
        publisher.sync(10)
        # Preferred until 125, beyond deprecate_seconds' 110: valid 115 left plus a margin.
        self.assertEqual(self.old(), ['ip6 nd loop0 prefix 2001:db8:1::/64 125 0'])
        self.assertEqual(publisher.managed['2001:db8:1::/64']['until'], 125)
        publisher.sync(20)
        self.assertEqual(len(self.old()), 1)
        publisher.sync(40)
        self.assertEqual(self.old()[-1], 'ip6 nd loop0 prefix 2001:db8:1::/64 95 0')
        publisher.sync(124)
        self.assertNotIn('ip6 nd loop0 no prefix 2001:db8:1::/64', self.commands)
        publisher.sync(125)
        self.assertEqual(self.old()[-1], 'ip6 nd loop0 no prefix 2001:db8:1::/64')
        self.assertNotIn('2001:db8:1::/64', publisher.managed)

    def test_at_least_deprecate_seconds_and_never_valid_zero(self):
        self.config.update(deprecate_seconds=1000, deprecate_refresh_seconds=300)
        publisher = self.published()
        self.network = None
        publisher.sync(10)
        self.assertEqual(publisher.managed['2001:db8:1::/64']['until'], 1010)
        for now in range(10, 1010, 7):
            publisher.sync(now)
        lifetimes = [int(c.split()[-2]) for c in self.old() if c.endswith(' 0') and 'no prefix' not in c]
        self.assertGreaterEqual(len(lifetimes), 4)
        # Each command outlives the refresh after it: VPP never counts down to 0.
        self.assertTrue(all(valid > 300 for valid in lifetimes[:-1]), lifetimes)
        self.assertGreater(lifetimes[-1], 10)

    def test_capped_by_deprecate_max_seconds(self):
        self.config.update(deprecate_seconds=10, deprecate_max_seconds=20)
        publisher = self.published()
        self.network = None
        publisher.sync(10)
        self.assertEqual(publisher.managed['2001:db8:1::/64']['until'], 30)

    def test_vpp_restart_announces_it_again_and_keeps_the_end(self):
        publisher = self.published()
        self.network = '2001:db8:2::'
        publisher.sync(10)
        replacement = self.root / 'replacement.sock'
        replacement.touch()
        replacement.replace(self.socket)
        publisher.sync(12)
        self.assertEqual(self.old()[-1], 'ip6 nd loop0 prefix 2001:db8:1::/64 123 0')
        self.assertEqual(publisher.managed['2001:db8:1::/64']['until'], 125)
        self.assertEqual(publisher.managed['2001:db8:1::/64']['phase'], 'withdrawing')

    def test_pd_sync_restart_continues(self):
        publisher = self.published()
        self.network = None
        publisher.sync(10)
        restarted = m.Publisher(self.config, self.cli)
        restarted.sync(20)
        self.assertEqual(len(self.old()), 1)  # same VPP: still configured, not yet due
        restarted.sync(41)
        self.assertEqual(self.old()[-1], 'ip6 nd loop0 prefix 2001:db8:1::/64 94 0')
        restarted.sync(125)
        self.assertEqual(self.old()[-1], 'ip6 nd loop0 no prefix 2001:db8:1::/64')

    def test_prefix_gone_across_a_vpp_restart(self):
        # The delegation changed while VPP restarted: the old prefix, published before, is withdrawn
        # for its whole hold although this process never saw it go.
        self.published()
        self.network = '2001:db8:2::'
        replacement = self.root / 'replacement.sock'
        replacement.touch()
        replacement.replace(self.socket)
        restarted = m.Publisher(self.config, self.cli)
        restarted.sync(10)
        self.assertEqual(self.old(), ['ip6 nd loop0 prefix 2001:db8:1::/64 125 0'])
        self.assertEqual(restarted.managed['2001:db8:1::/64']['until'], 125)

    def test_withdrawal_from_an_older_version_gets_an_end(self):
        (self.root/'state.json').write_text(json.dumps({'managed': {'2001:db8:9::/64': {'phase': 'withdrawing', 'since': 3}},
                                                          'vpp_generation': self.socket.stat().st_ino}))
        publisher = m.Publisher(self.config, self.cli)
        publisher.sync(10)
        self.assertIn('ip6 nd loop0 prefix 2001:db8:9::/64 110 0', self.commands)
        self.assertEqual(publisher.managed['2001:db8:9::/64']['until'], 110)


if __name__ == '__main__':
    unittest.main()
