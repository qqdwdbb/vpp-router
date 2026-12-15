import json
import logging
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch, Mock

SYNC = Path(__file__).parents[2] / 'deploy/sync'
sys.path.insert(0, str(SYNC))
from routersync import config as configuration, daemon, ipv6, vpnpool  # noqa: E402
from routersync.snapshot import Snapshot  # noqa: E402

LOG = logging.getLogger('vpp-router-sync')


def make(config, cli):
    """A daemon from the flat pd-sync form most tests were written in."""
    return daemon.Daemon(configuration.convert(config), cli)


def snapshot(cli, prefixes='', generation=None):
    def read(command):
        return prefixes if command == 'show ip6 prefixes' else cli(command)
    return Snapshot(read, generation)


class PrefixPublisherTests(unittest.TestCase):
    def test_ipv4_wan_address_sync_without_ipv6_pd(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            sock = root / 'cli.sock'
            sock.touch()
            config = dict(vpp_socket=str(sock), state_file='/run/pd-test/state.json',
                          wan_interface='wan0.100', ipv6_pd=False,
                          ipsec_update_command=['vpp-router-ctl', 'ipsec'])
            address = ['']
            def cli(command):
                self.assertEqual(command, 'show interface address')
                return 'wan0.100 (up):\n' + address[0]
            publisher = make(config, cli)
            publisher.state_path = root / 'state.json'
            with patch.object(subprocess, 'run') as run:
                run.side_effect = subprocess.CalledProcessError(1, config['ipsec_update_command'])
                with self.assertLogs(LOG, level='WARNING'):
                    status = publisher.sync(0)
                self.assertEqual(status['wan']['ipsec']['status'], 'retrying')
                address[0] = ' L3 192.0.2.2/24\n'
                run.side_effect = None
                publisher.sync(1)
                publisher.sync(2)
                self.assertEqual(run.call_count, 2)
                address[0] = ' L3 192.0.2.3/24\n'
                publisher.sync(3)
                self.assertEqual(run.call_count, 3)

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
        publisher = make(config, cli)
        self.assertFalse(publisher.prefixes.sync_pppoe_pd(snapshot(cli, '')))
        self.assertEqual(commands, [])
        detail[0] += (' runtime session-state PPPOE_CLIENT_SESSION session-id 10\n'
                      ' runtime ipv6cp-link-local local fe80::1 peer fe80::2\n')
        self.assertTrue(publisher.prefixes.sync_pppoe_pd(snapshot(cli, '')))
        self.assertEqual(commands, ['dhcp6 pd client uplink disable',
                                    'dhcp6 pd client uplink prefix group wan-pd'])
        self.assertFalse(publisher.prefixes.sync_pppoe_pd(snapshot(cli, '')))
        self.assertEqual(len(commands), 2)
        lease = 'prefix: 2001:db8::/60, prefix group: wan-pd, preferred lifetime: 120'
        restarted = make(config, cli)
        self.assertFalse(restarted.prefixes.sync_pppoe_pd(snapshot(cli, lease)))
        self.assertEqual(len(commands), 2)
        detail[0] = detail[0].replace('session-id 10', 'session-id 11')
        self.assertTrue(restarted.prefixes.sync_pppoe_pd(snapshot(cli, lease)))
        self.assertEqual(len(commands), 4)
        self.assertFalse(restarted.prefixes.sync_pppoe_pd(snapshot(cli, lease)))
        # Redial seen by this daemon while VPP keeps the old lease: still rebinds.
        up = detail[0]
        detail[0] = '[0] access-interface wan0\n runtime pppox-interface uplink sw-if-index 6\n'
        self.assertFalse(restarted.prefixes.sync_pppoe_pd(snapshot(cli, lease)))
        detail[0] = up.replace('session-id 11', 'session-id 12').replace('local fe80::1', 'local fe80::3')
        self.assertTrue(restarted.prefixes.sync_pppoe_pd(snapshot(cli, lease)))
        self.assertEqual(len(commands), 6)
        commands[4:] = []
        restarted.prefixes.generation = 123
        self.assertTrue(restarted.prefixes.sync_pppoe_pd(snapshot(cli, '')))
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
        publisher = make(config, cli)
        with self.assertRaises(RuntimeError):
            publisher.prefixes.sync_pppoe_pd(snapshot(cli, ''))
        self.assertIsNone(publisher.prefixes.pppoe_pd_identity)
        failed[0] = False
        self.assertTrue(publisher.prefixes.sync_pppoe_pd(snapshot(cli, '')))

    def test_pppoe_pd_asks_for_the_saved_prefix(self):
        detail = ('[0] access-interface wan0\n runtime pppox-interface pppoe0 sw-if-index 6\n'
                  ' runtime session-state PPPOE_CLIENT_SESSION session-id 10\n'
                  ' runtime ipv6cp-link-local local fe80::1 peer fe80::2\n')
        lease = ('prefix: 2001:db8:0:10::/60, prefix group: wan-pd, preferred lifetime: 3600, '
                 'valid lifetime: 7200 (7000.5 remaining)')
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'sub' / 'pd-hint.json'
            config = dict(state_file='/run/pd-test/state.json', pppoe_pd=True, wan_interface='pppoe0',
                          prefix_group='wan-pd', pd_hint_file=str(path))
            commands = []
            def cli(command):
                if command == 'show pppoe client detail':
                    return detail
                commands.append(command)
                return ''
            publisher = make(config, cli)
            # Nothing saved yet: the first session asks without a hint.
            publisher.prefixes.sync_pppoe_pd(snapshot(cli, ''))
            self.assertEqual(commands[-1], 'dhcp6 pd client pppoe0 prefix group wan-pd')
            publisher.prefixes.remember_lease(snapshot(cli, lease))
            self.assertEqual(json.loads(path.read_text()), {'prefix': '2001:db8:0:10::/60'})
            mtime = path.stat().st_mtime_ns
            publisher.prefixes.remember_lease(snapshot(cli, lease))
            self.assertEqual(path.stat().st_mtime_ns, mtime)
            # A new daemon (system start) and a new VPP: asks for the saved prefix.
            commands.clear()
            restarted = make(config, cli)
            restarted.prefixes.restart(7)
            self.assertTrue(restarted.prefixes.sync_pppoe_pd(snapshot(cli, '')))
            self.assertEqual(commands, ['dhcp6 pd client pppoe0 disable',
                                        'dhcp6 pd client pppoe0 prefix group wan-pd hint 2001:db8:0:10::/60'])
            # A VPP without patch 0060 rejects the line: enable without the hint, and stop trying.
            commands.clear()
            def old_vpp(command):
                if command.endswith('hint 2001:db8:0:10::/60'):
                    commands.append(command)
                    return "dhcp6 pd client: unexpected input `hint 2001:db8:0:10::/60'"
                return cli(command)
            restarted.prefixes.cli = old_vpp
            restarted.prefixes.rebind('pppoe0', restarted.prefixes.hint)
            restarted.prefixes.rebind('pppoe0', restarted.prefixes.hint)
            self.assertEqual(commands, ['dhcp6 pd client pppoe0 disable',
                                        'dhcp6 pd client pppoe0 prefix group wan-pd hint 2001:db8:0:10::/60',
                                        'dhcp6 pd client pppoe0 prefix group wan-pd',
                                        'dhcp6 pd client pppoe0 disable',
                                        'dhcp6 pd client pppoe0 prefix group wan-pd'])
            restarted.prefixes.restart(8)
            self.assertTrue(restarted.prefixes.hint_supported)
            # The upstream renumbered: a new prefix is saved, the old is not asked for.
            restarted.prefixes.remember_lease(snapshot(cli, lease.replace(':10::', ':20::')))
            self.assertEqual(make(config, cli).prefixes.hint, '2001:db8:0:20::/60')

    def test_pppoe_pd_asks_for_the_saved_prefix_before_ipv6cp(self):
        # The startup file's client solicits without the hint until the rebind after
        # IPv6CP; while the session is down it is replaced by one that asks for it.
        down = '[0] access-interface wan0\n runtime pppox-interface pppoe0 sw-if-index 6\n'
        up = down + (' runtime session-state PPPOE_CLIENT_SESSION session-id 10\n'
                     ' runtime ipv6cp-link-local local fe80::1 peer fe80::2\n')
        hinted = ['dhcp6 pd client pppoe0 disable',
                  'dhcp6 pd client pppoe0 prefix group wan-pd hint 2001:db8:0:10::/60']
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'pd-hint.json'
            path.write_text(json.dumps({'prefix': '2001:db8:0:10::/60'}))
            config = dict(state_file='/run/pd-test/state.json', pppoe_pd=True, wan_interface='pppoe0',
                          prefix_group='wan-pd', pd_hint_file=str(path))
            detail, commands = [down], []
            def cli(command):
                if command == 'show pppoe client detail':
                    return detail[0]
                commands.append(command)
                return ''
            publisher = make(config, cli)
            publisher.prefixes.restart(7)
            with self.assertLogs(LOG, level='INFO'):
                self.assertFalse(publisher.prefixes.sync_pppoe_pd(snapshot(cli, '')))
            self.assertEqual(commands, hinted)
            # Once per VPP run.
            self.assertFalse(publisher.prefixes.sync_pppoe_pd(snapshot(cli, '')))
            self.assertEqual(len(commands), 2)
            # IPv6CP: the rebind for the session's link-local address, with the hint again.
            detail[0] = up
            self.assertTrue(publisher.prefixes.sync_pppoe_pd(snapshot(cli, '')))
            self.assertEqual(commands[2:], hinted)
            # A redial while VPP keeps its lease does not re-arm: the client is bound.
            lease = 'prefix: 2001:db8:0:10::/60, prefix group: wan-pd, preferred lifetime: 120'
            commands.clear()
            detail[0] = down
            publisher.prefixes.restart(8)
            self.assertFalse(publisher.prefixes.sync_pppoe_pd(snapshot(cli, lease)))
            self.assertEqual(commands, [])
            # No PPPoE client on that interface (yet): nothing to arm.
            detail[0] = '[0] access-interface wan0\n runtime pppox-interface pppoe1 sw-if-index 7\n'
            self.assertFalse(publisher.prefixes.sync_pppoe_pd(snapshot(cli, '')))
            self.assertEqual(commands, [])
            detail[0] = down
            self.assertFalse(publisher.prefixes.sync_pppoe_pd(snapshot(cli, '')))
            self.assertEqual(commands, hinted)

    def test_pd_hint_file_broken_or_unwritable(self):
        lease = ('prefix: 2001:db8:0:10::/60, prefix group: wan-pd, preferred lifetime: 3600, '
                 'valid lifetime: 7200 (7000.5 remaining)')
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'pd-hint.json'
            config = dict(state_file='/run/pd-test/state.json', wan_interface='pppoe0',
                          prefix_group='wan-pd', pd_hint_file=str(path))
            for text in ('', '{', '{"prefix": "192.0.2.0/24"}', '{"prefix": "::/0"}', '[]'):
                path.write_text(text)
                self.assertIsNone(make(config, Mock()).prefixes.hint, text)
            path.unlink()
            prefixes = make(config, Mock()).prefixes
            with patch.object(ipv6, 'write_atomic', side_effect=PermissionError('read-only')):
                with self.assertLogs(LOG, level='WARNING') as logs:
                    prefixes.remember_lease(snapshot(Mock(), lease))
                    prefixes.remember_lease(snapshot(Mock(), lease))
            self.assertEqual(len(logs.records), 1)
            self.assertEqual(prefixes.hint, '2001:db8:0:10::/60')
            # Without pd_hint_file nothing is saved or asked for.
            config.pop('pd_hint_file')
            plain = make(config, Mock())
            plain.prefixes.remember_lease(snapshot(Mock(), lease))
            self.assertIsNone(plain.prefixes.hint)
            for bad in ('relative.json', '/run/vpp-router-sync/pd-hint.json', 5):
                with self.assertRaises(ValueError):
                    configuration.validate({'ipv6': dict(config, enabled=False, pd_hint_file=bad)})

    def test_upstream_renumbering_rebinds_once(self):
        config = dict(state_file='/run/pd-test/state.json', wan_interface='wan0', prefix_group='wan-pd')
        wan = ['wan0 (up):\n L3 192.0.2.2/24\n']
        commands = []
        def cli(command):
            if command == 'show interface address':
                return wan[0]
            commands.append(command)
            return ''
        lease = 'prefix: 2a00:1:0:13::/64, prefix group: wan-pd, preferred lifetime: 120'
        publisher = make(config, cli)
        prefixes = publisher.prefixes
        # The first RA, a ULA and a second address in the same /64 are no renumbering.
        wan[0] += ' L3 fd00:1::2/64\n'
        self.assertFalse(prefixes.sync_wan_renumbering(snapshot(cli, lease)))
        wan[0] += ' L3 2a00:1::2/64\n'
        self.assertFalse(prefixes.sync_wan_renumbering(snapshot(cli, lease)))
        wan[0] += ' L3 2a00:1::3/64\n L3 fd00:2::2/64\n'
        self.assertFalse(prefixes.sync_wan_renumbering(snapshot(cli, lease)))
        self.assertEqual(commands, [])
        # No lease to replace: the client is soliciting anyway.
        wan[0] += ' L3 2a00:2::2/64\n'
        self.assertFalse(prefixes.sync_wan_renumbering(snapshot(cli, '')))
        wan[0] += ' L3 2a00:3::2/64\n'
        self.assertTrue(prefixes.sync_wan_renumbering(snapshot(cli, lease)))
        self.assertEqual(commands, ['dhcp6 pd client wan0 disable',
                                    'dhcp6 pd client wan0 prefix group wan-pd'])
        self.assertFalse(prefixes.sync_wan_renumbering(snapshot(cli, lease)))
        # The old prefix expiring is no change; a link down keeps what was seen.
        wan[0] = 'wan0 (dn):\n L3 2a00:3::2/64\n'
        self.assertFalse(prefixes.sync_wan_renumbering(snapshot(cli, lease)))
        wan[0] = 'wan0 (up):\n L3 2a00:3::2/64\n'
        self.assertFalse(prefixes.sync_wan_renumbering(snapshot(cli, lease)))
        self.assertEqual(len(commands), 2)
        # Kept across a synchroniser restart, forgotten across a VPP restart.
        saved = ipv6.Prefixes(publisher.prefixes.config, cli, {'wan_prefixes': ['2a00:3::/64']})
        wan[0] += ' L3 2a00:4::2/64\n'
        self.assertTrue(saved.sync_wan_renumbering(snapshot(cli, lease)))
        self.assertEqual(len(commands), 4)
        saved.restart(7)
        wan[0] += ' L3 2a00:5::2/64\n'
        self.assertFalse(saved.sync_wan_renumbering(snapshot(cli, lease)))
        # A failed rebind is tried again on the next pass.
        failing = ipv6.Prefixes(publisher.prefixes.config, Mock(side_effect=RuntimeError('VPP unavailable')),
                                {'wan_prefixes': ['2a00:3::/64']})
        with self.assertRaises(RuntimeError):
            failing.sync_wan_renumbering(snapshot(cli, lease))
        self.assertEqual(failing.wan_prefixes, {'2a00:3::/64'})

    def test_shutdown_interrupts_long_poll_interval(self):
        # Exercise real signals while main() waits between reconciliations.
        child = '''
import os, sys, threading
sys.path.insert(0, sys.argv[1])
from routersync import daemon
signum = int(sys.argv[3])
class Daemon:
    def __init__(self, config, cli):
        pass
    def sync(self):
        timer = threading.Timer(0.1, lambda: os.kill(os.getpid(), signum))
        timer.daemon = True
        timer.start()
daemon.Daemon = Daemon
daemon.main(['--config', sys.argv[2]])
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
                        [sys.executable, '-c', child, str(SYNC), str(config), str(int(signum))],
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
            with patch.object(daemon, 'Path', side_effect=path), patch.object(subprocess, 'run') as run:
                publisher=make(config,cli)
                publisher.sync(0); publisher.sync(6)
                self.assertEqual(publisher.pool.host_address,'2001:db8:1::2/128')
                self.assertEqual(run.call_args.args[0], ['ip','-6','addr','replace','2001:db8:1::2/128','dev','vpp-host','nodad'])
                active[0]=False; publisher.sync(7)
                self.assertIsNone(publisher.pool.host_address)
                self.assertEqual(run.call_args.args[0], ['ip','-6','addr','del','2001:db8:1::2/128','dev','vpp-host'])

    def test_ra_only_does_not_require_ipsec_tools(self):
        config = dict(state_file='/run/pd-test/state.json')
        config.update(lan_interface='loop0', wan_interface='wan0', prefix_group='wan-pd')
        with patch.object(vpnpool, 'shared_tool', side_effect=AssertionError('unexpected IPsec dependency')):
            publisher = make(config, lambda command: '')
        self.assertIsNone(publisher.pool.pools)

    def test_only_consumed_live_prefixes_and_deprecated_lifetimes(self):
        text = ('opaque_data: 4, prefix: 2001:db8:1::/64, prefix group: wan-pd, '
                'preferred lifetime: 100, valid lifetime: 200 (80.0 remaining)')
        addresses = 'loop200 (up):\n L3 2001:db8:1::1/64\nwan100 (up):\n L3 2001:db8:9::1/64\n'
        self.assertEqual(ipv6.consumed(text, addresses, 'loop200', 'wan-pd'), {'2001:db8:1::/64': (80, 0)})
        self.assertFalse(ipv6.consumed(text.replace('wan-pd', 'other'), addresses, 'loop200', 'wan-pd'))
        self.assertFalse(ipv6.consumed(text.replace('80.0', '0.0'), addresses, 'loop200', 'wan-pd'))
        self.assertFalse(ipv6.consumed(text, addresses, 'missing', 'wan-pd'))

    def test_host_route_already_gone_counts_as_deleted(self):
        # VPP restarted: the host interface came back without the saved route.
        def pool():
            return vpnpool.VpnPool({'ipsec_host_gateway': 'fd42::1', 'host_interface': 'vpp-host'}, None,
                                   {'ipsec_host_routes': {'2001:db8:2::100/120': ['fd42::1', 'vpp-host']}})
        def run(stderr):
            def execute(args, **kwargs):
                if args[3] == 'del':
                    raise subprocess.CalledProcessError(2, args, b'', stderr)
                return Mock(returncode=0)
            return execute
        gone = pool()
        with patch.object(subprocess, 'run', side_effect=run(b'RTNETLINK answers: No such process\n')):
            gone.sync_host_pool_routes(['2001:db8:1::100/120'])
        self.assertEqual(gone.host_pool_routes, {'2001:db8:1::100/120': ['fd42::1', 'vpp-host']})
        # The saved route named a host interface that no longer exists.
        moved = pool()
        with patch.object(subprocess, 'run', side_effect=run(b'Cannot find device "vpp-host"\n')):
            moved.sync_host_pool_routes(['2001:db8:1::100/120'])
        self.assertNotIn('2001:db8:2::100/120', moved.host_pool_routes)
        failed = pool()
        with patch.object(subprocess, 'run', side_effect=run(b'RTNETLINK answers: Operation not permitted\n')):
            with self.assertRaises(subprocess.CalledProcessError):
                failed.sync_host_pool_routes(['2001:db8:1::100/120'])
        self.assertIn('2001:db8:2::100/120', failed.host_pool_routes)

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
            with patch.object(daemon, 'Path', side_effect=path), patch.object(subprocess, 'run') as execute:
                publisher = make(config, cli)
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
                restarted = make(config, cli)
                self.assertEqual(restarted.sync(8)['pool_prefix'], '2001:db8:1::/64')
                self.assertEqual([c.args[0] for c in execute.call_args_list].count(host_route), 2)
                self.assertEqual(pool.stat().st_mtime_ns, stamp)
                snapshot['gateway'] = 'fe80::2'
                restarted.sync(8.5)
                self.assertIn('ip route add 2001:db8:1::100/120 via fe80::2 wan100', commands)
                self.assertIn('ip route del 2001:db8:1::100/120 via fe80::1 wan100', commands)
                self.assertEqual(pool.stat().st_mtime_ns, stamp)
                snapshot['fail'] = True
                with self.assertLogs(LOG, level='WARNING'):
                    restarted.sync(9)
                self.assertIsInstance(restarted.failures[0], RuntimeError)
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
        path = patch.object(daemon, 'Path', side_effect=lambda value: self.root/'state.json'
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

    def test_wan_retry_uses_shared_snapshot_without_blocking_prefix_publication(self):
        queries = []
        def cli(command):
            queries.append(command)
            return self.cli(command)
        publisher = make(self.config, cli)
        publisher.wan = Mock(state={})
        publisher.wan.sync.side_effect = RuntimeError('temporary WAN failure')
        with self.assertLogs(LOG, level='WARNING'):
            publisher.sync(0)
            status = publisher.sync(6)
        self.assertEqual(status['pool_prefix'], '2001:db8:1::/64')
        self.assertEqual(status['wan']['follow']['status'], 'retrying')
        self.assertEqual(queries.count('show interface address'), 2)
        self.assertEqual(publisher.wan.sync.call_count, 2)
        self.assertEqual(publisher.wan.sync.call_args.args[0].addresses, self.cli('show interface address'))

    def old(self):
        return [c for c in self.commands if '2001:db8:1::/64' in c]

    def published(self):
        publisher = make(self.config, self.cli)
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
        self.assertEqual(publisher.prefixes.managed['2001:db8:1::/64']['until'], 125)
        publisher.sync(20)
        self.assertEqual(len(self.old()), 1)
        publisher.sync(40)
        self.assertEqual(self.old()[-1], 'ip6 nd loop0 prefix 2001:db8:1::/64 95 0')
        publisher.sync(124)
        self.assertNotIn('ip6 nd loop0 no prefix 2001:db8:1::/64', self.commands)
        publisher.sync(125)
        self.assertEqual(self.old()[-1], 'ip6 nd loop0 no prefix 2001:db8:1::/64')
        self.assertNotIn('2001:db8:1::/64', publisher.prefixes.managed)

    def test_at_least_deprecate_seconds_and_never_valid_zero(self):
        self.config.update(deprecate_seconds=1000, deprecate_refresh_seconds=300)
        publisher = self.published()
        self.network = None
        publisher.sync(10)
        self.assertEqual(publisher.prefixes.managed['2001:db8:1::/64']['until'], 1010)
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
        self.assertEqual(publisher.prefixes.managed['2001:db8:1::/64']['until'], 30)

    def test_only_the_latest_old_prefixes_are_announced(self):
        # Clients hold 16 prefixes: many redials in a day must not crowd out the new one.
        self.config.update(deprecate_seconds=10000, deprecate_max_seconds=10000)
        publisher = self.published()
        for number in range(2, 9):
            self.network = f'2001:db8:{number:x}::'
            publisher.sync(number * 10)
            publisher.sync(number * 10 + 6)
        self.assertEqual({p for p, state in publisher.prefixes.managed.items() if state['phase'] == 'withdrawing'},
                         {f'2001:db8:{number}::/64' for number in (4, 5, 6, 7)})
        self.assertEqual(publisher.prefixes.managed['2001:db8:8::/64']['phase'], 'active')
        removed = [c.split()[-1] for c in self.commands if ' no prefix ' in c]
        self.assertEqual(removed, [f'2001:db8:{number}::/64' for number in (1, 2, 3)])

    def test_vpp_restart_announces_it_again_and_keeps_the_end(self):
        publisher = self.published()
        self.network = '2001:db8:2::'
        publisher.sync(10)
        replacement = self.root / 'replacement.sock'
        replacement.touch()
        replacement.replace(self.socket)
        publisher.sync(12)
        self.assertEqual(self.old()[-1], 'ip6 nd loop0 prefix 2001:db8:1::/64 123 0')
        self.assertEqual(publisher.prefixes.managed['2001:db8:1::/64']['until'], 125)
        self.assertEqual(publisher.prefixes.managed['2001:db8:1::/64']['phase'], 'withdrawing')

    def test_pd_sync_restart_continues(self):
        publisher = self.published()
        self.network = None
        publisher.sync(10)
        restarted = make(self.config, self.cli)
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
        restarted = make(self.config, self.cli)
        restarted.sync(10)
        self.assertEqual(self.old(), ['ip6 nd loop0 prefix 2001:db8:1::/64 125 0'])
        self.assertEqual(restarted.prefixes.managed['2001:db8:1::/64']['until'], 125)

    def test_withdrawal_from_an_older_version_gets_an_end(self):
        (self.root/'state.json').write_text(json.dumps({'managed': {'2001:db8:9::/64': {'phase': 'withdrawing', 'since': 3}},
                                                          'vpp_generation': self.socket.stat().st_ino}))
        publisher = make(self.config, self.cli)
        publisher.sync(10)
        self.assertIn('ip6 nd loop0 prefix 2001:db8:9::/64 110 0', self.commands)
        self.assertEqual(publisher.prefixes.managed['2001:db8:9::/64']['until'], 110)


if __name__ == '__main__':
    unittest.main()
