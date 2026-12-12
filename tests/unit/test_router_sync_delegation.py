import ipaddress
import json
from pathlib import Path
import struct
import sys
import tempfile
import unittest
from unittest.mock import patch

SYNC = Path(__file__).parents[2] / 'deploy/sync'
sys.path.insert(0, str(SYNC))
from routersync import config as configuration, daemon, delegation as d  # noqa: E402
from routersync.snapshot import Snapshot  # noqa: E402

SERVER = d.duid_ll('02:00:00:00:00:02')
CLIENT = bytes.fromhex('000300010200000000aa')
OTHER = bytes.fromhex('000300010200000000bb')
CLIENT_LL = 'fe80::76:70ff:fe70:2aa'
LAN = 'loop0 (up):\n  L3 192.0.2.1/24\n  L3 2001:db8:0:10::1/64\n'


def lease(prefix='2001:db8:0:10::/60', preferred=172800, valid=259200, remaining=259000.0):
    return (f'opaque_data: 6, prefix: {prefix}, prefix group: wan-pd, preferred lifetime: {preferred}, '
            f'valid lifetime: {valid} ({remaining} remaining)\n')


def message(kind, *opts, xid=b'\x01\x02\x03'):
    return bytes([kind]) + xid + b''.join(opts)


def ia_pd(iaid=1):
    return d.option(d.OPT_IA_PD, struct.pack('!III', iaid, 0, 0))


def client_id(duid=CLIENT):
    return d.option(d.OPT_CLIENTID, duid)


def server_id(duid=SERVER):
    return d.option(d.OPT_SERVERID, duid)


def parse(reply):
    """(type, {code: [values]}, [(iaid, t1, t2, prefixes, status)])."""
    found = {}
    for code, value in d.options(reply[4:]):
        found.setdefault(code, []).append(value)
    ias = []
    for value in found.get(d.OPT_IA_PD, []):
        iaid, t1, t2 = struct.unpack_from('!III', value)
        prefixes, code = [], None
        for sub, body in d.options(value[12:]):
            if sub == d.OPT_IAPREFIX:
                preferred, valid, length = struct.unpack_from('!IIB', body)
                prefixes.append((str(ipaddress.ip_network((ipaddress.ip_address(body[9:25]), length))), preferred, valid))
            elif sub == d.OPT_STATUS:
                code = struct.unpack_from('!H', body)[0]
        ias.append((iaid, t1, t2, prefixes, code))
    return reply[0], found, ias


class Fake:
    def __init__(self, prefixes=None, addresses=LAN):
        self.prefixes = lease() if prefixes is None else prefixes
        self.addresses = addresses
        self.commands = []

    def __call__(self, command):
        if command == 'show ip6 prefixes':
            return self.prefixes
        if command == 'show interface address':
            return self.addresses
        self.commands.append(command)
        return ''

    def snapshot(self):
        return Snapshot(self, 1)


class DelegationTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.lease_file = Path(self.directory.name) / 'delegations.json'
        self.vpp = Fake()
        self.server = self.make()

    def tearDown(self):
        self.directory.cleanup()

    def make(self, saved=None, **pd):
        ipv6 = {'prefix_group': 'wan-pd', 'lan_interface': 'loop0',
                'downstream_pd': dict({'enabled': True, 'lease_file': str(self.lease_file)}, **pd)}
        server = d.Delegation(ipv6, self.vpp, saved, server_duid=SERVER)
        server.ensure_server = lambda: None
        return server

    def sync(self, now=0, server=None):
        return (server or self.server).sync(self.vpp.snapshot(), now)

    def test_solicit_advertises_the_first_free_subnet_without_committing(self):
        self.sync()
        kind, found, ias = parse(self.server.handle(message(d.SOLICIT, client_id(), ia_pd()), CLIENT_LL, 0))
        self.assertEqual(kind, d.ADVERTISE)
        self.assertEqual(found[d.OPT_SERVERID], [SERVER])
        self.assertEqual(found[d.OPT_CLIENTID], [CLIENT])
        # Subnet 0 holds the LAN address; lifetimes are capped at lease_seconds.
        self.assertEqual(ias, [(1, 1800, 2880, [('2001:db8:0:11::/64', 3600, 3600)], None)])
        self.assertEqual(self.server.bindings, {})
        self.assertEqual(self.sync()['routes'], {})

    def test_request_commits_and_the_reconciler_routes_via_the_client(self):
        self.sync()
        reply = self.server.handle(message(d.REQUEST, client_id(), server_id(), ia_pd()), CLIENT_LL, 0)
        self.assertEqual(reply[1:4], b'\x01\x02\x03')
        self.assertEqual(parse(reply)[0], d.REPLY)
        status = self.sync(1)
        self.assertEqual(self.vpp.commands, [f'ip route add 2001:db8:0:11::/64 via {CLIENT_LL} loop0'])
        self.assertEqual(status['routes'], {'2001:db8:0:11::/64': CLIENT_LL})
        self.assertEqual(status['parent'], '2001:db8:0:10::/60')
        self.sync(2)
        self.assertEqual(len(self.vpp.commands), 1, 'nothing to do when nothing changed')
        self.assertEqual(json.loads(self.lease_file.read_text()), {'indexes': {CLIENT.hex() + '/1': 1}})

    def test_rapid_commit_solicit_gets_a_reply(self):
        self.sync()
        kind, found, ias = parse(self.server.handle(
            message(d.SOLICIT, client_id(), d.option(d.OPT_RAPID_COMMIT, b''), ia_pd()), CLIENT_LL, 0))
        self.assertEqual(kind, d.REPLY)
        self.assertIn(d.OPT_RAPID_COMMIT, found)
        self.assertIn(CLIENT.hex() + '/1', self.server.bindings)

    def test_messages_that_are_not_ours_are_ignored(self):
        self.sync()
        cases = [
            message(d.REQUEST, client_id(), server_id(OTHER), ia_pd()),   # another server's
            message(d.REQUEST, client_id(), ia_pd()),                     # no server ID
            message(d.SOLICIT, client_id(), server_id(), ia_pd()),        # Solicit with server ID
            message(d.SOLICIT, ia_pd()),                                  # no client ID
            message(d.SOLICIT, client_id()),                              # no IA_PD: dnsmasq's
            message(12, client_id(), ia_pd()),                            # Relay-Forward
            message(11, client_id(), ia_pd()),                            # Information-Request
            message(d.SOLICIT, client_id()) + b'\x00\x19\x00',            # truncated option
            b'\x01\x02',
        ]
        for data in cases:
            self.assertIsNone(self.server.handle(data, CLIENT_LL, 0), data)

    def test_clients_get_distinct_subnets_and_keep_them(self):
        self.sync()
        first = parse(self.server.handle(message(d.REQUEST, client_id(), server_id(), ia_pd()), CLIENT_LL, 0))[2]
        second = parse(self.server.handle(message(d.REQUEST, client_id(OTHER), server_id(), ia_pd()), 'fe80::2', 0))[2]
        self.assertEqual(first[0][3][0][0], '2001:db8:0:11::/64')
        self.assertEqual(second[0][3][0][0], '2001:db8:0:12::/64')
        self.sync(1)
        # The first client goes away; after a restart it still gets its old subnet.
        self.sync(4000)
        self.assertNotIn(CLIENT.hex() + '/1', self.server.bindings)
        again = self.make(saved={'delegation': self.sync(4001)})
        again.sync(self.vpp.snapshot(), 4002)
        self.assertEqual(parse(again.handle(message(d.REQUEST, client_id(), server_id(), ia_pd()),
                                            CLIENT_LL, 4003))[2][0][3][0][0], '2001:db8:0:11::/64')

    def test_upstream_change_moves_clients_on_renew(self):
        self.sync()
        self.server.handle(message(d.REQUEST, client_id(), server_id(), ia_pd()), CLIENT_LL, 0)
        self.sync(1)
        self.vpp.prefixes = lease('2001:db8:0:20::/60')
        self.vpp.addresses = 'loop0 (up):\n  L3 2001:db8:0:20::1/64\n'
        status = self.sync(10)
        self.assertEqual(self.vpp.commands[-1], f'ip route del 2001:db8:0:11::/64 via {CLIENT_LL} loop0')
        self.assertEqual(status['routes'], {})
        ias = parse(self.server.handle(message(d.RENEW, client_id(), server_id(), ia_pd()), CLIENT_LL, 11))[2]
        self.assertEqual(ias[0][3], [('2001:db8:0:11::/64', 0, 0), ('2001:db8:0:21::/64', 3600, 3600)])
        self.sync(12)
        self.assertEqual(self.vpp.commands[-1], f'ip route add 2001:db8:0:21::/64 via {CLIENT_LL} loop0')

    def test_release_and_expiry_withdraw_the_route(self):
        self.sync()
        self.server.handle(message(d.REQUEST, client_id(), server_id(), ia_pd(1), ia_pd(2)), CLIENT_LL, 0)
        self.assertEqual(sorted(self.sync(1)['routes']), ['2001:db8:0:11::/64', '2001:db8:0:12::/64'])
        kind, found, _ = parse(self.server.handle(message(d.RELEASE, client_id(), server_id(), ia_pd(1)), CLIENT_LL, 2))
        self.assertEqual((kind, found[d.OPT_STATUS]), (d.REPLY, [b'\x00\x00']))
        self.assertEqual(list(self.sync(3)['routes']), ['2001:db8:0:12::/64'])
        self.assertEqual(self.sync(3601)['routes'], {})
        self.assertEqual(self.vpp.commands[-1], f'ip route del 2001:db8:0:12::/64 via {CLIENT_LL} loop0')

    def test_vpp_restart_routes_again(self):
        self.sync()
        self.server.handle(message(d.REQUEST, client_id(), server_id(), ia_pd()), CLIENT_LL, 0)
        self.sync(1)
        self.server.restart()
        self.sync(2)
        self.assertEqual(self.vpp.commands.count(f'ip route add 2001:db8:0:11::/64 via {CLIENT_LL} loop0'), 2)

    def test_routed_prefixes_are_published_when_they_change(self):
        path = self.server.publish_path = self.lease_file.with_name('delegated.json')
        def published():
            return json.loads(path.read_text())['prefixes']
        self.sync()
        self.assertEqual(published(), [])
        self.server.handle(message(d.REQUEST, client_id(), server_id(), ia_pd()), CLIENT_LL, 0)
        self.sync(1)
        self.assertEqual(published(), [{'prefix': '2001:db8:0:11::/64', 'interface': 'loop0'}])
        path.unlink()
        self.sync(2)
        self.assertFalse(path.exists(), 'written only when it changes')
        self.sync(4000)
        self.assertEqual(published(), [])

    def test_lifetimes_never_outlast_the_upstream_lease(self):
        self.vpp.prefixes = lease(preferred=600, valid=900, remaining=800.0)
        self.sync()
        ias = parse(self.server.handle(message(d.REQUEST, client_id(), server_id(), ia_pd()), CLIENT_LL, 0))[2]
        self.assertEqual(ias[0][3], [('2001:db8:0:11::/64', 500, 800)])

    def test_no_prefix_available_without_a_lease_or_room(self):
        self.vpp.prefixes = ''
        self.sync()
        ias = parse(self.server.handle(message(d.SOLICIT, client_id(), ia_pd()), CLIENT_LL, 0))[2]
        self.assertEqual(ias, [(1, 0, 0, [], d.NO_PREFIX_AVAIL)])
        self.vpp.prefixes = lease('2001:db8:0:10::/64')
        with self.assertLogs(d.LOG, level='WARNING'):
            self.sync(1)
        ias = parse(self.server.handle(message(d.REQUEST, client_id(), server_id(), ia_pd()), CLIENT_LL, 2))[2]
        self.assertEqual(ias[0][4], d.NO_PREFIX_AVAIL)
        # A /62 has subnets 1 to 3; the fourth client gets none.
        self.vpp.prefixes = lease('2001:db8:0:10::/62')
        self.sync(3)
        codes = [parse(self.server.handle(message(d.REQUEST, client_id(bytes([0, 3, 0, 1, 0, 0, 0, 0, 0, n])),
                                                  server_id(), ia_pd()), 'fe80::%d' % n, 4))[2][0][4]
                 for n in range(1, 5)]
        self.assertEqual(codes, [None, None, None, d.NO_PREFIX_AVAIL])

    def test_ia_na_beside_ia_pd_gets_no_addresses(self):
        self.sync()
        _, found, _ = parse(self.server.handle(message(d.SOLICIT, client_id(), ia_pd(),
                                                       d.option(d.OPT_IA_NA, struct.pack('!III', 7, 0, 0))), CLIENT_LL, 0))
        value = found[d.OPT_IA_NA][0]
        self.assertEqual(struct.unpack_from('!I', value)[0], 7)
        self.assertEqual(d.options(value[12:]), [(d.OPT_STATUS, struct.pack('!H', d.NO_ADDRS_AVAIL))])


class DaemonTests(unittest.TestCase):
    def test_daemon_runs_the_server_only_when_enabled(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            sock = root / 'cli.sock'
            sock.touch()
            vpp = Fake()
            config = {'vpp_socket': str(sock), 'state_file': '/run/pd-test/state.json',
                      'ipv6': {'enabled': True, 'wan_interface': 'wan0', 'lan_interface': 'loop0',
                               'prefix_group': 'wan-pd', 'ra_max_interval_seconds': 10, 'withdraw_seconds': 12,
                               'downstream_pd': {'enabled': True, 'lease_file': str(root / 'leases.json')}}}
            configuration.validate(config)
            with patch.object(d.Delegation, 'ensure_server'):
                server = daemon.Daemon(config, vpp)
                server.state_path = root / 'state.json'
                self.assertEqual(server.delegation.publish_path, Path('/run/pd-test/delegated.json'))
                server.delegation.publish_path = root / 'delegated.json'
                server.delegation.server_duid = SERVER
                status = server.sync(0)
            self.assertEqual(status['delegation']['parent'], '2001:db8:0:10::/60')
            config['ipv6']['downstream_pd']['enabled'] = False
            self.assertIsNone(daemon.Daemon(config, vpp).delegation)

    def test_config_validation(self):
        base = {'ipv6': {'enabled': True, 'ra_max_interval_seconds': 10, 'withdraw_seconds': 12}}
        for bad in ({'enabled': True, 'prefix_length': 65}, {'first_subnet': -1}, {'lease_seconds': 10},
                    {'interface': 'a b'}):
            config = json.loads(json.dumps(base))
            config['ipv6']['downstream_pd'] = bad
            with self.assertRaises(ValueError, msg=bad):
                configuration.validate(config)
        with self.assertRaises(ValueError):
            configuration.validate({'ipv6': {'enabled': False, 'downstream_pd': {'enabled': True}}})


if __name__ == '__main__':
    unittest.main()
