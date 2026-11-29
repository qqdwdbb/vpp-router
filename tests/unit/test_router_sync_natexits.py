import json
from pathlib import Path
import re
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).parents[2] / 'deploy/sync'))
from routersync import natexits, snapshot as s  # noqa: E402


class FakeVPP:
    """Enough NAT44-EI, nat-ei-context and interface state for the reconciler."""

    def __init__(self, ei=True, workers=1):
        self.ei, self.workers = ei, workers
        self.interfaces = {}       # name: [ipv4 addresses]
        self.outside = []          # output-feature exits, in order
        self.registered = []       # add interface address
        self.static = {}           # address: table or None
        self.tables = {0}
        self.contexts = {}         # exit: loop
        self.receive = set()
        self.commands = []

    def pool(self):
        result = dict(self.static)
        for name in self.registered:
            for a in self.interfaces.get(name, []):
                result.setdefault(a, None)
        return result

    def cli(self, command):
        if command.startswith('show nat44 ei') and not self.ei:
            raise RuntimeError('unknown input')
        if command == 'show threads':
            return 'ID     Name                Type        LWP     Sched Policy (Priority)  lcore  Core   Socket State\n' \
                '0      vpp_main                        3648    other (0)                0      0      0\n' + ''.join(
                    f'{i + 1}      vpp_wk_{i}            workers     365{i}    other (0)                1      1      0\n'
                    for i in range(self.workers))
        if command == 'show interface address':
            return ''.join(f'{n} (up):\n' + ''.join(f'  L3 {a}/24\n' for a in v) for n, v in self.interfaces.items())
        if command == 'show nat44 ei interfaces':
            return 'NAT44 interfaces:\n' + ''.join(f' {n} output-feature in out\n' for n in self.outside)
        if command == 'show nat44 ei interface address':
            return 'NAT44 pool address interfaces:\n' + ''.join(f' {n}\n' for n in self.registered)
        if command == 'show nat44 ei addresses':
            return 'NAT44 pool addresses:\n' + ''.join(
                f'{a}\n  ' + ('tenant VRF independent' if t is None else f'tenant VRF: {t}') + '\n  0 busy udp ports\n'
                for a, t in self.pool().items())
        if command == 'show ip table':
            return ''.join(f'[{i}] table_id:{t} ipv4-VRF:{t}\n' for i, t in enumerate(sorted(self.tables)))
        if command.startswith('show interface features '):
            name = command.split()[-1]
            enter = '  nat-ei-context-enter\n' if name in self.contexts else ''
            return f'Feature paths configured on {name}...\n\nip4-output:\n{enter}  nat44-ei-in2out-output\n\nip4-multicast:\n  none configured\n'
        self.commands.append(command)
        f = command.split()
        if command.startswith('nat44 ei add interface address '):
            self.registered.remove(f[5])
        elif command.startswith('nat44 ei add address '):
            a, t = f[4], int(f[6])
            if f[-1] == 'del':
                if self.static.get(a, -1) != t:
                    raise RuntimeError('NAT address not exist')
                del self.static[a]
            else:
                if a in self.pool():
                    raise RuntimeError('NAT address already in use')
                self.static[a] = t
        elif command.startswith('ip table add '):
            self.tables.add(int(f[3]))
        elif command.startswith('ip table del '):
            self.tables.discard(int(f[3]))
        elif command.startswith('create loopback interface instance '):
            name = 'loop' + f[4]
            if name in self.interfaces:
                raise RuntimeError('vnet_create_loopback_interface failed')
            self.interfaces[name] = []
        elif command.startswith('delete loopback interface intfc '):
            del self.interfaces[f[4]]
        elif command.startswith('nat44 ei context '):
            if f[-1] == 'del':
                del self.contexts[f[3]]
            else:
                assert f[3] not in self.contexts, 'context enabled twice'
                self.contexts[f[3]] = f[4]
        elif command.startswith('nat44 ei pool receive '):
            assert f[4] in self.static and f[5] in self.outside
            self.receive.add((f[4], f[5]))
        return ''


def snapshot(vpp, generation=1):
    return s.Snapshot(vpp.cli, generation)


class NatExitsTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.conf = Path(directory.name)
        self.clock = [0.0]
        self.vpp = vpp = FakeVPP()
        # An installer's PPPoE WAN, and an Ethernet exit the panel added beside it.
        vpp.interfaces = {'pppoe0': ['198.51.100.7'], 'wan0': ['192.0.2.2'], 'loop0': ['10.0.0.1']}
        vpp.outside = ['pppoe0', 'wan0']
        vpp.registered = ['pppoe0', 'wan0']

    def reconciler(self, **config):
        return natexits.NatExits(dict(config_dir=str(self.conf), **config), self.vpp.cli, clock=lambda: self.clock[0])

    def test_each_exit_gets_its_own_pool_and_follows_its_address(self):
        vpp, r = self.vpp, self.reconciler()
        state = r.sync(snapshot(vpp))
        self.assertEqual(state['exits'], {'pppoe0': {'table': 100, 'address': '198.51.100.7'},
                                          'wan0': {'table': 101, 'address': '192.0.2.2'}})
        # No address is left that the inside address would choose from.
        self.assertEqual(vpp.pool(), {'198.51.100.7': 100, '192.0.2.2': 101})
        self.assertEqual(vpp.contexts, {'pppoe0': 'loop100', 'wan0': 'loop101'})
        self.assertEqual(vpp.receive, {('198.51.100.7', 'pppoe0'), ('192.0.2.2', 'wan0')})
        self.assertIn('ip route add 0.0.0.0/0 table 100 via ip4-lookup-in-table 0', vpp.commands)
        # Settled: nothing more, not even within the full check.
        count = len(vpp.commands)
        for _ in range(3):
            r.sync(snapshot(vpp))
        self.clock[0] = 31
        r.sync(snapshot(vpp))
        self.assertEqual(len(vpp.commands), count)
        # A redial with a new address moves only the pool address.
        vpp.interfaces['pppoe0'] = ['198.51.100.9']
        vpp.commands.clear()
        r.sync(snapshot(vpp))
        self.assertEqual(vpp.commands, ['nat44 ei add address 198.51.100.7 tenant-vrf 100 del',
                                        'nat44 ei add address 198.51.100.9 tenant-vrf 100',
                                        'nat44 ei pool receive 198.51.100.9 pppoe0'])
        # Down without an address: the table's pool is empty until it is back.
        vpp.interfaces['pppoe0'] = []
        r.sync(snapshot(vpp))
        self.assertEqual(vpp.pool(), {'192.0.2.2': 101})
        self.assertIsNone(r.state['exits']['pppoe0']['address'])

    def test_a_vpp_restart_and_a_restart_of_ours(self):
        vpp, r = self.vpp, self.reconciler()
        r.sync(snapshot(vpp))
        saved = r.saved()
        # We restart, VPP keeps running: the same tables, the context not enabled twice.
        again = natexits.NatExits(dict(config_dir=str(self.conf)), vpp.cli, saved, clock=lambda: 0)
        vpp.commands.clear()
        again.sync(snapshot(vpp))
        self.assertEqual(vpp.commands, [])
        # VPP restarts: everything is built again, from the registrations its startup file made.
        fresh = FakeVPP()
        fresh.interfaces = {'pppoe0': ['198.51.100.7'], 'wan0': ['192.0.2.2'], 'loop100': []}  # someone's loop100 now
        fresh.outside, fresh.registered, fresh.tables = ['pppoe0', 'wan0'], ['pppoe0', 'wan0'], {0, 100}
        again.cli = fresh.cli
        state = again.sync(snapshot(fresh, generation=2))
        self.assertEqual({n: v['table'] for n, v in state['exits'].items()}, {'pppoe0': 101, 'wan0': 102})
        self.assertEqual(fresh.pool(), {'198.51.100.7': 101, '192.0.2.2': 102})

    def test_single_exit_foreign_contexts_wireguard_and_ed_are_left_alone(self):
        vpp = self.vpp
        vpp.outside, vpp.registered = ['wan0'], ['wan0']
        r = self.reconciler()
        self.assertEqual(r.sync(snapshot(vpp))['status'], 'single')
        self.assertEqual(vpp.commands, [])
        # A hand-written context (the RK3588 board's loop10) and a vpp-wireguard exit.
        vpp.interfaces.update(loop10=['172.16.20.3'], wg1=['10.62.30.2'])
        vpp.outside += ['loop10', 'wg1']
        vpp.static.update({'172.16.20.3': 102, '10.62.30.2': 101})
        vpp.contexts['loop10'] = 'loop102'
        (self.conf / 'wireguard').mkdir()
        (self.conf / 'wireguard/wireguard.json').write_text(json.dumps({'configs': [{'instance': 1, 'after_up': [
            'set interface nat44 ei out wg1 output-feature', 'nat44 ei context wg1 loop101']}]}))
        self.clock[0] = 100
        state = r.sync(snapshot(vpp))
        self.assertEqual((state['status'], state['unmanaged']), ('single', ['loop10', 'wg1']))
        self.assertEqual(vpp.commands, [])
        # A second plain exit: both plain ones get pools; the others keep theirs.
        vpp.outside.append('pppoe0')
        vpp.registered.append('pppoe0')
        state = r.sync(snapshot(vpp))
        self.assertEqual(sorted(state['exits']), ['pppoe0', 'wan0'])
        self.assertEqual(vpp.contexts['loop10'], 'loop102')
        self.assertEqual(vpp.static['10.62.30.2'], 101)
        # Without worker threads the context drops what it translates: left alone.
        none = FakeVPP(workers=0)
        none.interfaces, none.outside, none.registered = dict(vpp.interfaces), ['pppoe0', 'wan0'], ['pppoe0', 'wan0']
        self.assertEqual(natexits.NatExits({}, none.cli).sync(snapshot(none)), {'status': 'needs-workers'})
        self.assertEqual(none.commands, [])
        # NAT44-ED: nothing to do.
        ed = FakeVPP(ei=False)
        self.assertEqual(natexits.NatExits({}, ed.cli).sync(snapshot(ed)), {'status': 'not-ei'})

    def test_an_exit_that_goes_takes_its_pool_loopback_and_table(self):
        vpp, r = self.vpp, self.reconciler(exclude=['loop0'])
        r.sync(snapshot(vpp))
        vpp.outside.remove('wan0')
        vpp.commands.clear()
        state = r.sync(snapshot(vpp))
        self.assertEqual(vpp.commands, ['nat44 ei context wan0 loop101 del', 'nat44 ei add address 192.0.2.2 tenant-vrf 101 del',
                                        'ip route del 0.0.0.0/0 table 101 via ip4-lookup-in-table 0',
                                        'delete loopback interface intfc loop101', 'ip table del 101'])
        # The one left keeps its pool: it works alone, and redoing it would only churn.
        self.assertEqual(list(state['exits']), ['pppoe0'])
        self.assertNotIn('loop101', vpp.interfaces)


class DaemonTests(unittest.TestCase):
    def test_status_and_a_restart_of_the_daemon(self):
        from routersync import daemon
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'cli.sock').touch()
            vpp = FakeVPP()
            vpp.interfaces = {'pppoe0': ['198.51.100.7'], 'wan0': ['192.0.2.2']}
            vpp.outside, vpp.registered = ['pppoe0', 'wan0'], ['pppoe0', 'wan0']
            config = {'vpp_socket': str(root / 'cli.sock'), 'state_file': '/run/test-sync/state.json',
                      'nat_exits': {'config_dir': str(root)}}
            d = daemon.Daemon(config, vpp.cli)
            d.state_path = root / 'state.json'
            status = d.sync(0)
            self.assertEqual(status['nat_exits']['status'], 'ready')
            self.assertEqual(status['nat_exits']['exits']['wan0']['table'], 101)
            # The daemon restarts with VPP running: it finds its tables in the saved state.
            saved = json.loads((root / 'state.json').read_text())
            again = natexits.NatExits(config['nat_exits'], vpp.cli, saved['nat_exits'])
            vpp.commands.clear()
            again.sync(s.Snapshot(vpp.cli, (root / 'cli.sock').stat().st_ino))
            self.assertEqual(vpp.commands, [])


class ParseTests(unittest.TestCase):
    def test_cli_formats(self):
        self.assertEqual(natexits.exits('NAT44 interfaces:\n loop3 in\n loop1 output-feature in out\n wan0.100 output-feature in out\n'),
                         ['loop1', 'wan0.100'])
        self.assertEqual(natexits.pool('NAT44 pool addresses:\n10.9.1.2\n  tenant VRF independent\n  0 busy udp ports\n'
                                       '10.9.2.2\n  tenant VRF: 100\n'), {'10.9.1.2': None, '10.9.2.2': 100})
        self.assertEqual(natexits.registered('NAT44 pool address interfaces:\n loop1\n loop2\n'), ['loop1', 'loop2'])
        self.assertEqual(natexits.tables('[0] table_id:0 ipv4-VRF:0\n[1] table_id:100 ipv4-VRF:100\n'), {0, 100})
        self.assertEqual(natexits.workers('ID Name Type\n0      vpp_main                        3648 other\n'
                                          '1      vpp_wk_0            workers     3658 other\n'), 1)
        self.assertTrue(natexits.has_context('ip4-output:\n  nat-ei-context-enter\n  nat44-ei-in2out-output\n\nip4-multicast:\n'))
        self.assertFalse(natexits.has_context('ip4-output:\n  nat44-ei-in2out-output\n  nat-ei-context-exit\n\nip4-multicast:\n'))


if __name__ == '__main__':
    unittest.main()
