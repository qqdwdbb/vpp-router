import sys
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).parents[2] / 'deploy/sync'))
from routersync import migrate as m  # noqa: E402


class WANMigrationTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.conf = self.root / 'vpp'
        (self.conf / 'wireguard').mkdir(parents=True)

    def put(self, name, value):
        path = self.conf / name
        path.write_text(json.dumps(value))
        path.chmod(0o600)
        return path

    def test_bidirectional_switch_preserves_peers_ports_and_other_uplinks(self):
        for old, new, mode in [('pppoe0', 'wan0.100', 'dhcp'), ('wan0.100', 'pppoe0', 'pppoe')]:
            with self.subTest(mode=mode):
                (self.conf / 'router.env').write_text(f'WAN_INTERFACE={old}\n')
                custom = self.conf / 'local.vpp'
                custom.write_text(f'ip punt redirect rx {old} via 172.31.253.2 tap2082\n'
                                  f'nat44 ei add identity mapping external {old} udp 500\n'
                                  'ip route add 10.0.0.0/8 via 10.1.1.2 wg0\n')
                before = custom.read_text()
                (self.conf / 'router.vpp').write_text(f'exec {custom}\n')
                fw = self.put('firewall.json', {'wan_interfaces': [old, 'backup0'],
                    'forwards': [{'interface': old, 'internal_ip': '192.0.2.10', 'external_port': 443},
                                 {'interface': 'backup0', 'external_port': 22}],
                    'ports': [{'interface': old, 'port': 51820}], 'lan_deny': [{'interface': 'loop0'}]})
                wg = self.put('wireguard/wireguard.json', {'configs': [
                    {'source': '203.0.113.10', 'private_key': 'kept', 'enabled': True,
                     'peers': [{'public_key': 'peer', 'allowed_ips': ['10.1.1.2/32']}],
                     'after_up': [f'nat44 ei add identity mapping external {old} udp 51820']},
                    {'source': '172.31.255.1', 'enabled': False, 'peers': []}]})
                pd = self.put('router-sync.json', {'wan': {}, 'ipv6': {'wan_interface': old, 'ipsec_host_gateway': 'fd00::1'}})
                legacy = self.put('router-pd-sync.json', {'wan_interface': old})
                files = m.plan(self.conf, new, mode, f'{old} (up):\n L3 203.0.113.10/32\n')
                self.assertEqual(custom.read_text(), before)
                m.apply(files, self.root / ('backup-' + mode))
                firewall = json.loads(fw.read_text())
                self.assertEqual(firewall['wan_interfaces'], [new, 'backup0'])
                self.assertEqual(firewall['forwards'][0]['interface'], new)
                self.assertEqual(firewall['forwards'][1]['interface'], 'backup0')
                self.assertEqual(firewall['ports'][0]['port'], 51820)
                self.assertEqual(firewall['lan_deny'], [{'interface': 'loop0'}])
                configs = json.loads(wg.read_text())['configs']
                self.assertEqual(configs[0]['source_interface'], new)
                self.assertEqual(configs[0]['private_key'], 'kept')
                self.assertEqual(configs[0]['peers'][0]['allowed_ips'], ['10.1.1.2/32'])
                self.assertNotIn('source_interface', configs[1])
                self.assertFalse(configs[1]['enabled'])
                self.assertEqual(wg.stat().st_mode & 0o777, 0o600)
                self.assertEqual(json.loads(pd.read_text())['ipv6'], {'wan_interface': new, 'ipsec_host_gateway': 'fd00::1', 'pppoe_pd': mode == 'pppoe'})
                self.assertEqual(json.loads(legacy.read_text())['wan_interface'], new)
                self.assertIn(f'ip punt redirect rx {new}', custom.read_text())
                self.assertIn('via 10.1.1.2 wg0', custom.read_text())

    def test_existing_install_identifies_wan_and_enables_source_follow_without_switch(self):
        (self.conf / 'router.vpp').write_text('nat44 ei add interface address port0.100\n'
                                               'set interface ip address port0.100 192.0.2.2/24\n')
        path = self.put('wireguard/wireguard.json', {'configs': [{'source': '192.0.2.2'}]})
        files = m.plan(self.conf, 'port0.100', 'dhcp')
        self.assertEqual(json.loads(files[str(path)]['after'])['configs'][0]['source_interface'], 'port0.100')

    def test_unknown_custom_commands_and_fixed_gate_exits_fail_before_writes(self):
        (self.conf / 'router.env').write_text('IPSEC_WAN=pppoe0\n')
        custom = self.conf / 'local.vpp'
        custom.write_text('custom-plugin configure pppoe0\n')
        (self.conf / 'router.vpp').write_text(f'exec {custom}\n')
        firewall = self.put('firewall.json', {'ports': [{'interface': 'pppoe0', 'port': 500}]})
        before = firewall.read_text()
        with self.assertRaisesRegex(ValueError, 'custom WAN command'):
            m.plan(self.conf, 'wan0.100', 'dhcp')
        self.assertEqual(firewall.read_text(), before)
        custom.write_text('# pppoe0 is the old interface\n')
        self.put('egress-gate.json', {'routes': [{'interface': 'pppoe0', 'via': '203.0.113.1'}]})
        with self.assertRaisesRegex(ValueError, 'next hop'):
            m.plan(self.conf, 'wan0.100', 'dhcp')
        self.assertEqual(firewall.read_text(), before)

    def test_concurrent_edit_and_partial_write_failure_are_safe(self):
        a = self.put('firewall.json', {'a': 1})
        b = self.put('router-pd-sync.json', {'b': 2})
        files = {str(p): dict(before=p.read_text(), after='{}\n', mode=0o600) for p in (a, b)}
        original = a.read_text()
        b.write_text('concurrent edit')
        with self.assertRaisesRegex(ValueError, 'changed since'):
            m.apply(files, self.root / 'backup1')
        self.assertEqual(a.read_text(), original)
        b.write_text(files[str(b)]['before'])
        real_write = m.write_atomic
        def write(path, text, mode):
            if path == b and text == '{}\n':
                raise OSError('disk error')
            real_write(path, text, mode)
        with patch.object(m, 'write_atomic', write), self.assertRaises(OSError):
            m.apply(files, self.root / 'backup2')
        self.assertEqual(a.read_text(), original)
        self.assertEqual(b.read_text(), files[str(b)]['before'])
        self.assertEqual(a.stat().st_mode & 0o777, 0o600)

    def test_no_live_address_refuses_to_guess_which_tunnels_use_wan(self):
        (self.conf / 'router.env').write_text('WAN_INTERFACE=pppoe0\n')
        self.put('wireguard/wireguard.json', {'configs': [{'source': '203.0.113.2'}]})
        with self.assertRaisesRegex(ValueError, 'cannot identify'):
            m.plan(self.conf, 'wan0.100', 'dhcp')


if __name__ == '__main__':
    unittest.main()
