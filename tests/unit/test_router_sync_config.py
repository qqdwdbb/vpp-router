import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

SYNC = Path(__file__).parents[2] / 'deploy/sync'
sys.path.insert(0, str(SYNC))
from routersync import config  # noqa: E402

OLD = {
    'vpp_socket': '/run/vpp/cli.sock', 'lan_interface': 'loop0', 'wan_interface': 'wan0.100',
    'ipv6_pd': False, 'pppoe_pd': False, 'prefix_group': 'wan-pd', 'interval_seconds': 2,
    'ra_max_interval_seconds': 10, 'withdraw_seconds': 12,
    'state_file': '/run/vpp-router-pd-sync/state.json', 'generated_by': 'vpp-router-install.sh',
    'wan_sync': {'config_dir': '/etc/vpp', 'state_dir': '/run/vpp-router-pd-sync/wan',
                 'wireguard_unit': 'vpp-wireguard.service', 'ipsec_command': ['vpp-router-ctl', 'ipsec']},
}


class ConfigTests(unittest.TestCase):
    def test_old_installer_file_becomes_sections(self):
        new = config.convert(OLD)
        self.assertEqual(new['wan'], {'config_dir': '/etc/vpp', 'state_dir': '/run/vpp-router-pd-sync/wan',
                                      'wireguard_unit': 'vpp-wireguard.service'})
        self.assertEqual(new['ipsec'], {'command': ['vpp-router-ctl', 'ipsec']})
        self.assertFalse(new['ipv6']['enabled'])
        self.assertEqual(new['ipv6']['wan_interface'], 'wan0.100')
        self.assertNotIn('wan_sync', new['ipv6'])
        self.assertEqual(new['state_file'], OLD['state_file'])
        self.assertEqual(config.convert(new), new)
        config.validate(new)
        # Exactly one wan_interface: the panel edits it in place by pattern.
        self.assertEqual(json.dumps(new).count('"wan_interface"'), 1)

    def test_legacy_ipsec_command_without_wan_follow_keeps_its_interfaces(self):
        new = config.convert({'wan_interface': 'wan0', 'ipsec_wan_interface': 'wan6',
                              'ipsec_update_command': ['x'], 'state_file': '/run/x/state.json'})
        self.assertEqual(new['ipsec'], {'command': ['x'], 'interfaces': ['wan0', 'wan6']})
        self.assertNotIn('wan', new)

    def test_validation(self):
        with self.assertRaises(ValueError):
            config.validate({'ipv6': {'wan_interface': 'WAN_INTERFACE', 'enabled': False}})
        with self.assertRaises(ValueError):
            config.validate({'ipsec': {'command': []}})
        with self.assertRaises(ValueError):
            config.validate(dict(config.convert(OLD), interval_seconds=60))

    def test_convert_command_and_compat_entry(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'old.json'
            path.write_text(json.dumps(OLD))
            result = subprocess.run([sys.executable, '-I', str(SYNC / 'router-sync.py'), 'convert-config', str(path)],
                                    capture_output=True, text=True, timeout=10)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(json.loads(result.stdout), config.convert(OLD))
            shim = Path(__file__).parents[2] / 'deploy/ipv6/pd-sync.py'
            result = subprocess.run([sys.executable, '-I', str(shim), 'convert-config', str(path)],
                                    capture_output=True, text=True, timeout=10)
            self.assertEqual(result.returncode, 0, result.stderr)


if __name__ == '__main__':
    unittest.main()
