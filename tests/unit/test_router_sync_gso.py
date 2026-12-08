from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).parents[2] / 'deploy/sync'))
from routersync import config, gso  # noqa: E402
from routersync.snapshot import Snapshot  # noqa: E402

SHOW = '''              Name               Idx    State  MTU (L3/IP4/IP6/MPLS)     Counter          Count
lan0                              1      up          2026/0/0/0     rx packets              30778519
local0                            0     down          0/0/0/0       drops                          2
tap0                              4      up          1500/0/0/0     rx packets               9114278
                                                                    tx packets               3639238
wan0.100                          6      up          1500/0/0/0
pppox0                            7     down          0/0/0/0
'''

ENABLED = 'Feature paths configured on X...\n\nip4-output:\n  gso-ip4\n\nerror-drop:\n  none configured\n'
DISABLED = 'Feature paths configured on X...\n\nip4-output:\n  none configured\n\nerror-drop:\n  none configured\n'


class FakeVPP:
    def __init__(self, show=SHOW, enabled=(), broken=()):
        self.show, self.enabled, self.broken, self.calls = show, set(enabled), set(broken), []

    def __call__(self, command):
        self.calls.append(command)
        if command == 'show interface':
            return self.show
        name = command.split()[-2] if command.endswith(' enable') else command.split()[-1]
        if name in self.broken:
            raise RuntimeError('VPP operation failed')
        if command.startswith('show interface features '):
            return ENABLED if name in self.enabled else DISABLED
        if command.startswith('set interface feature gso '):
            if name in self.enabled:
                raise AssertionError('enabled twice on ' + name)
            self.enabled.add(name)
            return ''
        raise AssertionError(command)


class GsoTests(unittest.TestCase):
    def sync(self, feature, vpp):
        return feature.sync(Snapshot(vpp, 1))

    def test_enables_each_interface_once_and_skips_local0(self):
        vpp = FakeVPP(enabled={'lan0'})
        feature = gso.GsoFeature(vpp)
        self.assertEqual(self.sync(feature, vpp), {'interfaces': 4})
        self.assertEqual(vpp.enabled, {'lan0', 'tap0', 'wan0.100', 'pppox0'})
        self.assertNotIn('show interface features local0', vpp.calls)
        # Nothing new: one show interface, no per-interface reads.
        vpp.calls.clear()
        self.sync(feature, vpp)
        self.assertEqual(vpp.calls, ['show interface'])

    def test_recreated_interface_and_restart_are_checked_again(self):
        vpp = FakeVPP()
        feature = gso.GsoFeature(vpp)
        self.sync(feature, vpp)
        # Deleted and created again under the same name: VPP gives it a new index.
        vpp.show = SHOW.replace('tap0                              4', 'tap0                              8')
        vpp.enabled.discard('tap0')
        vpp.calls.clear()
        self.sync(feature, vpp)
        self.assertEqual(vpp.calls, ['show interface', 'show interface features tap0', 'set interface feature gso tap0 enable'])
        # After a VPP restart every interface is read again, and not enabled twice.
        feature.restart()
        self.sync(feature, vpp)
        self.assertEqual(vpp.enabled, {'lan0', 'tap0', 'wan0.100', 'pppox0'})

    def test_failing_interface_is_retried_then_left(self):
        vpp = FakeVPP(broken={'pppox0'})
        feature = gso.GsoFeature(vpp)
        for _ in range(gso.ATTEMPTS - 1):
            with self.assertRaises(RuntimeError):
                self.sync(feature, vpp)
        with self.assertLogs('vpp-router-sync', 'WARNING'):
            self.sync(feature, vpp)
        self.assertEqual(vpp.enabled, {'lan0', 'tap0', 'wan0.100'})
        vpp.calls.clear()
        self.sync(feature, vpp)
        self.assertEqual(vpp.calls, ['show interface'])

    def test_config(self):
        config.validate({'gso': {'enabled': True}})
        for bad in ({'gso': True}, {'gso': {'enabled': 'yes'}}):
            with self.assertRaises(ValueError):
                config.validate(bad)


if __name__ == '__main__':
    unittest.main()
