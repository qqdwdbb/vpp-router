import importlib.util
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch


spec = importlib.util.spec_from_file_location(
    'netvsc_trial', Path(__file__).parents[2] / 'benchmarks/netvsc_trial.py')
trial = importlib.util.module_from_spec(spec)
spec.loader.exec_module(trial)


class NetvscTrialTests(unittest.TestCase):
    def inspect(self, details, routes=None):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            device = root / 'device'
            device.mkdir()
            (root / 'hv_netvsc').mkdir()
            (root / 'uio_hv_generic').mkdir()
            (device / 'class_id').write_text('{' + trial.NET_CLASS + '}')
            for name, target in [('subsystem', 'vmbus'), ('driver', 'hv_netvsc')]:
                (device / name).symlink_to(root / target)
            net = root / 'eth1'
            net.mkdir()
            (net / 'device').symlink_to(device)
            with patch.object(trial, 'Path', side_effect=lambda p: root if p == '/sys/class/net' else Path(p)), \
                    patch.object(trial, 'output', side_effect=[details, routes or '[]', '[]']):
                return trial.inspect('eth1').name

    def test_accepts_idle_interface(self):
        self.assertEqual(self.inspect('[{"addr_info": [], "flags": []}]'), 'device')

    def test_refuses_management_address(self):
        with self.assertRaisesRegex(ValueError, 'without addresses'):
            self.inspect('[{"addr_info": [{"local": "192.168.1.139"}], "flags": []}]')

    def test_refuses_up_interface(self):
        with self.assertRaisesRegex(ValueError, 'DOWN'):
            self.inspect('[{"addr_info": [], "flags": ["UP"]}]')

    def test_refuses_bridge_member(self):
        with self.assertRaisesRegex(ValueError, 'master'):
            self.inspect('[{"addr_info": [], "flags": [], "master": "br0"}]')

    def test_refuses_routes(self):
        with self.assertRaisesRegex(ValueError, 'routes'):
            self.inspect('[{"addr_info": [], "flags": []}]', '[{"dst": "default"}]')

    def test_restores_driver_when_testpmd_cannot_start(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            device = root / 'uuid'
            device.mkdir()
            (root / 'hv_netvsc').mkdir()
            (root / 'uio_hv_generic').mkdir()
            (device / 'driver_override').write_text('(null)\n')
            driver = device / 'driver'
            driver.symlink_to(root / 'hv_netvsc')
            writes = []

            def write(path, value):
                writes.append((str(path), value))
                if path.name == 'unbind':
                    driver.unlink()
                elif path.name == 'bind':
                    driver.symlink_to(root / path.parent.name)

            with patch.object(trial, 'write', side_effect=write), \
                    patch.object(trial.subprocess, 'run'), \
                    patch.object(trial.subprocess, 'Popen', side_effect=OSError('exec failed')), \
                    patch.object(trial.os, 'sched_getaffinity', return_value={0, 1}, create=True):
                with self.assertRaisesRegex(OSError, 'exec failed'):
                    trial.run_trial(device, Path('/missing/testpmd'), 1, 'rxonly')
            self.assertEqual(writes[-2:], [
                (str(device / 'driver_override'), ''),
                ('/sys/bus/vmbus/drivers/hv_netvsc/bind', 'uuid')])
            self.assertEqual(driver.resolve().name, 'hv_netvsc')


if __name__ == '__main__':
    unittest.main()
