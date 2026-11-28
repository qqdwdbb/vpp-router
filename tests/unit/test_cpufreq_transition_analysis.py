"""Reject stale frequency prechecks and invalid fixed-voltage measurements."""
import csv
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

SCRIPT = Path(__file__).resolve().parents[2] / 'benchmarks/analysis/vrouter_cpufreq_transition.py'


class TransitionAnalysisTests(unittest.TestCase):
    def run_analysis(self, held=False, target=1800000):
        with tempfile.TemporaryDirectory() as directory:
            p = Path(directory)
            (p/'samples.csv').write_text(
                'id,write_begin_ns,write_end_ns,before_khz,after_khz,before_uv,after_uv,error\n'
                '0,1000000000,1002000000,408000,1800000,675000,925000,0\n'
                '1,1003000000,1004000000,408000,1800000,675000,925000,0\n')
            (p/'trace.txt').write_text(
                'worker [001] 0.999000: cpu_frequency: state=408000 cpu_id=0\n'
                'worker [001] 1.001000: cpu_frequency: state=1800000 cpu_id=0\n'
                'worker [001] 1.003500: cpu_frequency: state=1800000 cpu_id=0\n')
            cmd = [sys.executable, str(SCRIPT), '--samples', str(p/'samples.csv'),
                   '--trace', str(p/'trace.txt'), '--output', str(p/'output.csv')]
            if target != 1800000:
                for name in ('samples.csv', 'trace.txt'):
                    file = p/name
                    file.write_text(file.read_text().replace('1800000', str(target)))
                cmd += ['--target-khz', str(target)]
            if held:
                cmd += ['--held-uv', '925000']
            result = subprocess.run(cmd, capture_output=True, text=True)
            rows = []
            if (p/'output.csv').exists():
                with (p/'output.csv').open() as output:
                    rows = list(csv.DictReader(output))
            return result, rows

    def test_trace_baseline_overrides_earlier_low_readback(self):
        result, rows = self.run_analysis()
        self.assertEqual(result.returncode, 0, result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual(report['statuses'], {'valid': 1, 'not_low_at_request': 1})
        self.assertEqual(rows[0]['write_to_frequency_us'], '1000.0')
        self.assertEqual(rows[1]['trace_before_khz'], '1800000')

    def test_fixed_voltage_mismatch_is_not_silently_filtered(self):
        result, rows = self.run_analysis(held=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('held-voltage readback mismatch', result.stderr)
        self.assertFalse(rows)

    def test_same_voltage_frequency_pair(self):
        result, rows = self.run_analysis(target=600000)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(rows[0]['status'], 'valid')
        self.assertEqual(rows[0]['after_khz'], '600000')


if __name__ == '__main__':
    unittest.main()
