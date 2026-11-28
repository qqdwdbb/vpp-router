"""Do not count diagnostic reads, other writers or stale frequency prechecks."""
import csv
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

SCRIPT = Path(__file__).resolve().parents[2] / 'benchmarks/analysis/vrouter_regulator_calls.py'


class RegulatorAnalysisTests(unittest.TestCase):
    def run_capture(self, loss=0):
        with tempfile.TemporaryDirectory() as directory:
            p = Path(directory)
            (p/'metadata.json').write_text(json.dumps(dict(
                writer_tid=42, clock='mono', functions=['rockchip_opp_config_regulators', 'rk806_spi_bus_read'],
                stats={'cpu0': f'overrun: {loss}\ndropped events: 0\n'})))
            (p/'samples.csv').write_text(
                'id,write_begin_ns,write_end_ns,before_khz,after_khz,error\n'
                '0,1000000000,1002000000,408000,600000,0\n'
                '1,1003000000,1005000000,408000,600000,0\n')
            (p/'trace.txt').write_text(
                'writer-42 [006] ..... 0.999000: cpu_frequency: state=408000 cpu_id=0\n'
                'writer-42 [006] ..... 0.999100: rk806_spi_bus_read <-caller\n'
                'writer-42 [006] ..... 1.000100: rockchip_opp_config_regulators <-caller\n'
                'other-99 [006] ..... 1.000200: rk806_spi_bus_read <-caller\n'
                'writer-42 [006] ..... 1.001000: cpu_frequency: state=600000 cpu_id=0\n'
                'writer-42 [006] ..... 1.003100: rockchip_opp_config_regulators <-caller\n')
            result = subprocess.run([sys.executable, str(SCRIPT), '--capture', str(p),
                                     '--target-khz', '600000', '--output', str(p/'calls.csv')],
                                    text=True, capture_output=True)
            rows = []
            if (p/'calls.csv').exists():
                with (p/'calls.csv').open() as source:
                    rows = list(csv.DictReader(source))
            return result, rows

    def test_only_writer_calls_inside_a_valid_request(self):
        result, rows = self.run_capture()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)['valid'], 1)
        self.assertEqual(rows[0]['valid'], 'True')
        self.assertEqual(rows[0]['rk806_spi_bus_read'], '0')
        self.assertEqual(rows[1]['valid'], 'False')

    def test_trace_loss_rejects_call_counts(self):
        result, rows = self.run_capture(loss=1)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('trace buffer lost events', result.stderr)
        self.assertFalse(rows)


if __name__ == '__main__':
    unittest.main()
