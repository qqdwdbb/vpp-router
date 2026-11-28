#!/usr/bin/env python3
"""Count selected regulator calls in one child, using a private function trace."""
import argparse
import json
import os
from pathlib import Path
import signal
import subprocess

FUNCTIONS = (
    'rockchip_opp_config_regulators', 'rockchip_opp_set_volt',
    'regulator_set_voltage', 'regulator_set_voltage_unlocked',
    'regulator_lock_dependent', 'regulator_balance_voltage',
    '_regulator_do_set_voltage', 'regulator_get_voltage_rdev',
    'regulator_get_voltage_sel_regmap', 'rk806_regulator_is_enabled_regmap',
    '_regulator_call_set_voltage_sel', 'regulator_set_voltage_sel_regmap',
    'rk806_get_voltage_sel_regmap', 'rk806_set_voltage',
    'rk806_spi_bus_read', 'rk806_spi_bus_write',
)


def capture(root, output, command):
    available = {line.split()[0] for line in (root/'available_filter_functions').read_text().splitlines()}
    missing = set(FUNCTIONS) - available
    if missing:
        raise RuntimeError('missing functions: ' + ', '.join(sorted(missing)))
    functions = FUNCTIONS + (('regulator_set_voltage_pair',)
                             if 'regulator_set_voltage_pair' in available else ())
    output.mkdir()  # never overwrite an existing capture
    instance = root/'instances/vpp-regulator-calls'
    instance.mkdir()
    child = None
    try:
        (instance/'tracing_on').write_text('0')
        (instance/'trace_clock').write_text('mono')
        (instance/'buffer_size_kb').write_text('2048')
        (instance/'set_ftrace_filter').write_text('\n'.join(functions))
        (instance/'current_tracer').write_text('function')
        (instance/'events/power/cpu_frequency/filter').write_text('cpu_id == 0')
        (instance/'events/power/cpu_frequency/enable').write_text('1')
        with (output/'samples.csv').open('w') as samples:
            child = subprocess.Popen(['taskset', '-c', '6', 'sh', '-c',
                                      'kill -STOP $$; exec "$@"', 'sh', *command], stdout=samples)
            _, status = os.waitpid(child.pid, os.WUNTRACED)
            if not os.WIFSTOPPED(status):
                raise RuntimeError('child did not stop before capture')
            (instance/'set_ftrace_pid').write_text(str(child.pid))
            (instance/'tracing_on').write_text('1')
            os.kill(child.pid, signal.SIGCONT)
            if child.wait(timeout=30):
                raise RuntimeError('measurement child failed')
        (instance/'tracing_on').write_text('0')
        (output/'trace.txt').write_text((instance/'trace').read_text())
        stats = {p.parent.name: p.read_text() for p in (instance/'per_cpu').glob('cpu*/stats')}
        metadata = dict(writer_tid=child.pid, functions=functions, clock='mono', stats=stats)
        (output/'metadata.json').write_text(json.dumps(metadata, indent=2))
        if any(int(line.split(':')[1]) for text in stats.values() for line in text.splitlines()
               if line.startswith(('overrun:', 'commit overrun:', 'dropped events:'))):
            raise RuntimeError('trace buffer lost events')
    finally:
        try:
            if child is not None and child.poll() is None:
                child.terminate()
                os.kill(child.pid, signal.SIGCONT)
                try:
                    child.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait()
        finally:
            (instance/'tracing_on').write_text('0')
            (instance/'events/enable').write_text('0')
            (instance/'current_tracer').write_text('nop')
            instance.rmdir()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, default=Path('/sys/kernel/tracing'))
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('command', nargs=argparse.REMAINDER)
    args = parser.parse_args()
    command = args.command[1:] if args.command[:1] == ['--'] else args.command
    if not command:
        parser.error('measurement command required after --')
    capture(args.root, args.output, command)


if __name__ == '__main__':
    main()
