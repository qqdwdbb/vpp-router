#!/usr/bin/env python3
"""Collect a private, filtered CPUFreq/workqueue/scheduler trace (root, Linux)."""
import argparse
import json
import os
from pathlib import Path
import re


WORK_EVENTS = {
    'workqueue/workqueue_queue_work': 'handle_update',
    'workqueue/workqueue_execute_start': 'handle_update',
    'workqueue/workqueue_execute_end': 'handle_update',
    'sched/sched_kthread_work_queue_work': 'sugov_work',
    'sched/sched_kthread_work_execute_start': 'sugov_work',
    'sched/sched_kthread_work_execute_end': 'sugov_work',
}


def clear(instance):
    (instance / 'tracing_on').write_text('0')
    trigger = instance / 'events/sched/sched_switch/trigger'
    if any(line.startswith('stacktrace') for line in trigger.read_text().splitlines()):
        trigger.write_text('!stacktrace')
    (instance / 'events/enable').write_text('0')
    instance.rmdir()


def start(root, name, cpu, buffer_kb, stacks=False):
    symbols = {name: [] for name in set(WORK_EVENTS.values())}
    for line in Path('/proc/kallsyms').read_text().splitlines():
        fields = line.split()
        if len(fields) >= 3 and fields[2] in symbols:
            symbols[fields[2]].append(int(fields[0], 16))
    if any(len(values) != 1 or values[0] == 0 for values in symbols.values()):
        raise RuntimeError('need unique, readable handle_update and sugov_work symbols')
    instance = root / 'instances' / name
    instance.mkdir()  # Never reuse or overwrite another trace session.
    try:
        (instance / 'tracing_on').write_text('0')
        (instance / 'trace_clock').write_text('mono')
        (instance / 'buffer_size_kb').write_text(str(buffer_kb))
        filters = {event: f'function == 0x{symbols[function][0]:x}'
                   for event, function in WORK_EVENTS.items()}
        filters['power/cpu_frequency'] = f'cpu_id == {cpu}'
        comm = f'comm ~ "kworker/*" || comm == "sugov:{cpu}" || comm == "dpdk-dvfs"'
        filters['sched/sched_wakeup'] = comm
        filters['sched/sched_wakeup_new'] = comm
        filters['sched/sched_switch'] = ' || '.join(
            f'{side}_comm ~ "kworker/*" || {side}_comm == "sugov:{cpu}" || {side}_comm == "dpdk-dvfs"'
            for side in ('prev', 'next'))
        for event, expression in filters.items():
            directory = instance / 'events' / event
            (directory / 'filter').write_text(expression)
            (directory / 'enable').write_text('1')
        tids, control_cpus = [], set()
        if stacks:
            for task in Path('/proc').glob('[0-9]*/task/[0-9]*/comm'):
                try:
                    if task.read_text().strip() == 'dpdk-dvfs':
                        tid = int(task.parent.name)
                        tids.append(tid)
                        control_cpus.update(os.sched_getaffinity(tid))
                except (FileNotFoundError, ProcessLookupError):
                    continue
            if not tids:
                raise RuntimeError('--stacks requires an enabled dpdk-dvfs controller')
            predicates = ['prev_comm == "dpdk-dvfs"', f'prev_comm == "sugov:{cpu}"']
            predicates += [f'prev_comm ~ "kworker/{c}:*"' for c in sorted(control_cpus)]
            trigger = 'stacktrace if (prev_state & 2) && (' + ' || '.join(predicates) + ')'
            (instance / 'events/sched/sched_switch/trigger').write_text(trigger)
        (instance / 'tracing_on').write_text('1')
        return dict(instance=str(instance), clock='mono', buffer_kb_per_cpu=buffer_kb,
                    policy_cpu=cpu, filters=filters, blocked_stacks=stacks,
                    controller_tids=tids, control_cpus=sorted(control_cpus))
    except BaseException:
        clear(instance)
        raise


def stop(root, name, output):
    instance = root / 'instances' / name
    (instance / 'tracing_on').write_text('0')
    try:
        output.write_text((instance / 'trace').read_text())
        stats = {p.parent.name: p.read_text()
                 for p in sorted((instance / 'per_cpu').glob('cpu*/stats'))}
        output.with_suffix(output.suffix + '.stats.json').write_text(json.dumps(stats, indent=2))
        lost = [line for value in stats.values() for line in value.splitlines()
                if line.startswith(('overrun:', 'commit overrun:', 'dropped events:'))
                and int(line.split(':')[1]) != 0]
        if lost:
            raise RuntimeError('trace buffer lost events: ' + ', '.join(lost))
        return dict(output=str(output), lost_events=False)
    finally:
        clear(instance)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('start', 'stop'))
    parser.add_argument('--root', type=Path, default=Path('/sys/kernel/tracing'))
    parser.add_argument('--name', default='vpp-dvfs-detail')
    parser.add_argument('--cpu', type=int, default=0)
    parser.add_argument('--buffer-kb', type=int, default=8192)
    parser.add_argument('--output', type=Path)
    parser.add_argument('--stacks', action='store_true', help='stack traces only for blocked controller/governor/bound workers')
    args = parser.parse_args()
    if not re.fullmatch(r'[A-Za-z0-9_-]+', args.name):
        parser.error('invalid private instance name')
    if args.action == 'stop' and args.output is None:
        parser.error('stop requires --output')
    result = (start(args.root, args.name, args.cpu, args.buffer_kb, args.stacks)
              if args.action == 'start' else stop(args.root, args.name, args.output))
    print(json.dumps(result, indent=2))


if __name__ == '__main__':
    main()
