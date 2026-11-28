#!/usr/bin/env python3
"""Correlate `show dpdk dvfs` with a mono-clock power:cpu_frequency trace."""
import argparse
import bisect
import csv
import json
from collections import defaultdict, deque
from decimal import Decimal
from pathlib import Path
import re
import sys


def requests(text):
    keys = ('id', 'trigger_ns', 'wake_us', 'write_begin_us', 'write_end_us',
            'hold_us', 'error')
    result = []
    for line in text.splitlines():
        fields = line.split()
        if len(fields) == len(keys) and fields[0].isdigit():
            row = dict(zip(keys, fields))
            result.append(row)
    return result


def frequency_events(text, cpu):
    pattern = re.compile(r'\s(\d+\.\d+):\s+(?:power:)?cpu_frequency: '
                         r'state=(\d+) cpu_id=(\d+)')
    events = []
    for match in pattern.finditer(text):
        if int(match[3]) == cpu:
            events.append((int(Decimal(match[1]) * 1000000000), int(match[2])))
    return sorted(events)


def correlate(rows, events, target):
    times = [t for t, _ in events]
    boosted = [t for t, khz in events if khz >= target]
    result = []
    triggers = sorted(int(row['trigger_ns']) for row in rows)
    for row in rows:
        trigger = int(row['trigger_ns'])
        index = bisect.bisect_right(times, trigger) - 1
        before = events[index][1] if index >= 0 else None
        index = bisect.bisect_left(boosted, trigger)
        event = boosted[index] if index < len(boosted) else None
        # The boost lease lasts at least 100 ms from the first request.
        next_index = bisect.bisect_right(triggers, trigger)
        next_trigger = triggers[next_index] if next_index < len(triggers) else None
        if event is not None and (event - trigger > 100000000 or
                                  (next_trigger is not None and event >= next_trigger)):
            event = None
        write = trigger + int(Decimal(row['write_begin_us']) * 1000)
        end = trigger + int(Decimal(row['write_end_us']) * 1000)
        if int(row['error']):
            status = 'request_error'
        elif before is not None and before >= target:
            status, event = 'already_high', None
        elif event is None:
            status = 'not_observed'
        elif before is None:
            status = 'unknown_baseline'
        else:
            status = ('before_write' if event < write else
                      'during_write' if event < end else 'after_write')
        result.append(dict(id=int(row['id']), trigger_ns=trigger, before_khz=before,
                           frequency_ns=event,
                           frequency_us=(event - trigger) / 1000 if event is not None else None,
                           wake_us=row['wake_us'], write_begin_us=row['write_begin_us'],
                           write_end_us=row['write_end_us'], hold_us=row['hold_us'],
                           trigger_to_wake_us=row['wake_us'],
                           wake_to_write_us=float(Decimal(row['write_begin_us']) - Decimal(row['wake_us'])),
                           write_duration_us=float(Decimal(row['write_end_us']) - Decimal(row['write_begin_us'])),
                           write_end_to_frequency_us=(event - end) / 1000 if event is not None else None,
                           trigger_to_frequency_us=(event - trigger) / 1000 if event is not None else None,
                           status=status, error=int(row['error'])))
    return result



def trace_events(text):
    pattern = re.compile(r'^\s*(.*)-(\d+)\s+\[(\d+)\]\s+\S+\s+'
                         r'(\d+\.\d+):\s+(\w+):\s+(.*)$', re.M)
    return [dict(comm=m[1].strip(), pid=int(m[2]), cpu=int(m[3]),
                 ns=int(Decimal(m[4]) * 1000000000), event=m[5], body=m[6])
            for m in pattern.finditer(text)]


def scheduling(events, pid, begin, end):
    """Off-CPU time within a running work item; on-CPU includes IRQ time."""
    if begin is None or end is None:
        return {}
    blocked = runnable = 0
    off = None
    ready = False
    for event in events:
        ns, body, kind = event['ns'], event['body'], event['event']
        if ns < begin:
            continue
        if ns > end:
            break
        if kind == 'sched_switch':
            m = re.search(r'prev_pid=(\d+).*prev_state=(\S+).*next_pid=(\d+)', body)
            if not m:
                continue
            if int(m[1]) == pid:
                off, ready = ns, m[2].startswith('R')
            if int(m[3]) == pid and off is not None:
                if ready:
                    runnable += ns - off
                else:
                    blocked += ns - off
                off = None
        elif kind in ('sched_wakeup', 'sched_wakeup_new') and off is not None:
            m = re.search(r'\bpid=(\d+)', body)
            if m and int(m[1]) == pid and not ready:
                blocked += ns - off
                off, ready = ns, True
    if off is not None:
        if ready:
            runnable += end - off
        else:
            blocked += end - off
    return dict(blocked_us=blocked / 1000, runnable_us=runnable / 1000,
                on_cpu_or_irq_us=(end - begin - blocked - runnable) / 1000)


def work_items(events):
    pending, active = defaultdict(deque), {}
    result = []
    def make(family, work, function, event, queued):
        row = dict(id=len(result), family=family, work=work, function=function,
                   queue_ns=event['ns'] if queued else None,
                   queue_pid=event['pid'] if queued else None,
                   queue_comm=event['comm'] if queued else None,
                   start_ns=None, end_ns=None, executor_pid=None, executor_comm=None)
        result.append(row)
        return row
    for event in events:
        name, body = event['event'], event['body']
        if name.startswith('workqueue_'):
            family = 'workqueue'
        elif name.startswith('sched_kthread_work_'):
            family = 'kthread'
        else:
            continue
        work = re.search(r'work struct[= ]([0-9a-fA-Fx]+)', body)
        function = re.search(r'function[= ]([\w.]+)', body)
        if not work or not function:
            continue
        key = family, work[1]
        if name.endswith('queue_work'):
            pending[key].append(make(family, work[1], function[1], event, True))
        elif name.endswith('execute_start'):
            row = (pending[key].popleft() if pending[key] else
                   make(family, work[1], function[1], event, False))
            row.update(start_ns=event['ns'], executor_pid=event['pid'], executor_comm=event['comm'])
            active[family, work[1], event['pid']] = row
        elif name.endswith('execute_end'):
            row = active.pop((family, work[1], event['pid']), None)
            if row is not None:
                row['end_ns'] = event['ns']
    by_pid = defaultdict(list)
    for event in events:
        if event['event'] == 'sched_switch':
            match = re.search(r'prev_pid=(\d+).*next_pid=(\d+)', event['body'])
            pids = set(map(int, match.groups())) if match else set()
        elif event['event'] in ('sched_wakeup', 'sched_wakeup_new'):
            match = re.search(r'\bpid=(\d+)', event['body'])
            pids = {int(match[1])} if match else set()
        else:
            continue
        for pid in pids:
            by_pid[pid].append(event)
    times_by_pid = {pid: [e['ns'] for e in rows] for pid, rows in by_pid.items()}
    for row in result:
        queued, begin, end = row['queue_ns'], row['start_ns'], row['end_ns']
        row['queue_to_start_us'] = (begin - queued) / 1000 if queued is not None and begin is not None else None
        row['execution_us'] = (end - begin) / 1000 if begin is not None and end is not None else None
        pid = row['executor_pid']
        segment = []
        if begin is not None and end is not None:
            times = times_by_pid.get(pid, [])
            segment = by_pid[pid][bisect.bisect_left(times, begin):bisect.bisect_right(times, end)]
        row.update(scheduling(segment, pid, begin, end))
    return result



def blocked_stacks(text):
    pattern = re.compile(r'^\s*(.*)-(\d+)\s+\[\d+\]\s+\S+\s+'
                         r'(\d+\.\d+): <stack trace>\n((?: =>[^\n]*(?:\n|$))+)', re.M)
    result = defaultdict(list)
    for match in pattern.finditer(text):
        frames = match[4].splitlines()
        joined = '\n'.join(frames)
        if 'rwsem_down_' in joined:
            reason = 'rwsem'
        elif 'ww_mutex' in joined and 'regulator_lock_' in joined:
            reason = 'regulator_ww_mutex'
        elif '__mutex_lock' in joined:
            reason = 'mutex'
        elif '_regulator_delay_helper' in joined:
            reason = 'regulator_delay'
        elif 'rk806' in joined and 'wait_for_completion' in joined:
            reason = 'pmic_spi_completion'
        elif 'rk3x_i2c_xfer' in joined:
            reason = 'regulator_i2c_transfer' if 'regulator_' in joined else 'i2c_transfer'
        elif 'cpufreq_freq_transition_begin' in joined:
            reason = 'cpufreq_transition'
        else:
            reason = 'other'
        result[int(match[2])].append(dict(ns=int(Decimal(match[3]) * 1000000000),
                                        reason=reason, frames=frames))
    for records in result.values():
        records.sort(key=lambda row: row['ns'])
    return result


def stack_summary(stacks, pid, begin, end):
    if pid is None or begin is None or end is None:
        return ''
    records = stacks.get(pid, [])
    times = [r['ns'] for r in records]
    counts = defaultdict(int)
    for record in records[bisect.bisect_left(times, begin):bisect.bisect_right(times, end)]:
        counts[record['reason']] += 1
    return ','.join(f'{key}:{value}' for key, value in sorted(counts.items()))


def task_ids(events, name):
    """Use task names in event payloads, which survive ftrace comm-cache misses."""
    result = set()
    for event in events:
        if event['event'] in ('sched_wakeup', 'sched_wakeup_new'):
            match = re.search(r'\bcomm=(\S+) pid=(\d+)', event['body'])
            if match and match[1] == name:
                result.add(int(match[2]))
        elif event['event'] == 'sched_switch':
            for side in ('prev', 'next'):
                match = re.search(rf'\b{side}_comm=(\S+) {side}_pid=(\d+)', event['body'])
                if match and match[1] == name:
                    result.add(int(match[2]))
    return result

def attach_work(rows, items, cpu=0, events=(), controller_tids=(), stacks=None):
    stacks = stacks or {}
    controller_tids = set(controller_tids) | task_ids(events, 'dpdk-dvfs')
    governor_tids = task_ids(events, f'sugov:{cpu}')
    event_times = [e['ns'] for e in events]
    frequency_by_time = defaultdict(list)
    for event in events:
        if event['event'] == 'cpu_frequency' and f'cpu_id={cpu}' in event['body']:
            frequency_by_time[event['ns']].append(event)
    for row in rows:
        trigger = row['trigger_ns']
        begin = trigger + int(Decimal(row['write_begin_us']) * 1000)
        end = trigger + int(Decimal(row['write_end_us']) * 1000)
        # Match queue events to the issuing controller, not merely the next work
        # item in time. 1 us tolerance accounts for ftrace text precision.
        candidates = [w for w in items if w['function'] == 'handle_update'
                      and (w['queue_pid'] in controller_tids or w['queue_comm'] == 'dpdk-dvfs')
                      and w['queue_ns'] is not None
                      and begin - 1000 <= w['queue_ns'] <= end + 1000]
        row['qos_match'] = 'unique' if len(candidates) == 1 else 'ambiguous' if candidates else 'not_observed_or_coalesced'
        work = candidates[0] if len(candidates) == 1 else None
        for name in ('id', 'queue_ns', 'start_ns', 'end_ns', 'executor_pid',
                     'queue_to_start_us', 'execution_us', 'blocked_us', 'runnable_us', 'on_cpu_or_irq_us'):
            row['qos_' + name] = work.get(name) if work else None
        if work:
            segment = events[bisect.bisect_left(event_times, begin):bisect.bisect_right(event_times, end)]
            breakdown = scheduling(segment, work['queue_pid'], begin, end)
        else:
            breakdown = {}
        for name in ('blocked_us', 'runnable_us', 'on_cpu_or_irq_us'):
            row['controller_write_' + name] = breakdown.get(name)
        frequency = row['frequency_ns']
        emitted = frequency_by_time.get(frequency, [])
        row['frequency_emitter'] = emitted[0]['comm'] if len(emitted) == 1 else None
        row['frequency_emitter_pid'] = emitted[0]['pid'] if len(emitted) == 1 else None
        row['controller_write_stack_reasons'] = stack_summary(stacks, work['queue_pid'], begin, end) if work else ''
        row['qos_stack_reasons'] = stack_summary(stacks, work['executor_pid'], work['start_ns'], work['end_ns']) if work else ''
        row['qos_contains_frequency'] = bool(work and frequency is not None
            and work['start_ns'] is not None and work['end_ns'] is not None
            and work['start_ns'] <= frequency <= work['end_ns'])
        row['qos_emitted_frequency'] = bool(row['qos_contains_frequency']
            and row['frequency_emitter_pid'] == work['executor_pid'])
        # Report overlapping governor executions as context, without claiming
        # they were caused by this sysfs write or hold the same lock.
        overlaps = [w for w in items if w['function'] == 'sugov_work'
                    and (w['executor_pid'] in governor_tids or w['executor_comm'] == f'sugov:{cpu}')
                    and w['start_ns'] is not None
                    and w['end_ns'] is not None and frequency is not None
                    and w['start_ns'] <= frequency and w['end_ns'] >= begin]
        row['sugov_work_ids'] = ','.join(str(w['id']) for w in overlaps)


def write_csv(output, rows):
    if not rows:
        return
    keys = list(dict.fromkeys(key for row in rows for key in row))
    writer = csv.DictWriter(output, fieldnames=keys)
    writer.writeheader()
    writer.writerows(rows)

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--requests', type=Path, required=True)
    parser.add_argument('--trace', type=Path, required=True)
    parser.add_argument('--cpu', type=int, default=0, help='CPUFreq policy representative CPU')
    parser.add_argument('--target', type=int, default=1800000, help='target kHz')
    parser.add_argument('--metadata', type=Path, help='collector metadata, including controller TIDs when comm cache is missing')
    parser.add_argument('--work-output', type=Path, help='write queue/execution and scheduler breakdown')
    args = parser.parse_args()
    text = args.trace.read_text()
    rows = correlate(requests(args.requests.read_text()),
                     frequency_events(text, args.cpu), args.target)
    if not rows:
        parser.error('no completed DVFS request records')
    if args.work_output:
        events = sorted(trace_events(text), key=lambda e: e['ns'])
        items = work_items(events)
        stacks = blocked_stacks(text)
        for item in items:
            item['blocked_stack_reasons'] = stack_summary(stacks, item['executor_pid'], item['start_ns'], item['end_ns'])
        metadata = json.loads(args.metadata.read_text()) if args.metadata else {}
        attach_work(rows, items, args.cpu, events, metadata.get('controller_tids', ()), stacks)
        with args.work_output.open('w') as output:
            write_csv(output, items)
    write_csv(sys.stdout, rows)


if __name__ == '__main__':
    main()
