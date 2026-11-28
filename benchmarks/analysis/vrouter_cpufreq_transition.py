#!/usr/bin/env python3
"""Analyze direct frequency requests against mono-clock CPUFreq events."""
import argparse
import bisect
from collections import Counter
import csv
import json
import math
from pathlib import Path
import statistics

from vrouter_dvfs_latency import frequency_events


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--samples', type=Path, required=True)
    parser.add_argument('--trace', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--target-khz', type=int, choices=(600000, 1800000), default=1800000)
    parser.add_argument('--cpu', type=int, default=0)
    parser.add_argument('--held-uv', type=int)
    args = parser.parse_args()
    with args.samples.open() as source:
        rows = list(csv.DictReader(source))
    if not rows:
        parser.error('no samples')
    events = frequency_events(args.trace.read_text(), args.cpu)
    times = [t for t, _ in events]
    up = [t for t, khz in events if khz == args.target_khz]
    if args.held_uv is not None and any(
            int(row[key]) != args.held_uv for row in rows for key in ('before_uv', 'after_uv')):
        parser.error('held-voltage readback mismatch; refuse to summarize as constant voltage')
    for row in rows:
        begin, end = int(row['write_begin_ns']), int(row['write_end_ns'])
        index = bisect.bisect_right(times, begin) - 1
        before = events[index][1] if index >= 0 else None
        index = bisect.bisect_left(up, begin)
        event = up[index] if index < len(up) and up[index] <= end + 1000 else None
        if int(row['error']):
            status = 'write_error'
        elif before != 408000:
            status = 'not_low_at_request'
        elif int(row['before_khz']) != 408000:
            status = 'precheck_not_low'
        elif int(row['after_khz']) != args.target_khz:
            status = 'after_not_target'
        elif event is None:
            status = 'no_matching_transition'
        else:
            status = 'valid'
        row.update(trace_before_khz=before, status=status,
                   write_to_frequency_us=(event - begin) / 1000 if event is not None else None,
                   pwrite_us=(end - begin) / 1000)
    valid = [row for row in rows if row['status'] == 'valid']
    if not valid:
        parser.error('no valid transitions to the requested target')
    def distribution(key):
        values = sorted(float(row[key]) for row in valid)
        return dict(n=len(values), min=min(values), median=statistics.median(values),
                    p95=values[math.ceil(.95 * len(values)) - 1],
                    p99=values[math.ceil(.99 * len(values)) - 1], max=max(values))
    with args.output.open('w') as output:
        writer = csv.DictWriter(output, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
    print(json.dumps(dict(attempts=len(rows), statuses=dict(Counter(r['status'] for r in rows)),
                          write_to_frequency_us=distribution('write_to_frequency_us'),
                          pwrite_us=distribution('pwrite_us'),
                          voltages=sorted(set((r['before_uv'], r['after_uv']) for r in valid))), indent=2))


if __name__ == '__main__':
    main()
