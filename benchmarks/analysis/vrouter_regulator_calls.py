#!/usr/bin/env python3
"""Count traced regulator calls inside valid userspace frequency requests."""
import argparse
import bisect
from collections import Counter
import csv
from decimal import Decimal
import json
from pathlib import Path
import re

from vrouter_dvfs_latency import frequency_events


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--capture', type=Path, required=True)
    parser.add_argument('--target-khz', type=int, choices=(600000, 1800000), default=1800000)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    metadata = json.loads((args.capture/'metadata.json').read_text())
    if metadata['clock'] != 'mono':
        parser.error('capture must use the mono clock')
    if any(int(line.split(':')[1]) for stats in metadata['stats'].values()
           for line in stats.splitlines()
           if line.startswith(('overrun:', 'commit overrun:', 'dropped events:'))):
        parser.error('trace buffer lost events; call counts are incomplete')
    text = (args.capture/'trace.txt').read_text()
    pattern = re.compile(r'^\s*.*-(\d+)\s+\[\d+\]\s+\S+\s+(\d+\.\d+):\s+(\w+) <-\S+', re.M)
    calls = sorted((int(Decimal(m[2]) * 1000000000), m[3]) for m in pattern.finditer(text)
                   if int(m[1]) == metadata['writer_tid'])
    call_times = [t for t, _ in calls]
    rates = frequency_events(text, 0)
    rate_times = [t for t, _ in rates]
    rows = []
    with (args.capture/'samples.csv').open() as source:
        for sample in csv.DictReader(source):
            begin, end = int(sample['write_begin_ns']), int(sample['write_end_ns'])
            i = bisect.bisect_right(rate_times, begin) - 1
            before = rates[i][1] if i >= 0 else None
            counts = Counter(name for _, name in calls[bisect.bisect_left(call_times, begin):
                                                       bisect.bisect_right(call_times, end)])
            valid = (before == 408000 and int(sample['before_khz']) == 408000
                     and int(sample['after_khz']) == args.target_khz and int(sample['error']) == 0
                     and counts['rockchip_opp_config_regulators'] == 1)
            row = dict(sample, trace_before_khz=before, valid=valid)
            row.update({name: counts[name] for name in metadata['functions']})
            rows.append(row)
    if not any(row['valid'] for row in rows):
        parser.error('no valid frequency requests with exactly one OPP callback')
    with args.output.open('w') as output:
        writer = csv.DictWriter(output, fieldnames=list(rows[0])); writer.writeheader(); writer.writerows(rows)
    valid = [row for row in rows if row['valid']]
    report = dict(attempts=len(rows), valid=len(valid), target_khz=args.target_khz,
                  calls_per_valid_request={name: sorted(set(row[name] for row in valid))
                                           for name in metadata['functions']})
    print(json.dumps(report, indent=2))


if __name__ == '__main__':
    main()
