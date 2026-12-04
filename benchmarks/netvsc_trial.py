#!/usr/bin/env python3
"""Run a bounded NetVSC testpmd trial on an unused Hyper-V interface."""
import argparse
import fcntl
import json
import os
from pathlib import Path
import signal
import subprocess
import time


NET_CLASS = 'f8615163-df3e-46c5-913f-f2d2f965ed0e'


def output(*args):
    return subprocess.check_output(args, text=True)


def inspect(interface):
    net = Path('/sys/class/net') / interface
    device = (net / 'device').resolve(strict=True)
    if (device / 'subsystem').resolve().name != 'vmbus':
        raise ValueError('interface is not a VMBus device')
    if (device / 'class_id').read_text().strip().strip('{}') != NET_CLASS:
        raise ValueError('device is not a Hyper-V network adapter')
    if (device / 'driver').resolve().name != 'hv_netvsc':
        raise ValueError('interface must initially use hv_netvsc')
    details = json.loads(output('ip', '-j', 'address', 'show', 'dev', interface))[0]
    if details['addr_info'] or details.get('master') or 'UP' in details['flags']:
        raise ValueError('trial requires a DOWN interface without addresses or a master')
    for family in ('-4', '-6'):
        if json.loads(output('ip', '-j', family, 'route', 'show', 'table', 'all', 'dev', interface)):
            raise ValueError('interface has routes; refusing to detach it')
    return device


def write(path, value):
    path.write_text(value + '\n')


def run_trial(device, binary, seconds, mode):
    bus = Path('/sys/bus/vmbus')
    override = device / 'driver_override'
    original = override.read_text().strip()
    if original == '(null)':
        original = ''
    subprocess.run(['modprobe', 'uio_hv_generic'], check=True)
    process = None
    try:
        # Override only this UUID, never the network class shared by the SSH NIC.
        write(override, 'uio_hv_generic')
        write(device / 'driver/unbind', device.name)
        write(bus / 'drivers/uio_hv_generic/bind', device.name)
        cores = sorted(os.sched_getaffinity(0))[:2]
        if len(cores) < 2:
            raise ValueError('testpmd requires two available CPUs')
        command = [str(binary), '-l', ','.join(map(str, cores)), '-n', '1',
                   f'--file-prefix=netvsc-trial-{os.getpid()}', '--iova-mode=pa', '-m', '64',
                   '-a', device.name, '--', '-i', '--nb-cores=1', '--rxq=1',
                   '--txq=1', '--rxd=128', '--txd=128', '--total-num-mbufs=2048',
                   '--forward-mode=' + mode]
        print('Running:', ' '.join(command), flush=True)
        process = subprocess.Popen(command, stdin=subprocess.PIPE, text=True)
        process.stdin.write('show port info all\nstart\n')
        process.stdin.flush()
        time.sleep(seconds)
        if process.poll() is not None:
            raise RuntimeError(f'testpmd exited early with status {process.returncode}')
        process.stdin.write('stop\nshow port stats all\nquit\n')
        process.stdin.flush()
        process.communicate(timeout=20)
        if process.returncode:
            raise RuntimeError(f'testpmd exited with status {process.returncode}')
    finally:
        if process is not None and process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
        driver = device / 'driver'
        if driver.exists() and driver.resolve().name != 'hv_netvsc':
            write(driver / 'unbind', device.name)
        write(override, original)
        if not driver.exists():
            write(bus / 'drivers/hv_netvsc/bind', device.name)
        print('Restored hv_netvsc:', device.name, flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('interface')
    parser.add_argument('--testpmd', type=Path)
    parser.add_argument('--seconds', type=int, default=10)
    parser.add_argument('--mode', choices=('rxonly', 'txonly', 'macswap'), default='rxonly')
    args = parser.parse_args()
    if not 1 <= args.seconds <= 300:
        parser.error('--seconds must be between 1 and 300')
    device = inspect(args.interface)
    print('Unused NetVSC interface:', args.interface, device.name, flush=True)
    if args.testpmd is None:
        return
    binary = args.testpmd.resolve(strict=True)
    if os.geteuid() != 0:
        parser.error('running a trial requires root')
    def interrupted(signum, frame):
        raise KeyboardInterrupt
    signal.signal(signal.SIGTERM, interrupted)
    with open('/run/lock/netvsc-trial.lock', 'a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        device = inspect(args.interface)
        run_trial(device, binary, args.seconds, args.mode)


if __name__ == '__main__':
    main()
