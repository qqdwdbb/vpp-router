#!/usr/bin/env python3
"""Run as root inside `unshare -n`; never bind DNS or change services on the host."""
import importlib.util
import ipaddress
import os
from pathlib import Path
import socket
import struct
import subprocess
import tempfile
import threading
import time


def main():
    if os.geteuid() != 0 or os.readlink('/proc/self/ns/net') == os.readlink('/proc/1/ns/net'):
        raise RuntimeError('run with sudo unshare -n python3 ' + __file__)
    subprocess.run(['ip', 'link', 'set', 'lo', 'up'], check=True)
    root = Path(__file__).resolve().parents[2]
    spec = importlib.util.spec_from_file_location('dns_link', root / 'tools/vpp-egress-gate/dnsmasq_link.py')
    link = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(link)
    counts = {}
    stop = threading.Event()
    server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    server.bind(('127.0.0.1', 1153))
    server.settimeout(0.1)

    def answer():
        while not stop.is_set():
            try:
                query, peer = server.recvfrom(4096)
            except socket.timeout:
                continue
            pos, labels = 12, []
            while query[pos]:
                size = query[pos]
                labels.append(query[pos + 1:pos + 1 + size].decode())
                pos += size + 1
            end = pos + 5
            qtype = struct.unpack('!H', query[pos + 1:pos + 3])[0]
            key = ('.'.join(labels), qtype)
            counts[key] = counts.get(key, 0) + 1
            if qtype in (1, 28):
                data = ipaddress.ip_address('203.0.113.10' if qtype == 1 else '2001:db8::10').packed
                record = b'\xc0\x0c' + struct.pack('!HHIH', qtype, 1, 1, len(data)) + data
                an, ns = 1, 0
            else:
                data = b'\x02ns\x07invalid\0\x04host\x07invalid\0' + struct.pack('!5I', 1, 300, 300, 300, 1)
                record = b'\xc0\x0c' + struct.pack('!HHIH', 6, 1, 1, len(data)) + data
                an, ns = 0, 1
            reply = query[:2] + struct.pack('!5H', 0x8180, 1, an, ns, 0) + query[12:end] + record
            server.sendto(reply, peer)

    worker = threading.Thread(target=answer)
    worker.start()
    daemon = None
    log = None
    with tempfile.TemporaryDirectory(prefix='gate-dns-link-') as directory:
        directory = Path(directory)
        conf = directory / 'dnsmasq.conf'
        original = 'listen-address=127.0.0.1\nbind-interfaces\nno-resolv\nserver=8.8.8.8\n'
        conf.write_text(original)
        document = {'hijack_dns': True, 'listen': [['127.0.0.1', 1153]], 'hijack_interfaces': ['lo']}

        def restart():
            nonlocal daemon, log
            if daemon:
                daemon.terminate()
                daemon.wait(timeout=5)
                log.close()
            log = (directory / 'dnsmasq.log').open('a')
            daemon = subprocess.Popen(['dnsmasq', '--keep-in-foreground', '--conf-file=' + str(conf),
                                       '--pid-file=', '--user=root', '--group=root', '--no-hosts'],
                                      stdout=log, stderr=log)
            deadline = time.monotonic() + 3
            while time.monotonic() < deadline:
                if daemon.poll() is not None:
                    raise RuntimeError((directory / 'dnsmasq.log').read_text())
                try:
                    with socket.create_connection(('127.0.0.1', 53), timeout=0.1):
                        return
                except OSError:
                    time.sleep(0.01)
            raise RuntimeError('dnsmasq did not start')

        def run(*args):
            if args[0] == 'dnsmasq':
                subprocess.run(args, check=True, capture_output=True, text=True)
            elif args[:2] == ('systemctl', 'restart') and link.DNS_UNIT in args[2:]:
                restart()

        def query(qtype):
            packet = struct.pack('!6H', 2345, 0x100, 1, 0, 0, 0) + b'\x0acache-link\x07invalid\0' + struct.pack('!HH', qtype, 1)
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.settimeout(2)
                sock.sendto(packet, ('127.0.0.1', 53))
                reply, _ = sock.recvfrom(4096)
            assert reply[:2] == packet[:2] and reply[3] & 15 == 0

        try:
            link.apply(link.plan(document, conf, directory / 'units'), run, lambda unit: True,
                       directory / 'backups')
            for qtype in (1, 28, 64, 65):
                query(qtype)
                query(qtype)
                assert counts[('cache-link.invalid', qtype)] == 1, counts
            # Wait past the real TTL, then prove the minimum cache TTL still holds.
            time.sleep(1.1)
            for qtype in (1, 28, 64, 65):
                query(qtype)
                assert counts[('cache-link.invalid', qtype)] == 1, counts
            snapshot = {p: p.read_text() for p in link.plan(document, conf, directory / 'units')['files']}
            broken = dict(document, listen=[['127.0.0.1', 2153]])
            try:
                link.apply(link.plan(broken, conf, directory / 'units'), run, lambda unit: True,
                           directory / 'backups', check=link.probe)
            except OSError:
                pass
            else:
                raise AssertionError('unreachable Gate was accepted')
            assert all(p.read_text() == text for p, text in snapshot.items())
            query(1)
            link.unlink(run, lambda unit: True, conf, directory / 'units')
            assert conf.read_text() == original
            # An upgrade may adopt a manually configured cache already pointing to Gate.
            conf.write_text(original.replace('server=8.8.8.8', 'server=127.0.0.1#1153'))
            link.apply(link.plan(document, conf, directory / 'units'), run, lambda unit: True,
                       directory / 'backups')
            link.unlink(run, lambda unit: True, conf, directory / 'units', ['8.8.8.8', 53])
            assert 'server=127.0.0.1#1153' not in conf.read_text()
            assert 'server=8.8.8.8#53' in conf.read_text()
            print('PASS: A/AAAA/SVCB/HTTPS cache, minimum TTL, failed activation rollback, unlink and manual upgrade')
        finally:
            if daemon:
                daemon.terminate()
                daemon.wait(timeout=5)
                log.close()
            stop.set()
            worker.join(timeout=2)
            server.close()


if __name__ == '__main__':
    main()
