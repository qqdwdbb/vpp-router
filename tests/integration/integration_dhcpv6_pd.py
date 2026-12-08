#!/usr/bin/env python3
"""The DHCPv6-PD server on real sockets: two namespaces joined by a veth pair.

Run as root. The server side also holds a second socket on UDP 547 bound to the
same interface with SO_REUSEADDR and SO_REUSEPORT, as dnsmasq does with
bind-interfaces, so both must receive the client's multicast. VPP is not used:
the route commands go to a recording stand-in. Nothing outside the two
namespaces is touched.
"""
import os
from pathlib import Path
import socket
import struct
import subprocess
import sys
import tempfile
import time

SOURCE = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(SOURCE / 'deploy/sync'))
from routersync import delegation as d  # noqa: E402
from routersync.snapshot import Snapshot  # noqa: E402

SERVER_NS, CLIENT_NS = 'pdtest-srv', 'pdtest-cli'
LEASE = ('opaque_data: 6, prefix: 2001:db8:0:10::/60, prefix group: wan-pd, preferred lifetime: 7200, '
         'valid lifetime: 7200 (7000.0 remaining)\n')
CLIENT = bytes.fromhex('00030001020000000002')


def run(*args):
    subprocess.run(args, check=True, capture_output=True, text=True, timeout=10)


def setns(name):
    fd = os.open(f'/run/netns/{name}', os.O_RDONLY)
    os.setns(fd, os.CLONE_NEWNET)
    os.close(fd)


def link_local(ns, ifname):
    for _ in range(50):
        out = subprocess.run(['ip', '-n', ns, '-6', '-o', 'addr', 'show', 'dev', ifname, 'scope', 'link'],
                             capture_output=True, text=True).stdout
        if 'inet6' in out and 'tentative' not in out:
            return out.split()[3].split('/')[0]
        time.sleep(0.1)
    raise RuntimeError(f'no link-local address on {ns}/{ifname}')


def client():
    """Child in the client namespace: Solicit, Request; prints the delegated prefix."""
    setns(CLIENT_NS)
    sock = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    sock.bind(('::', d.CLIENT_PORT, 0, socket.if_nametoindex('pdc')))
    sock.settimeout(3)
    target = (d.ALL_SERVERS, d.SERVER_PORT, 0, socket.if_nametoindex('pdc'))
    ia = d.option(d.OPT_IA_PD, struct.pack('!III', 1, 0, 0))
    sock.sendto(bytes([d.SOLICIT]) + b'\x00\x00\x01' + d.option(d.OPT_CLIENTID, CLIENT) + ia, target)
    advertise, _ = sock.recvfrom(1500)
    assert advertise[0] == d.ADVERTISE, advertise[0]
    server = dict(d.options(advertise[4:]))[d.OPT_SERVERID]
    sock.sendto(bytes([d.REQUEST]) + b'\x00\x00\x02' + d.option(d.OPT_CLIENTID, CLIENT)
                + d.option(d.OPT_SERVERID, server) + ia, target)
    reply, _ = sock.recvfrom(1500)
    assert reply[0] == d.REPLY, reply[0]
    value = dict(d.options(reply[4:]))[d.OPT_IA_PD]
    prefix = dict(d.options(value[12:]))[d.OPT_IAPREFIX]
    print(socket.inet_ntop(socket.AF_INET6, prefix[9:25]) + '/' + str(prefix[8]))


def main():
    if os.geteuid():
        raise SystemExit('run as root')
    if sys.argv[1:] == ['client']:
        return client()
    for ns in (SERVER_NS, CLIENT_NS):
        subprocess.run(['ip', 'netns', 'del', ns], capture_output=True)
        run('ip', 'netns', 'add', ns)
    try:
        run('ip', 'link', 'add', 'pds', 'netns', SERVER_NS, 'type', 'veth', 'peer', 'pdc', 'netns', CLIENT_NS)
        for ns, ifname in ((SERVER_NS, 'pds'), (CLIENT_NS, 'pdc')):
            run('ip', '-n', ns, 'link', 'set', ifname, 'up')
        client_ll = link_local(CLIENT_NS, 'pdc')
        link_local(SERVER_NS, 'pds')
        setns(SERVER_NS)
        # dnsmasq's socket: it must not keep the server from binding or receiving.
        other = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
        other.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        other.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
        other.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, b'pds')
        other.bind(('::', d.SERVER_PORT))
        other.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_JOIN_GROUP,
                         socket.inet_pton(socket.AF_INET6, d.ALL_SERVERS)
                         + struct.pack('@I', socket.if_nametoindex('pds')))
        other.settimeout(3)
        commands = []
        def cli(command):
            if command == 'show ip6 prefixes':
                return LEASE
            if command == 'show interface address':
                return 'loop0 (up):\n  L3 2001:db8:0:10::1/64\n'
            commands.append(command)
            return ''
        with tempfile.TemporaryDirectory() as directory:
            server = d.Delegation({'prefix_group': 'wan-pd', 'lan_interface': 'loop0',
                                   'downstream_pd': {'enabled': True, 'interface': 'pds',
                                                     'lease_file': f'{directory}/leases.json'}}, cli)
            server.sync(Snapshot(cli, 1), time.monotonic())
            result = subprocess.run([sys.executable, '-I', __file__, 'client'], capture_output=True, text=True, timeout=15)
            if result.returncode:
                raise SystemExit('client failed: ' + result.stderr.strip())
            delegated = result.stdout.strip()
            server.sync(Snapshot(cli, 1), time.monotonic())
            server.stop()
            seen, _ = other.recvfrom(1500)
        assert delegated == '2001:db8:0:11::/64', delegated
        assert seen[0] == d.SOLICIT, 'the other socket on 547 did not get the multicast'
        assert commands == [f'ip route add 2001:db8:0:11::/64 via {client_ll} loop0'], commands
        print(f'OK: {delegated} via {client_ll}; a second socket on 547 still receives')
    finally:
        for ns in (SERVER_NS, CLIENT_NS):
            subprocess.run(['ip', 'netns', 'del', ns], capture_output=True)


if __name__ == '__main__':
    main()
