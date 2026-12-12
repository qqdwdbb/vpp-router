"""Downstream prefix delegation: a DHCPv6-PD server (RFC 8415, IA_PD only) on the LAN.

The upstream PD lease is often shorter than /64 (a /60 or /56): one /64 goes to the
LAN, the rest is unused. A router on the LAN (a second VPP router, a home router
behind this one) asks for a prefix of its own with DHCPv6-PD. VPP has no DHCPv6
server and dnsmasq does not delegate prefixes, so this module answers.

- A receive thread listens on the host interface (the Linux TAP in the LAN bridge)
  on UDP 547 for ff02::1:2 and answers at once; the reconciler, on the daemon's
  thread like every other VPP command, installs and removes the routes.
- Each client (DUID + IAID) keeps the same subnet of the upstream prefix for as long
  as it is remembered (lease file), so a reboot or an upstream change moves it to
  the same subnet of the new prefix.
- Subnets holding an address of a VPP interface (the LAN's /64 and anything else
  numbered from the lease) and those below first_subnet are never delegated.
- The route to a delegated prefix goes via the client's link-local address (the
  source of its messages) on the LAN interface.
- Lifetimes never exceed what is left of the upstream lease and are capped at
  lease_seconds. After an upstream change a client's next Renew or Rebind gets the
  new prefix, with the old one at lifetime 0; the old route goes at once, since
  traffic to the old prefix can no longer arrive.
- Solicit with Rapid Commit is answered with a Reply. Relayed messages are not
  served. IA_NA and IA_TA are someone else's (dnsmasq): an IA_NA in a message that
  also asks for IA_PD gets NoAddrsAvail, a message without IA_PD is not answered.
"""
import fcntl
import ipaddress as ip
import json
import logging
from pathlib import Path
import select
import socket
import struct
import threading
import time

from . import snapshot as snap
from .atomic import write_atomic

LOG = logging.getLogger('vpp-router-sync')

SERVER_PORT, CLIENT_PORT = 547, 546
ALL_SERVERS = 'ff02::1:2'
SOLICIT, ADVERTISE, REQUEST, CONFIRM, RENEW, REBIND, REPLY, RELEASE, DECLINE = range(1, 10)
OPT_CLIENTID, OPT_SERVERID, OPT_IA_NA, OPT_IA_TA = 1, 2, 3, 4
OPT_PREFERENCE, OPT_STATUS, OPT_RAPID_COMMIT, OPT_IA_PD, OPT_IAPREFIX = 7, 13, 14, 25, 26
SUCCESS, NO_ADDRS_AVAIL, NO_BINDING, NO_PREFIX_AVAIL = 0, 2, 3, 6
MAX_MESSAGE = 1500

DEFAULTS = {'prefix_length': 64, 'first_subnet': 1, 'lease_seconds': 3600,
            'lease_file': '/var/lib/vpp-router-sync/delegations.json'}


def options(data):
    """[(code, value)] of a DHCPv6 option area; ValueError if it is malformed."""
    result, i = [], 0
    while i < len(data):
        if i + 4 > len(data):
            raise ValueError('truncated option header')
        code, length = struct.unpack_from('!HH', data, i)
        i += 4
        if i + length > len(data):
            raise ValueError('truncated option')
        result.append((code, data[i:i + length]))
        i += length
    return result


def option(code, value):
    return struct.pack('!HH', code, len(value)) + value


def status(code, message=''):
    return option(OPT_STATUS, struct.pack('!H', code) + message.encode())


def duid_ll(mac):
    """DUID-LL (type 3, hardware type Ethernet) from a MAC address text."""
    return struct.pack('!HH', 3, 1) + bytes.fromhex(mac.replace(':', ''))


class Delegation:
    """Bindings and routes of the DHCPv6-PD server. handle() is safe from any thread."""

    def __init__(self, ipv6, cli, saved=None, server_duid=None, publish_path=None):
        saved = saved or {}
        conf = dict(DEFAULTS, **(ipv6.get('downstream_pd') or {}))
        self.cli = cli
        self.group = ipv6['prefix_group']
        self.lan = ipv6['lan_interface']
        self.interface = conf.get('interface') or ipv6.get('host_interface') or 'vpp-host'
        self.length = int(conf['prefix_length'])
        self.first = int(conf['first_subnet'])
        self.lease_seconds = int(conf['lease_seconds'])
        if not 48 <= self.length <= 64 or self.first < 0 or self.lease_seconds < 60:
            raise ValueError('invalid ipv6.downstream_pd')
        self.lease_path = Path(conf['lease_file'])
        self.server_duid = server_duid
        self.lock = threading.Lock()
        self.parent = None          # (network, preferred_until, valid_until), monotonic
        self.excluded = set()       # subnet indexes in use on this router
        old = saved.get('delegation') or {}
        self.bindings = {key: dict(value) for key, value in (old.get('bindings') or {}).items()}
        self.routes = dict(old.get('routes') or {})   # prefix -> via, as installed in VPP
        try:
            self.indexes = {key: int(value) for key, value in
                            json.loads(self.lease_path.read_text()).get('indexes', {}).items()}
        except (OSError, ValueError):
            self.indexes = {}
        self.dirty = False
        # Where the routed prefixes are published (see publish), and what was last written.
        self.publish_path = Path(publish_path) if publish_path else None
        self.published = None
        self.warned = None
        self.thread = None
        self.stopping = threading.Event()

    # Pool -------------------------------------------------------------------

    def capacity(self):
        network = self.parent[0] if self.parent else None
        return 0 if network is None or network.prefixlen >= self.length else 1 << (self.length - network.prefixlen)

    def subnet(self, index):
        network = self.parent[0]
        base = int(network.network_address) + (index << (128 - self.length))
        return ip.ip_network((base, self.length))

    def assign(self, key):
        """Subnet index for a binding key, sticky across restarts; None if the pool is full."""
        count = self.capacity()
        busy = {self.indexes.get(k) for k in self.bindings if k != key}
        def usable(index):
            return self.first <= index < count and index not in self.excluded and index not in busy
        index = self.indexes.get(key)
        if index is not None and usable(index):
            return index
        taken = set(self.indexes.values())
        for index in range(self.first, count):
            if usable(index) and index not in taken:
                break
        else:
            # Every subnet is remembered for some client: reuse one whose client is gone.
            index = next((i for i in range(self.first, count) if usable(i)), None)
            if index is None:
                return None
            for other in [k for k, v in self.indexes.items() if v == index]:
                del self.indexes[other]
        self.indexes[key] = index
        self.dirty = True
        return index

    def lifetimes(self, now):
        """(preferred, valid) for a lease handed out now."""
        _, preferred_until, valid_until = self.parent
        valid = max(0, min(int(valid_until - now), self.lease_seconds))
        preferred = max(0, min(int(preferred_until - now), valid))
        return preferred, valid

    # Protocol ---------------------------------------------------------------

    def handle(self, data, source, now=None):
        """The reply to one client message from link-local `source`, or None."""
        now = time.monotonic() if now is None else now
        if len(data) < 4 or data[0] not in (SOLICIT, REQUEST, RENEW, REBIND, RELEASE, DECLINE):
            return None
        kind, xid = data[0], data[1:4]
        try:
            opts = options(data[4:])
        except ValueError:
            return None
        found = {}
        for code, value in opts:
            found.setdefault(code, []).append(value)
        client = (found.get(OPT_CLIENTID) or [None])[0]
        server = (found.get(OPT_SERVERID) or [None])[0]
        if not client or len(client) > 130 or self.server_duid is None:
            return None
        if kind in (SOLICIT, REBIND) and server is not None:
            return None
        if kind in (REQUEST, RENEW, RELEASE, DECLINE) and server != self.server_duid:
            return None
        ias = []
        for value in found.get(OPT_IA_PD, []):
            if len(value) >= 12:
                ias.append(struct.unpack_from('!I', value)[0])
        if not ias:
            return None
        rapid = kind == SOLICIT and OPT_RAPID_COMMIT in found
        reply_type = ADVERTISE if kind == SOLICIT and not rapid else REPLY
        out = option(OPT_SERVERID, self.server_duid) + option(OPT_CLIENTID, client)
        if rapid:
            out += option(OPT_RAPID_COMMIT, b'')
        with self.lock:
            if kind in (RELEASE, DECLINE):
                for iaid in ias:
                    self.bindings.pop(f'{client.hex()}/{iaid}', None)
                return bytes([REPLY]) + xid + out + status(SUCCESS)
            commit = kind != SOLICIT or rapid
            for iaid in ias:
                out += self.ia_pd(f'{client.hex()}/{iaid}', iaid, source, commit, now)
        for value in found.get(OPT_IA_NA, []):
            if len(value) >= 12:
                out += option(OPT_IA_NA, value[:4] + bytes(8) + status(NO_ADDRS_AVAIL))
        return bytes([reply_type]) + xid + out

    def ia_pd(self, key, iaid, source, commit, now):
        """One IA_PD option for a binding key; commits the binding when asked to."""
        head = struct.pack('!I', iaid)
        index = self.assign(key) if self.parent and self.capacity() else None
        preferred, valid = self.lifetimes(now) if index is not None else (0, 0)
        if index is None or valid == 0:
            return option(OPT_IA_PD, head + bytes(8) + status(NO_PREFIX_AVAIL))
        prefix = self.subnet(index)
        body = b''
        old = self.bindings.get(key)
        if old and old['prefix'] != str(prefix):
            stale = ip.ip_network(old['prefix'])
            body += option(OPT_IAPREFIX, struct.pack('!IIB', 0, 0, stale.prefixlen) + stale.network_address.packed)
        body += option(OPT_IAPREFIX, struct.pack('!IIB', preferred, valid, prefix.prefixlen) + prefix.network_address.packed)
        if commit:
            self.bindings[key] = {'prefix': str(prefix), 'via': source, 'valid_until': now + valid}
        return option(OPT_IA_PD, head + struct.pack('!II', preferred // 2, preferred * 4 // 5) + body)

    # Reconciler -------------------------------------------------------------

    def restart(self):
        """VPP starts without our routes."""
        self.routes.clear()

    def sync(self, snapshot, now):
        """Follow the upstream lease, expire bindings, install routes. Returns the status entry."""
        self.ensure_server()
        leases = [lease for lease in snap.pd_leases(snapshot.prefixes, self.group)
                  if lease[3] > 0 and lease[1] <= lease[2]]
        with self.lock:
            if leases:
                network, preferred, valid, remaining = max(leases, key=lambda lease: lease[3])
                self.parent = (network, now + remaining - (valid - preferred), now + remaining)
            else:
                self.parent = None
            if self.parent and self.parent[0].prefixlen >= self.length:
                if self.warned != self.parent[0]:
                    LOG.warning('Upstream prefix %s leaves no /%d to delegate', self.parent[0], self.length)
                    self.warned = self.parent[0]
            self.excluded = self.used_subnets(snapshot)
            for key in [k for k, b in self.bindings.items() if b['valid_until'] <= now]:
                del self.bindings[key]
            parent = self.parent[0] if self.parent else None
            wanted = {b['prefix']: b['via'] for b in self.bindings.values()
                      if parent is not None and ip.ip_network(b['prefix']).subnet_of(parent)}
            bindings = {k: dict(v) for k, v in self.bindings.items()}
            dirty, self.dirty = self.dirty, False
            indexes = dict(self.indexes)
        if dirty:
            write_atomic(self.lease_path, json.dumps({'indexes': indexes}, indent=1) + '\n', 0o600)
        for prefix, via in list(self.routes.items()):
            if wanted.get(prefix) != via:
                self.cli(f'ip route del {prefix} via {via} {self.lan}')
                del self.routes[prefix]
                LOG.info('Delegated prefix %s withdrawn', prefix)
        for prefix, via in wanted.items():
            if prefix not in self.routes:
                self.cli(f'ip route add {prefix} via {via} {self.lan}')
                self.routes[prefix] = via
                LOG.info('Delegated prefix %s routed via %s', prefix, via)
        self.publish()
        return {'parent': str(parent) if parent else None, 'bindings': bindings, 'routes': dict(self.routes)}

    def publish(self):
        """Write the prefixes routed to LAN routers, and the VPP interface they are behind, when they change.

        vpp-egress-gate treats them as client networks. It reads this file because finding
        them in VPP means dumping the whole IPv6 table, which stops the workers for
        milliseconds each time.
        """
        prefixes = [{'prefix': prefix, 'interface': self.lan} for prefix in sorted(self.routes)]
        if self.publish_path and prefixes != self.published:
            write_atomic(self.publish_path, json.dumps({'prefixes': prefixes}) + '\n')
            self.published = prefixes

    def used_subnets(self, snapshot):
        """Indexes of subnets holding an address of any VPP interface."""
        if not self.capacity():
            return set()
        network, result = self.parent[0], set()
        for up, values in snap.interfaces(snapshot.addresses).values():
            for value in values:
                address = ip.ip_interface(value)
                if address.version == 6 and address.ip in network:
                    result.add((int(address.ip) - int(network.network_address)) >> (128 - self.length))
        return result

    # Server thread ----------------------------------------------------------

    def ensure_server(self):
        if self.thread and self.thread.is_alive():
            return
        sock = self.open_socket()
        if self.server_duid is None:
            # SIOCGIFHWADDR: the interface's MAC in this socket's network namespace.
            info = fcntl.ioctl(sock.fileno(), 0x8927, struct.pack('256s', self.interface.encode()))
            self.server_duid = duid_ll(info[18:24].hex())
        self.thread = threading.Thread(target=self.serve, args=(sock,), name='dhcpv6-pd', daemon=True)
        self.thread.start()
        LOG.info('DHCPv6-PD server listening on %s', self.interface)

    def open_socket(self):
        sock = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, self.interface.encode())
            sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            sock.bind(('::', SERVER_PORT))
            group = socket.inet_pton(socket.AF_INET6, ALL_SERVERS)
            sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_JOIN_GROUP,
                            group + struct.pack('@I', socket.if_nametoindex(self.interface)))
        except OSError:
            sock.close()
            raise
        return sock

    def serve(self, sock):
        with sock:
            while not self.stopping.is_set():
                try:
                    ready, _, _ = select.select([sock], [], [], 1)
                    if not ready:
                        continue
                    data, peer = sock.recvfrom(MAX_MESSAGE)
                except OSError as exc:
                    LOG.warning('DHCPv6-PD server stopped (%s); restarting', exc)
                    return
                address = peer[0].split('%')[0]
                if not ip.ip_address(address).is_link_local:
                    continue
                try:
                    reply = self.handle(data, address)
                except Exception:  # never let one odd message stop the server
                    LOG.exception('DHCPv6-PD message from %s', address)
                    continue
                if reply:
                    try:
                        sock.sendto(reply, (address, CLIENT_PORT, 0, peer[3]))
                    except OSError as exc:
                        LOG.warning('DHCPv6-PD reply to %s failed (%s)', address, exc)

    def stop(self):
        self.stopping.set()
