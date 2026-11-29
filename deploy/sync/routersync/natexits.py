"""NAT44-EI exits with a pool each, kept live.

NAT44-EI does not choose the outside address by where a packet leaves. Among the
pool addresses not bound to a table it starts at (inside address mod pool size)
and takes the last free one it passes. When two exits each put their own
address in the pool ("nat44 ei add interface address"), the inside hosts whose
address picks the other exit's leave with a source the upstream never routes
back. VPN clients in 10.x hit this first, but any inside address can.

So with two or more exits, every exit gets a pool of its own, through
plugins/nat-ei-context: what leaves by exit E counts as coming from loopN's
table N, and table N's only pool address is E's current address:

    ip table add N
    create loopback interface instance N
    set interface ip table loopN N
    set interface state loopN up
    ip route add 0.0.0.0/0 table N via ip4-lookup-in-table 0
    nat44 ei add address A tenant-vrf N          (A: E's address now)
    nat44 ei context E loopN
    nat44 ei pool receive A E

Reverse-translated replies are routed in table 0 again. None of this is in a
startup file: the exits stay written as the installer and the panel write them
("add interface address" and the output feature), and this reconciler takes the
address registration over after every VPP start. A DHCP lease or a PPPoE
redial with a new address only moves A, so dynamic exits work as well as static
ones, and a regenerated router.vpp changes nothing.

An exit is an interface with the NAT44-EI output feature. Left alone are the
exits with a context somebody else made (as a hand-written multi-exit file
does), the interfaces vpp-wireguard sets up NAT on from wireguard.json (its
before-down commands undo the registration themselves), and `exclude`. With a
single exit nothing changes. NAT44-ED chooses by exit (VPP patch 0034): without
the EI CLI the reconciler does nothing.

The context needs VPP worker threads: without them nat-ei-context-exit drops the
translated packets (cursor-mismatch; EI's fast and slow paths leave the feature
cursor at different places when they do not hand off). A VPP with no workers is
left as it is, with status `needs-workers`; use NAT44-ED there.
"""
import json
import logging
from pathlib import Path
import re
import time

from . import snapshot as snap

FULL_CHECK_SECONDS = 30
LOG = logging.getLogger('vpp-router-sync')


def exits(text):
    """Interfaces with the EI output feature, from `show nat44 ei interfaces`."""
    return [m[1] for m in re.finditer(r'(?m)^\s*(\S+) output-feature\b.*\bout\s*$', text)]


def registered(text):
    """Interfaces whose address the pool takes, from `show nat44 ei interface address`."""
    return re.findall(r'(?m)^ (\S+)\s*$', text)


def pool(text):
    """{address: table or None (independent)} from `show nat44 ei addresses`."""
    result, current = {}, None
    for line in text.splitlines():
        match = re.match(r'^(\d+\.\d+\.\d+\.\d+)\s*$', line)
        if match:
            current = match[1]
            result[current] = None
            continue
        match = re.match(r'^\s+tenant VRF: (\d+)', line)
        if match and current:
            result[current] = int(match[1])
    return result


def tables(text):
    """IPv4 table IDs from `show ip table`."""
    return {int(m) for m in re.findall(r'table_id:(\d+)', text)}


def workers(text):
    """Worker threads in `show threads`."""
    return len(re.findall(r'(?m)^\s*\d+\s+\S+\s+workers\s', text))


def has_context(text):
    """Whether `show interface features` lists the context's entry node on ip4-output."""
    block = re.search(r'(?ms)^ip4-output:\n(.*?)(?:^\S|\Z)', text)
    return bool(block and re.search(r'^\s+nat-ei-context-enter\s*$', block[1], re.M))


class NatExits:
    def __init__(self, config, cli, saved=None, clock=time.monotonic):
        saved = saved or {}
        # Within one VPP run (a restart of ours), "applied" is found again from the features.
        self.config, self.cli, self.clock = config, cli, clock
        self.base = int(config.get('table_base', 100))
        if not 1 <= self.base < 2 ** 31:
            raise ValueError('nat_exits.table_base out of range')
        self.exclude = set(config.get('exclude', []))
        # The exits' tables, kept across our restarts so a running VPP's loopbacks stay ours.
        self.owned = {name: dict(value) for name, value in saved.get('exits', {}).items()}
        self.generation = saved.get('generation')
        self.workers, self.workers_read = 0, None  # once per VPP run, and once after our start
        self.foreign = {}
        self.signature, self.checked = None, None
        self.state = {}

    def wireguard_interfaces(self):
        """Interfaces vpp-wireguard runs NAT commands for (after-up/before-down)."""
        path = Path(self.config.get('config_dir', '/etc/vpp')) / 'wireguard/wireguard.json'
        try:
            configs = json.loads(path.read_text()).get('configs', [])
        except (OSError, ValueError):
            return set()
        names = set()
        for c in configs:
            for line in c.get('after_up', []):
                match = re.fullmatch(r'set interface nat44 (?:ei )?out (\S+) output-feature', ' '.join(line.split()))
                if match:
                    names.add(match[1])
        return names

    def sync(self, snapshot):
        try:
            interfaces_text = self.cli('show nat44 ei interfaces')
        except RuntimeError:
            self.state = {'status': 'not-ei'}
            return self.state
        if snapshot.generation != self.generation:
            # A new VPP: nothing of ours is in it, and its loopbacks and tables may be others'.
            self.owned, self.foreign, self.signature = {}, {}, None
            self.generation = snapshot.generation
        if self.workers_read != snapshot.generation:
            self.workers, self.workers_read = workers(self.cli('show threads')), snapshot.generation
            if not self.workers:
                LOG.warning('NAT exits: VPP has no worker threads, so exits cannot get pools of their own; use NAT44-ED')
        if not self.workers:
            self.state = {'status': 'needs-workers'}
            return self.state
        live = snap.interfaces(snapshot.addresses)
        found = [name for name in exits(interfaces_text) if name in live]
        wireguard = self.wireguard_interfaces()
        addresses = {name: (snap.usable_ipv4(snap.up_addresses(snapshot.addresses, name)) or [None])[0]
                     for name in found}
        signature = (tuple(found), tuple(sorted(addresses.items(), key=str)), tuple(sorted(wireguard)))
        now = self.clock()
        if signature == self.signature and self.checked is not None and now - self.checked < FULL_CHECK_SECONDS:
            return self.state
        for name in found:
            if name not in self.foreign and name not in self.owned:
                self.foreign[name] = has_context(self.cli('show interface features ' + name))
        managed = [name for name in found
                   if name not in self.exclude and name not in wireguard
                   and (name in self.owned or not self.foreign.get(name))]
        current_pool = pool(self.cli('show nat44 ei addresses'))
        current_registered = set(registered(self.cli('show nat44 ei interface address')))
        current_tables = tables(self.cli('show ip table'))
        # Exits gone (deleted, or no longer an exit): their context, pool, loopback and table go too.
        for name in [n for n in self.owned if n not in managed]:
            self.release(name, self.owned[name], name in live, current_pool, current_tables, live)
            del self.owned[name]
        if len(managed) >= 2 or any(name in self.owned for name in managed):
            for name in managed:
                self.ensure(name, addresses[name], current_pool, current_registered, current_tables, live)
        self.signature, self.checked = signature, now
        self.state = {'status': 'ready' if self.owned else 'single',
                      'exits': {name: {'table': value['table'], 'address': value.get('address')}
                                for name, value in sorted(self.owned.items())}}
        unmanaged = sorted(set(found) - set(managed))
        if unmanaged:
            self.state['unmanaged'] = unmanaged
        return self.state

    def free_table(self, current_tables, current_pool, live):
        # Also the tables other pool addresses are bound to (wg1's context, say).
        taken = (current_tables | {value['table'] for value in self.owned.values()}
                 | {table for table in current_pool.values() if table is not None})
        n = self.base
        while n in taken or 'loop%d' % n in live:
            n += 1
        return n

    def ensure(self, name, address, current_pool, current_registered, current_tables, live):
        value = self.owned.get(name)
        if value is None:
            value = self.owned[name] = {'table': self.free_table(current_tables, current_pool, live), 'applied': False}
        n = value['table']
        loop = 'loop%d' % n
        if name in current_registered:
            # Its address leaves the pool with the registration.
            self.cli(f'nat44 ei add interface address {name} del')
            current_registered.discard(name)
            if address and current_pool.get(address, -1) is None:
                current_pool.pop(address)
        if n not in current_tables:
            self.cli(f'ip table add {n}')
            current_tables.add(n)
        if loop not in live:
            self.cli(f'create loopback interface instance {n}')
            self.cli(f'set interface ip table {loop} {n}')
            self.cli(f'set interface state {loop} up')
            self.cli(f'ip route add 0.0.0.0/0 table {n} via ip4-lookup-in-table 0')
            live[loop] = (True, [])
        # The table's pool is the exit's address now, or empty while it has none.
        for a, t in list(current_pool.items()):
            if t == n and a != address:
                self.cli(f'nat44 ei add address {a} tenant-vrf {n} del')
                current_pool.pop(a)
        if address and current_pool.get(address, -1) != n:
            self.cli(f'nat44 ei add address {address} tenant-vrf {n}')
            current_pool[address] = n
            self.cli(f'nat44 ei pool receive {address} {name}')
        if not value.get('applied'):
            # Enabling it twice would put the context's nodes twice on the exit's chain.
            if not has_context(self.cli('show interface features ' + name)):
                self.cli(f'nat44 ei context {name} {loop}')
            value['applied'] = True
        value['address'] = address

    def release(self, name, value, exists, current_pool, current_tables, live):
        n = value['table']
        loop = 'loop%d' % n
        if exists and value.get('applied'):
            self.cli(f'nat44 ei context {name} {loop} del')
        for a, t in list(current_pool.items()):
            if t == n:
                self.cli(f'nat44 ei add address {a} tenant-vrf {n} del')
                current_pool.pop(a)
        if loop in live:
            self.cli(f'ip route del 0.0.0.0/0 table {n} via ip4-lookup-in-table 0')
            self.cli(f'delete loopback interface intfc {loop}')
        if n in current_tables:
            self.cli(f'ip table del {n}')

    def saved(self):
        return {'generation': self.generation,
                'exits': {name: {'table': v['table'], 'address': v.get('address')} for name, v in self.owned.items()}}
