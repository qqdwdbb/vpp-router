"""WAN follow: move WAN-bound configuration to the interface the IPv4 default uses.

Level-triggered like VyOS's commit pipeline: each pass derives the desired
state from VPP's live routes/addresses plus the configuration files and only
acts when that input changed (a signature of the observed values and the files'
identities). A failed pass keeps the old signature and is retried.
"""
from pathlib import Path
import re
import subprocess
import time

from . import migrate, snapshot as snap


def file_identity(path):
    try:
        stat = path.stat()
    except FileNotFoundError:
        return None
    return stat.st_ino, stat.st_mtime_ns, stat.st_size


class Controller:
    """Move WAN-bound configuration to the interface the IPv4 default uses."""

    WATCHED = ('router.env', 'router.vpp', 'firewall.json', 'wireguard/wireguard.json', 'egress-gate.json')

    def __init__(self, config, cli, saved=None, run=None):
        self.config, self.cli = config, cli
        self.run = run or (lambda *args, **kwargs: subprocess.run(*args, **kwargs))
        self.conf = Path(config['config_dir'])
        self.state = saved or {}
        self.generation = None
        self.applied = None

    def command(self, *args):
        return self.run(list(args), check=True, capture_output=True, timeout=20)

    def signature(self, *observed):
        return observed + tuple(file_identity(self.conf / name) for name in self.WATCHED)

    def sync(self, snapshot, wan6=None):
        previous = migrate.old_interface(self.conf)
        current = snap.default4_interface(snapshot.default4, previous)
        usable = snap.usable_ipv4(snap.up_addresses(snapshot.addresses, current)) if current else []
        if not usable:
            self.state = dict(self.state, status='waiting-for-wan')
            return self.state
        # A deleted interface is absent from the new snapshot. Its last known
        # addresses still identify fixed-source tunnels that used that WAN.
        old_addresses = set(snap.up_addresses(snapshot.addresses, previous)) if previous else set()
        if (previous not in snap.interfaces(snapshot.addresses)
                and self.state.get('interface') == previous):
            old_addresses |= set(self.state.get('addresses', []))
        signature = self.signature(snapshot.generation, previous, current, tuple(usable),
                                   tuple(sorted(old_addresses)), wan6)
        if signature == self.applied:
            return self.state
        mode = 'pppoe' if current.startswith('pppoe') else 'dhcp'
        def plan():
            return migrate.plan(self.conf, current, mode, old_addresses=old_addresses,
                                      move_pd=False, rewrite_exec=False, move_env=True, wan6=wan6)
        files = plan()
        units = []
        for path in files:
            unit = {'firewall.json': self.config.get('firewall_unit'),
                    'wireguard.json': self.config.get('wireguard_unit')}.get(Path(path).name)
            if unit and unit not in units:
                units.append(unit)
        if files:
            try:
                if units:
                    self.command('systemctl', 'stop', *units)
                # Plan again after stopping the writers; the snapshot stays fixed.
                files = plan()
                backup = Path(self.config['state_dir']) / ('backup-' + str(time.time_ns()))
                migrate.apply(files, backup)
            finally:
                if units:
                    self.command('systemctl', 'restart', *units)
        if self.generation != snapshot.generation or self.state.get('interface') != current:
            self.ensure_listeners(current)
            self.generation = snapshot.generation
        self.state = dict(interface=current, addresses=usable, status='ready')
        # Our own writes changed the watched files; the next pass plans once
        # more (a no-op) and records the settled signature.
        self.applied = None if files else signature
        return self.state

    def ensure_listeners(self, current):
        """Re-point the primary WAN's IKE punt and NAT identities at `current` (live only)."""
        root = self.conf / 'router.vpp'
        if not root.exists():
            return
        text = root.read_text()
        primary = re.search(r'^ip punt redirect rx (\S+) via \S+ tap\d+\s*$', text, re.M)
        primary = primary[1] if primary else None
        commands = []
        for line in text.splitlines():
            match = re.fullmatch(r'ip punt redirect rx (\S+) via (\S+) (tap\d+)', line.strip())
            if match and match[1] == primary:
                commands.append(f'ip punt redirect rx {current} via {match[2]} {match[3]}')
                break
        for line in text.splitlines():
            match = re.fullmatch(r'(nat44 (?:ei )?add identity mapping external) (\S+) (.+)', line.strip())
            if match and match[2] == primary:
                commands.append(f'{match[1]} {current} {match[3]}')
        for line in dict.fromkeys(commands):
            self.cli(line)
