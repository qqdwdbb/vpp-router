"""Router state synchroniser: one daemon, one VPP snapshot per pass, independent reconcilers.

Each reconciler gets its own status and retry, so a failing IPsec command never
resets the RA state and a missing PD lease never stops the IPv4 WAN follow
(compare VyOS's single vyos-hostsd aggregating per-source state, and TNSR's
per-subsystem reconciliation against the VPP dataplane).
"""
import argparse
import fcntl
import json
import logging
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import threading
import time

from . import config as configuration, migrate, snapshot as snap, vppcli
from .delegation import Delegation
from .gso import GsoFeature
from .ipsec import IpsecEndpoint
from .ipv6 import Prefixes
from .snapshot import Snapshot
from .vpnpool import VpnPool
from .wan import Controller

LOG = logging.getLogger('vpp-router-sync')
RETRYABLE = (OSError, ValueError, RuntimeError, subprocess.SubprocessError)


class Daemon:
    def __init__(self, config, cli):
        self.config, self.cli = config, cli
        self.state_path = Path(config['state_file'])
        if not str(config['state_file']).startswith('/run/'):
            raise ValueError('runtime state must be under /run')
        saved = json.loads(self.state_path.read_text()) if self.state_path.exists() else {}
        self.status = saved or None
        self.generation = saved.get('vpp_generation')
        self.failures = []
        # Default routes for vpp-firewall, so it does not query VPP for them again.
        self.routes_path = Path(config['routes_file']) if config.get('routes_file') else None
        self.routes = None
        ipv6 = config.get('ipv6') or {}
        wan = saved.get('wan') or {}
        follow = wan.get('follow', wan if 'interface' in wan else None)
        self.wan = Controller(config['wan'], cli, follow) if config.get('wan') else None
        self.ipsec = (IpsecEndpoint.from_config(config['ipsec'], config.get('wan'), ipv6.get('wan_interface'))
                      if config.get('ipsec') else None)
        # IPv6-PD is one switch: off means no PD, RA, PPPoE rebind or VPN IPv6 pool.
        enabled = bool(ipv6) and ipv6.get('enabled', True)
        self.prefixes = Prefixes(ipv6, cli, saved) if enabled else None
        self.pool = VpnPool(ipv6, cli, saved) if enabled else None
        # Downstream PD needs the upstream lease, so it rides on the same switch.
        delegate = enabled and (ipv6.get('downstream_pd') or {}).get('enabled')
        delegated = self.state_path.with_name('delegated.json')
        self.delegation = Delegation(ipv6, cli, saved, publish_path=delegated) if delegate else None
        if not delegate:
            delegated.unlink(missing_ok=True)  # /run outlives a restart that turned it off
        # Set by the installer when it creates a TAP with gso (vpp-host, Gate's TPROXY device).
        gso = (config.get('gso') or {}).get('enabled')
        self.gso = GsoFeature(cli) if gso else None

    def sync(self, now=None):
        now = time.monotonic() if now is None else now
        generation = Path(self.config['vpp_socket']).stat().st_ino
        restarted = generation != self.generation
        if restarted:
            self.generation = generation
            if self.prefixes:
                self.prefixes.restart(generation)
                self.pool.restart()
            if self.delegation:
                self.delegation.restart()
            if self.gso:
                self.gso.restart()
        snapshot = Snapshot(self.cli, generation)
        status = dict(self.status or {}, vpp_generation=generation)
        failures = []
        def attempt(name, action, on_failure=None):
            try:
                return action()
            except RETRYABLE as exc:
                failures.append(exc)
                LOG.warning('%s reconciliation deferred (%s); retrying', name, type(exc).__name__)
                if on_failure:
                    on_failure()
                return None
        if self.gso:
            # First: until it is on, GSO packets to an interface without it are lost.
            attempt('feature gso', lambda: self.gso.sync(snapshot))
        if self.routes_path:
            attempt('routes', lambda: self.publish_routes(snapshot))
        # IPv4 WAN follow first: it rewrites router.env, which names the IPsec endpoints.
        wan = {}
        if self.wan:
            def follow_failed():
                self.wan.state = dict(self.wan.state, status='retrying')
            wan6 = (self.config.get('ipv6') or {}).get('wan_interface')
            attempt('WAN', lambda: self.wan.sync(snapshot, wan6), follow_failed)
            wan['follow'] = self.wan.state
        if self.ipsec:
            wan['ipsec'] = attempt('IPsec', lambda: self.ipsec.sync(snapshot)) or {'status': 'retrying'}
        if wan:
            status['wan'] = wan
        if self.prefixes:
            def ipv6():
                ready, gateway = self.prefixes.sync(snapshot, now)
                return dict(self.pool.sync(ready, gateway, restarted), managed=self.prefixes.managed,
                            wan_prefixes=sorted(self.prefixes.wan_prefixes or ()))
            result = attempt('IPv6-PD', ipv6, self.prefixes.published.clear)
            if result is not None:
                status.update(result)
        if self.delegation:
            result = attempt('DHCPv6-PD server', lambda: self.delegation.sync(snapshot, now))
            if result is not None:
                status['delegation'] = result
        self.failures = failures
        return self.save_status(status)

    def publish_routes(self, snapshot):
        """Write table 0's default-route interfaces when they change.

        pid and the CLI socket's inode let a reader tell a file from a stopped
        synchroniser or an earlier VPP run, and query VPP itself then.
        """
        routes = {'pid': os.getpid(), 'cli_socket': self.config['vpp_socket'], 'cli_inode': snapshot.generation,
                  'default4': snap.default_interfaces(snapshot.default4, 4),
                  'default6': snap.default_interfaces(snapshot.default6, 6)}
        if routes == self.routes:
            return
        temporary = self.routes_path.with_suffix('.tmp')
        self.routes_path.parent.mkdir(parents=True, exist_ok=True)
        temporary.write_text(json.dumps(routes) + '\n')
        temporary.chmod(0o644)
        temporary.replace(self.routes_path)
        self.routes = routes

    def save_status(self, status):
        # Volatile state changes only; lease polling never writes /var/lib.
        encoded = json.dumps(status, sort_keys=True)
        if self.status != json.loads(encoded):
            self.state_path.parent.mkdir(parents=True, exist_ok=True)
            temporary = self.state_path.with_suffix('.tmp')
            temporary.write_text(encoded + '\n')
            temporary.chmod(0o600)
            temporary.replace(self.state_path)
            self.status = json.loads(encoded)
            LOG.info('State updated: WAN %s, VPN pool prefix %s',
                     (status.get('wan') or {}).get('follow', {}).get('interface'), status.get('pool_prefix'))
        return self.status


def vpp_cli(socket):
    connection = vppcli.Cli(socket, timeout=5)
    def cli(command):
        output = connection(command)
        if re.search(r'unknown input|failed|error:|invalid', output, re.I):
            raise RuntimeError('VPP operation failed')
        return output
    return cli


def run(path):
    config = configuration.validate(configuration.load(path))
    logging.basicConfig(level=logging.INFO)
    stopping = threading.Event()
    def stop(*unused):
        stopping.set()
    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    lockpath = Path(config['state_file']).with_suffix('.lock')
    lockpath.parent.mkdir(parents=True, exist_ok=True)
    with lockpath.open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        config.setdefault('vpp_socket', '/run/vpp/cli.sock')
        daemon = Daemon(config, vpp_cli(config['vpp_socket']))
        while not stopping.is_set():
            try:
                daemon.sync()
            except RETRYABLE:
                # Reading the VPP socket itself failed; reconcilers log their own.
                LOG.warning('VPP unavailable; retrying')
            stopping.wait(config.get('interval_seconds', 2))


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if argv[:1] == ['migrate']:
        return migrate.main(argv[1:])
    if argv[:1] == ['convert-config']:
        parser = argparse.ArgumentParser(prog='router-sync.py convert-config',
                                         description='Print the sectioned form of a (possibly old) configuration')
        parser.add_argument('config', type=Path)
        args = parser.parse_args(argv[1:])
        print(json.dumps(configuration.load(args.config), indent=2))
        return None
    parser = argparse.ArgumentParser(prog='router-sync.py', description=__doc__,
                                     epilog='Subcommands: migrate, convert-config.')
    parser.add_argument('--config', type=Path, required=True)
    args = parser.parse_args(argv)
    return run(args.config)
