"""VPN IPv6 pool: one preferred consumed prefix drives the host address, NAT66,
the IPsec pool file and the pool routes."""
import ipaddress as ip
import json
from pathlib import Path
import re
import runpy
import subprocess
import time


def shared_tool(name):
    """Another tool's file: next to this package when installed, tools/ in the source tree."""
    here = Path(__file__).resolve().parent
    for root in here.parents:
        for candidate in (root / name, root / 'tools' / name):
            if candidate.is_file():
                return str(candidate)
    raise FileNotFoundError(name)


class VpnPool:
    def __init__(self, config, cli, saved=None):
        saved = saved or {}
        self.config, self.cli = config, cli
        self.pool = saved.get('pool_prefix')
        self.reload_pending = bool(config.get('ipsec_reload_command'))
        self.pool_routes = saved.get('ipsec_routes', [])
        self.pool_gateway = saved.get('ipsec_gateway')
        self.pool_interface = saved.get('ipsec_interface')
        self.host_address = saved.get('host_address')
        self.host_pool_routes = saved.get('ipsec_host_routes', {})
        self.host_pool_installed = False
        self.pools = runpy.run_path(shared_tool('ipsec/ipsec-prefix-sync.py')) if config.get('ipsec_config') else None
        self.nat66 = None
        if config.get('nat66_policy_file'):
            policy = json.loads(Path(config['nat66_policy_file']).read_text())
            if policy['interface'] != 'wg0' or not str(policy['state_file']).startswith('/run/'):
                raise ValueError('Invalid wg0 NAT66 policy')
            policy['peers'] = [str(ip.IPv6Address(value)) for value in policy['peers']]
            # The wg0 peers' prefix: the deployment's own, else the documented default.
            peers = ip.ip_network(policy.get('peer_prefix', 'fd42:1111:2222:90::/64'))
            if len(policy['peers']) != len(set(policy['peers'])) or any(
                    ip.IPv6Address(value) not in peers for value in policy['peers']):
                raise ValueError('Invalid wg0 NAT66 peer addresses')
            module = runpy.run_path(shared_tool('vpp-egress-nat.py'))
            self.nat66 = policy, module['reconcile_nat66_policy']

    def restart(self):
        """VPP lost our pool routes."""
        self.pool_routes, self.pool_gateway, self.pool_interface = [], None, None

    def sync_host_pool_routes(self, prefixes):
        gateway = self.config.get('ipsec_host_gateway')
        if not gateway:
            return
        gateway = str(ip.IPv6Address(gateway))
        interface = self.config.get('host_interface', '')
        if not re.fullmatch(r'[A-Za-z0-9_.-]{1,15}', interface):
            raise ValueError('Invalid host interface')
        desired = {prefix: [gateway, interface] for prefix in prefixes}
        # Override a Linux connected LAN /64 for proxy replies to VPN clients.
        # Reapply after process restart even when the saved plan is unchanged.
        for prefix, path in desired.items():
            if not self.host_pool_installed or self.host_pool_routes.get(prefix) != path:
                subprocess.run(['ip', '-6', 'route', 'replace', prefix, 'via', path[0],
                                'dev', path[1], 'metric', '100'],
                               check=True, capture_output=True, timeout=10)
        for prefix, path in self.host_pool_routes.items():
            if desired.get(prefix) != path:
                try:
                    subprocess.run(['ip', '-6', 'route', 'del', prefix, 'via', path[0],
                                    'dev', path[1], 'metric', '100'],
                                   check=True, capture_output=True, timeout=10)
                except subprocess.CalledProcessError as exc:
                    # Already gone: VPP restarted and recreated the host interface, or
                    # the interface itself is gone (Linux moved from a TAP to its own NIC).
                    # Retrying would fail the same way and hold back the whole pool.
                    stderr = exc.stderr or b''
                    if b'No such process' not in stderr and b'Cannot find device' not in stderr:
                        raise
        self.host_pool_routes = desired
        self.host_pool_installed = True

    def sync(self, ready, gateway, restarted):
        """`ready`: {prefix: preferred lifetime}; returns this part of the status."""
        # Keep both valid PIOs during overlap, but select a single preferred VPN pool.
        pool = self.pool if self.pool in ready else max(ready, key=ready.get, default=None)
        host_interface = self.config.get('host_interface')
        if host_interface:
            if not re.fullmatch(r'[A-Za-z0-9_.-]{1,15}', host_interface):
                raise ValueError('Invalid host interface')
            index = int(self.config.get('host_address_index', 2))
            if not 1 < index < 65535:
                raise ValueError('Invalid host address index')
            address = str(ip.ip_network(pool).network_address + index)+'/128' if pool else None
            if address != self.host_address or restarted:
                if self.host_address and self.host_address != address:
                    subprocess.run(['ip', '-6', 'addr', 'del', self.host_address, 'dev', host_interface],
                                   capture_output=True, timeout=10)
                if address:
                    subprocess.run(['ip', '-6', 'addr', 'replace', address, 'dev', host_interface, 'nodad'],
                                   check=True, capture_output=True, timeout=10)
                self.host_address = address
        if self.nat66:
            policy, reconcile = self.nat66
            def execute(lines):
                for line in lines:
                    self.cli(line)
            reconcile({'cli': self.cli, 'execute': execute}, policy['state_file'],
                      ip.ip_network(pool) if pool else None, policy['peers'])
        target = self.config.get('ipsec_config')
        if target:
            path = Path(target)
            before = path.read_text()
            leasefile = Path(self.config.get('dhcp_lease_file', '/var/lib/misc/dnsmasq.leases'))
            ranges = self.pools['pool_ranges'](ip.ip_network(pool) if pool else None,
                                         leasefile.read_text() if leasefile.exists() else '', time.time())
            after = self.pools['rewrite_config'](before, ranges)
            if self.config.get('ipsec_pool_routes'):
                # Override the connected LAN /64: VPN return traffic must reach
                # the WAN SPD instead of attempting LAN neighbour discovery.
                routes = sorted({str(prefix) for first, last in ranges
                                 for prefix in ip.summarize_address_range(first, last)})
                self.sync_host_pool_routes(routes)
                next_hop = str(ip.IPv6Address(gateway)) if gateway else None
                interface = self.config['wan_interface']
                old_path = (self.pool_gateway, self.pool_interface)
                new_path = (next_hop, interface)
                old_routes = self.pool_routes
                if next_hop:
                    for prefix in routes:
                        if prefix not in old_routes or old_path != new_path:
                            self.cli(f'ip route add {prefix} via {next_hop} {interface}')
                    for prefix in old_routes:
                        if prefix not in routes or old_path != new_path:
                            self.cli(f'ip route del {prefix} via {self.pool_gateway} {self.pool_interface}')
                    self.pool_routes, self.pool_gateway, self.pool_interface = routes, next_hop, interface
                elif old_routes:
                    for prefix in old_routes:
                        if self.pool_gateway:
                            self.cli(f'ip route del {prefix} via {self.pool_gateway} {self.pool_interface}')
                    self.pool_routes, self.pool_gateway, self.pool_interface = [], None, None
            if before != after:
                self.pools['atomic_write'](path, after)
                self.reload_pending = bool(self.config.get('ipsec_reload_command'))
            if self.reload_pending:
                subprocess.run(self.config['ipsec_reload_command'], check=True, timeout=30, capture_output=True)
                self.reload_pending = False
        self.pool = pool
        status = {'pool_prefix': pool}
        if host_interface:
            status['host_address'] = self.host_address
        if self.config.get('ipsec_pool_routes'):
            status.update(ipsec_routes=self.pool_routes, ipsec_gateway=self.pool_gateway,
                          ipsec_interface=self.pool_interface)
        if self.config.get('ipsec_host_gateway'):
            status['ipsec_host_routes'] = self.host_pool_routes
        return status
