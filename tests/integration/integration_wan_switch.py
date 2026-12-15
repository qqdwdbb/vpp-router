#!/usr/bin/env python3
"""Real PPPoE/DHCP switching on private VPP, WAN/LAN namespaces and test peers.

No physical interfaces, host routes or installed services are changed. The IKE
probe checks the 500/4500 control path with UDP responders, not authentication.
"""
import argparse
import json
import os
from pathlib import Path
import re
import runpy
import shlex
import signal
import shutil
import subprocess
import sys
import time

SOURCE = Path(__file__).resolve().parents[2]


def run(*args, **kwargs):
    result = subprocess.run(args, capture_output=True, text=True, timeout=20, **kwargs)
    if result.returncode:
        raise RuntimeError(f'{args[0]} failed: {result.stderr.strip()}')
    return result.stdout


def function(name):
    source = (SOURCE / 'deploy/install/vpp-router-install.sh').read_text()
    begin = source.index(name + '() {')
    return source[begin:source.index('\n}', begin) + 2]


def wait(test, label, seconds=35):
    end = time.monotonic() + seconds
    last = None
    while time.monotonic() < end:
        try:
            if test():
                return
        except (OSError, RuntimeError, subprocess.SubprocessError) as exc:
            last = type(exc).__name__
        time.sleep(.5)
    raise RuntimeError(f'{label} timed out ({last})')


ECHO = '''
import socket,sys,threading
def serve(port):
 s=socket.socket(socket.AF_INET6 if ':' in sys.argv[1] else socket.AF_INET,socket.SOCK_DGRAM);s.bind((sys.argv[1],port))
 while True:
  data,peer=s.recvfrom(4096);s.sendto(data,peer)
for port in sys.argv[2:]:threading.Thread(target=serve,args=(int(port),),daemon=True).start()
threading.Event().wait()
'''
QUERY = '''
import socket,sys
s=socket.socket(socket.AF_INET6 if ':' in sys.argv[1] else socket.AF_INET,socket.SOCK_DGRAM);s.settimeout(2)
payload=bytes(4)+b'wan-switch-control-probe'*3
s.sendto(payload,(sys.argv[1],int(sys.argv[2])))
data,peer=s.recvfrom(4096)
assert data==payload and peer[:2]==(sys.argv[1],int(sys.argv[2]))
print('UDP response verified')
'''


class Lab:
    def __init__(self, root, args):
        self.root, self.args = root, args
        self.conf = root / 'config'
        (self.conf / 'wireguard').mkdir(parents=True)
        self.names = {role: f'wan-switch-{role}-{os.getpid()}' for role in ('vpp', 'isp', 'lan', 'ike')}
        self.processes = []
        self.clients = []
        self.units = []
        self.vpp = None
        self.mode = None
        self.snap = runpy.run_path(str(SOURCE / 'deploy/sync/routersync/snapshot.py'))
        self.report = []

    def spawn(self, label, command):
        stream = (self.root / (label + '.log')).open('a')
        child = subprocess.Popen(command, stdout=stream, stderr=subprocess.STDOUT, start_new_session=True)
        stream.close()
        self.processes.append(child)
        return child

    def stop(self, child):
        if child is None or child.poll() is not None:
            return
        try:
            os.killpg(child.pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
        try:
            child.wait(10)
        except subprocess.TimeoutExpired:
            os.killpg(child.pid, signal.SIGKILL)
            child.wait(5)

    def ns(self, role, *command, **kwargs):
        return run('ip', 'netns', 'exec', self.names[role], *command, **kwargs)

    def cli(self, command):
        output = run(str(self.args.vppctl), '-s', str(self.root / 'cli.sock'), command)
        if re.search(r'unknown input|error:|failed|invalid', output, re.I):
            raise RuntimeError('Private VPP command failed: ' + command.split()[0])
        return output

    def write_json(self, path, document):
        path.write_text(json.dumps(document, indent=2) + '\n')
        path.chmod(0o600)

    def setup(self):
        for ns in self.names.values():
            run('ip', 'netns', 'add', ns)
            run('ip', '-n', ns, 'link', 'set', 'lo', 'up')
        for vpp_name, other, role in [('wan-v', 'srv0', 'isp'), ('lan-v', 'cli0', 'lan')]:
            run('ip', 'netns', 'exec', self.names['vpp'], 'ip', 'link', 'add', vpp_name,
                'type', 'veth', 'peer', 'name', other)
            run('ip', '-n', self.names['vpp'], 'link', 'set', other, 'netns', self.names[role])
            run('ip', '-n', self.names['vpp'], 'link', 'set', vpp_name, 'up')
            run('ip', '-n', self.names[role], 'link', 'set', other, 'up')
        run('ip', '-n', self.names['isp'], 'addr', 'add', '198.18.91.1/24', 'dev', 'srv0')
        run('ip', '-n', self.names['isp'], 'addr', 'add', '198.18.255.1/32', 'dev', 'lo')
        run('ip', '-n', self.names['lan'], 'addr', 'add', '198.18.94.2/24', 'dev', 'cli0')
        run('ip', '-n', self.names['lan'], 'route', 'add', 'default', 'via', '198.18.94.1')
        options = self.root / 'pppd-options'
        options.write_text('noauth\nnoipdefault\nnodefaultroute\nmtu 1492\nmru 1492\n+ipv6\n')
        self.spawn('pppoe-server', ['ip', 'netns', 'exec', self.names['isp'], 'pppoe-server',
                   '-I', 'srv0', '-L', '198.18.92.1', '-R', '198.18.92.10', '-N', '4',
                   '-C', 'wan-switch-lab', '-F', '-O', str(options)])
        self.start_dhcp('198.18.91.10')
        self.spawn('lan-echo', ['ip', 'netns', 'exec', self.names['lan'], sys.executable,
                   '-u', '-c', ECHO, '198.18.94.2', '9000'])
        server_private = run('wg', 'genkey').strip()
        server_public = run('wg', 'pubkey', input=server_private).strip()
        peer_private = run('wg', 'genkey').strip()
        peer_public = run('wg', 'pubkey', input=peer_private).strip()
        run('ip', '-n', self.names['isp'], 'link', 'add', 'wg-peer', 'type', 'wireguard')
        self.ns('isp', 'wg', 'set', 'wg-peer', 'private-key', '/dev/stdin', 'peer', server_public,
                'allowed-ips', '198.18.93.1/32', 'persistent-keepalive', '1', input=peer_private + '\n')
        run('ip', '-n', self.names['isp'], 'addr', 'add', '198.18.93.2/24', 'dev', 'wg-peer')
        run('ip', '-n', self.names['isp'], 'link', 'set', 'wg-peer', 'up')
        self.server_public = server_public
        self.write_json(self.conf / 'wireguard/wireguard.json', {'configs': [{
            'name': 'switch-lab', 'instance': 100, 'enabled': True, 'private_key': server_private,
            'source': '198.18.91.10', 'source_interface': 'host-wan-v', 'listen_port': 51820,
            'mtu': 1420, 'addresses': ['198.18.93.1/24'], 'peers': [{
                'public_key': peer_public, 'allowed_ips': ['198.18.93.2/32'], 'keepalive': 1}]}]})
        self.write_json(self.conf / 'firewall.json', {'wan_interfaces': ['host-wan-v'],
            'ipv6_firewall': False, 'ports': [], 'forwards': [{'id': 1, 'name': 'lab-echo',
            'protocol': 'udp', 'interface': 'host-wan-v', 'external_port': 19000,
            'internal_ip': '198.18.94.2', 'internal_port': 9000}], 'next_id': 2})
        wrapper = self.root / 'vppctl'
        wrapper.write_text('#!/bin/sh\nexec ' + shlex.quote(str(self.args.vppctl)) + ' -s ' +
                           shlex.quote(str(self.root / 'cli.sock')) + ' "$@"\n')
        wrapper.chmod(0o700)
        self.wrapper = wrapper
        self.alias_script = self.root / 'ipsec-addresses.sh'
        self.alias_script.write_text('set -euo pipefail\n' + function('ipsec_ns') + '\n' +
            f'. {shlex.quote(str(self.conf / "router.env"))}\n' +
            f'IPSEC_NS={self.names["ike"]}; IPSEC_WAN=$WAN_INTERFACE; VPPCTL={shlex.quote(str(wrapper))}\n' +
            'log(){ :; }\nipsec_ns 0\n')

    def start_dhcp(self, address):
        lease = self.root / 'dhcp.leases'
        lease.unlink(missing_ok=True)
        self.dhcp = self.spawn('dhcp-server', ['ip', 'netns', 'exec', self.names['isp'], 'dnsmasq',
            '--keep-in-foreground', '--conf-file=/dev/null', '--port=0', '--interface=srv0',
            '--bind-interfaces', '--dhcp-authoritative', '--dhcp-range=' + address + ',' + address + ',255.255.255.0,2m',
            '--dhcp-option=3,198.18.91.1', '--dhcp-leasefile=' + str(lease), '--user=root'])

    def generate(self, mode, ipv6=False):
        script = '\n'.join(function(name) for name in ('wan_if', 'wan_l3', 'gen_router_vpp', 'gen_ipsec_vpp'))
        setup = f'''
set -euo pipefail
N_KIND=(afp afp); N_IF=(wan-v lan-v); V_NAME=(host-wan-v host-lan-v)
SEL=(0 1); LAN=(1); WAN_NIC=0; SINGLE=0; WAN_TRUNK=0; WAN_VLAN=1; LAN_VLAN=1
WAN_MODE={mode}; LAN_CIDR=198.18.94.1/24; HOST_CIDR=; LAN_ULA=; IPV6_PD={int(ipv6)}
NAT_MODE=ei; HAIRPIN=0; IPSEC={int(not ipv6)}; IPSEC_NS={self.names['ike']}; IPSEC_TAP_ID=2082
PPPOE_IF=pppoe0; PPPOE_USER=lab; PPPOE_PASS=lab; STATE={self.root}
stable_mac(){{ echo 02:00:00:94:00:01; }}
nat44(){{ echo 'nat44 ei'; }}
'''
        output = run('bash', '-c', script + '\n' + setup + '\ngen_router_vpp')
        (self.conf / 'router.vpp').write_text(output)
        wan = 'pppoe0' if mode == 'pppoe' else 'host-wan-v'
        ipsec = 'IPSEC=0\n' if ipv6 else f'IPSEC=1\nIPSEC_WAN={wan}\nIPSEC_WAN6={wan}\n'
        (self.conf / 'router.env').write_text(f'WAN_INTERFACE={wan}\n' + ipsec)
        plugins = self.args.vpp.parent.parent / 'lib/vpp-router/vpp_plugins'
        config = self.root / 'vpp.conf'
        config.write_text(f'''unix {{ nodaemon runtime-dir {self.root} cli-listen {self.root}/cli.sock startup-config {self.conf}/router.vpp }}
api-segment {{ prefix wanswitch{os.getpid()} }}
socksvr {{ socket-name {self.root}/api.sock }}
statseg {{ socket-name {self.root}/stats.sock size 16M page-size 4k }}
memory {{ main-heap-size 256M main-heap-page-size 4k }}
buffers {{ buffers-per-numa 8192 page-size 4k }}
plugins {{ path {plugins} plugin default {{ disable }}
 plugin af_packet_plugin.so {{ enable }} plugin ping_plugin.so {{ enable }} plugin tap_plugin.so {{ enable }}
 plugin nat44_ei_plugin.so {{ enable }} plugin dhcp_plugin.so {{ enable }}
 plugin wireguard_plugin.so {{ enable }} plugin acl_plugin.so {{ enable }}
 plugin pppoeclient_plugin.so {{ enable }} plugin ipsec_ike_punt_plugin.so {{ enable }} }}
''')
        return config, wan

    def current_address(self, wan):
        return next(iter(self.snap['up_addresses'](self.cli('show interface address'), wan, 4)), '')

    def start_unit(self, name, binary, extra):
        unit = f'wan-switch-{name}-{os.getpid()}.service'
        self.units.append(unit)
        command = [str(binary), '--api-socket', str(self.root / 'api.sock'),
                   '--socket', str(self.root / (name + '.sock')), '--vpp-unit', 'vpp-router.service', *extra]
        if name == 'firewall':
            command += ['--routes-file', str(self.root / 'routes.json')]
        Path('/run/systemd/system', unit).write_text('[Service]\nType=exec\nExecStart=' + shlex.join(command) + '\n')
        run('systemctl', 'daemon-reload')
        run('systemctl', 'start', unit)
        return unit

    def firewall(self, action=None, body=None):
        url = 'http://localhost/firewall' + ('/' + action if action else '')
        command = ['curl', '--silent', '--show-error', '--unix-socket', str(self.root / 'firewall.sock')]
        if action:
            command += ['-X', 'POST', '-H', 'Content-Type: application/json', '--data', json.dumps(body or {})]
        value = json.loads(run(*command, url))
        if value.get('error'):
            raise RuntimeError('firewall ' + str(action) + ': ' + value['error'])
        return value

    def start_clients(self):
        units = {}
        units['wireguard_unit'] = self.start_unit('wireguard', self.args.wireguard,
            ['--config-dir', str(self.conf / 'wireguard'), '--exits-file', str(self.root / 'exits.json')])
        # Not restarted by router-sync: vpp-firewall follows the WAN itself.
        self.start_unit('firewall', self.args.firewall, ['--config', str(self.conf / 'firewall.json')])
        pd = self.root / 'router-sync.json'
        self.write_json(pd, dict(vpp_socket=str(self.root / 'cli.sock'),
            state_file=f'/run/wan-switch-pd-{os.getpid()}/state.json', interval_seconds=1,
            routes_file=str(self.root / 'routes.json'),
            wan=dict(config_dir=str(self.conf), state_dir=f'/run/wan-switch-pd-{os.getpid()}/wan',
                     on_change=['sh', '-c', 'echo "$REASON $PREVIOUS_WAN $WAN" >>' + shlex.quote(str(self.root / 'hook.log'))],
                     **units),
            ipsec=dict(command=['bash', str(self.alias_script)]),
            ipv6=dict(enabled=False, wan_interface=self.wan, lan_interface='loop0', prefix_group='wan-pd',
                      withdraw_seconds=12, ra_max_interval_seconds=10)))
        self.clients.append(self.spawn('router-sync', [sys.executable,
            str(SOURCE / 'deploy/sync/router-sync.py'), '--config', str(pd)]))
        self.spawn('interfaces', [str(self.args.interfaces), '--api-socket', str(self.root / 'api.sock'),
            '--cli-file', str(self.conf / 'router.vpp'), '--socket', str(self.root / 'interfaces.sock'),
            '--state-dir', str(self.root / 'panel-state'), '--confirm', '120s',
            '--router-env', str(self.conf / 'router.env'), '--pd-sync', str(pd), '--pd-sync-unit', '',
            '--vpp-unit', ''])
        wait(lambda: (self.root / 'interfaces.sock').exists(), 'panel API')
        # The forward written on the primary WAN becomes @wan once and then follows it.
        rules = self.conf / 'firewall.json'
        wait(lambda: json.loads(rules.read_text()).get('wan_role_migrated'), 'firewall @wan migration')
        assert json.loads(rules.read_text())['forwards'][0]['interface'] == '@wan', rules.read_text()

    def panel(self, action, body=None):
        result = run('curl', '--silent', '--show-error', '--unix-socket', str(self.root / 'interfaces.sock'),
                     '-X', 'POST', '-H', 'Content-Type: application/json', '--data', json.dumps(body or {}),
                     'http://localhost/interfaces/' + action)
        value = json.loads(result)
        if value.get('error'):
            raise RuntimeError('Panel ' + action + ': ' + value['error'])
        return value

    def start(self):
        config, self.wan = self.generate('dhcp')
        self.vpp = self.spawn('vpp', ['ip', 'netns', 'exec', self.names['vpp'], str(self.args.vpp), '-c', str(config)])
        wait(lambda: self.current_address(self.wan), 'DHCP address')
        self.start_clients()
        self.verify('dhcp-initial')

    def switch(self, mode, rollback=False):
        if mode == 'pppoe':
            self.panel('create', dict(kind='pppoe', parent='host-wan-v', username='lab', password='lab', ipv6=False))
            self.wan = 'pppoe0'
        else:
            self.panel('delete', dict(interface='pppoe0'))
            self.wan = 'host-wan-v'
        wait(lambda: self.current_address(self.wan), mode + ' address')
        self.verify(mode + ('-before-rollback' if rollback else '-panel'))
        self.panel('rollback' if rollback else 'confirm')
        if rollback:
            self.wan = 'host-wan-v' if mode == 'pppoe' else 'pppoe0'
            wait(lambda: self.current_address(self.wan), 'rollback address')
            self.verify(mode + '-rolled-back')

    def verify(self, label):
        address = self.current_address(self.wan)
        wait(lambda: json.loads((self.conf / 'wireguard/wireguard.json').read_text())['configs'][0]['source'] == address,
             'WireGuard source follow ' + label)
        self.ns('isp', 'wg', 'set', 'wg-peer', 'peer', self.server_public, 'endpoint', address + ':51820')
        wait(lambda: self.ns('isp', 'ping', '-c', '1', '-W', '1', '198.18.93.1'), 'WireGuard ' + label)
        wait(lambda: self.ns('lan', 'ping', '-c', '1', '-W', '1', '198.18.255.1'), 'LAN NAT ' + label)
        wait(lambda: self.ns('isp', sys.executable, '-c', QUERY, address, '19000'), 'port forward ' + label)
        wait(lambda: address + '/32' in run('ip', '-n', self.names['ike'], '-4', 'addr', 'show'),
             'automatic IPsec WAN alias ' + label)
        ike = self.spawn('ike-echo', ['ip', 'netns', 'exec', self.names['ike'], sys.executable,
                         '-u', '-c', ECHO, address, '500', '4500'])
        try:
            # Force a fresh resolution: a warm ARP cache masks the /32 bug.
            subprocess.run(['ip', '-n', self.names['ike'], 'neigh', 'del', '10.63.40.1', 'dev', 'host-wan-v'], capture_output=True)
            for port in ('500', '4500'):
                wait(lambda: self.ns('isp', sys.executable, '-c', QUERY, address, port), 'IKE control ' + port)
            neighbors = run('ip', '-n', self.names['ike'], 'neigh')
            assert '10.63.40.1' in neighbors and 'FAILED' not in neighbors
        finally:
            self.stop(ike)
        rules = json.loads((self.conf / 'firewall.json').read_text())
        assert rules['forwards'][0]['interface'] == '@wan', 'firewall.json was rewritten'
        # The site hook saw this WAN, and both IKE punts point at it.
        wait(lambda: (self.root / 'hook.log').read_text().split()[-1] == self.wan, 'WAN hook ' + label)
        for family in ('ip', 'ip6'):
            assert re.search(r'rx ' + re.escape(self.wan) + r' via', self.cli(f'show {family} punt redirect')), family
        assert self.firewall()['primary'] == self.wan
        routes = json.loads((self.root / 'routes.json').read_text())
        assert routes['default4'] == [self.wan], routes
        store = json.loads((self.conf / 'wireguard/wireguard.json').read_text())['configs'][0]
        assert store['source'] == address and store['source_interface'] == self.wan
        self.report.append(dict(phase=label, wan=self.wan, address=address,
                                wireguard=True, lan_nat=True, port_forward=True, ike_control=True))
        print(json.dumps(self.report[-1]), flush=True)

    def renew_dhcp(self):
        self.stop(self.dhcp)
        self.start_dhcp('198.18.91.11')
        self.cli('set dhcp client del intfc host-wan-v')
        self.cli('set dhcp client intfc host-wan-v hostname wan-switch')
        wait(lambda: self.current_address('host-wan-v') == '198.18.91.11', 'DHCP new lease')
        # The managers keep running: no VPP or WireGuard daemon restart.
        self.verify('dhcp-address-change')

    def ppp(self):
        links = self.ns('isp', 'ip', '-o', 'link', 'show', 'type', 'ppp')
        names = re.findall(r'^\d+: ([^:@]+)', links, re.M)
        if len(names) != 1:
            raise RuntimeError('no single PPP session')
        return names[0]

    def lan_addresses(self, prefix):
        text = self.ns('lan', 'ip', '-6', '-o', 'addr', 'show', 'dev', 'cli0', 'scope', 'global')
        return {match[0]: 'deprecated' in match[1] for match in re.findall(r'inet6 (\S+)/64 (.*)', text)
                if match[0].startswith(prefix)}

    def ipv6_pppoe(self):
        """IPv6-PD over PPPoE: SLAAC on the LAN, session rebind, prefix change."""
        config, self.wan = self.generate('pppoe', ipv6=True)
        (self.root / 'pd-prefix').write_text('2001:db8:4500::/56\n')
        self.ns('isp', 'ip', '-6', 'addr', 'add', '2001:db8:ff::1/128', 'dev', 'lo')
        for key, value in (('accept_ra', '1'), ('autoconf', '1'), ('disable_ipv6', '0')):
            self.ns('lan', 'sysctl', '-qw', f'net.ipv6.conf.cli0.{key}={value}')
        self.vpp = self.spawn('vpp', ['ip', 'netns', 'exec', self.names['vpp'], str(self.args.vpp), '-c', str(config)])
        wait(lambda: self.current_address('pppoe0'), 'PPPoE IPv4')
        server = [None]
        def serve():
            link = self.ppp()
            self.ns('isp', 'ip', '-6', 'route', 'replace', '2001:db8:4500::/48', 'dev', link)
            self.ns('isp', 'ip', '-6', 'route', 'replace', '2001:db8:4600::/48', 'dev', link)
            self.stop(server[0])
            (self.root / 'pd-ready').unlink(missing_ok=True)
            server[0] = self.spawn('pd-server', ['ip', 'netns', 'exec', self.names['isp'], sys.executable,
                str(SOURCE / 'tests/integration/integration_vrouter_ipv6_pd.py'), '--serve-on', str(self.root), link])
            wait(lambda: (self.root / 'pd-ready').exists(), 'PD server')
        wait(lambda: 'ipv6cp-link-local local fe80' in self.cli('show pppoe client detail'), 'IPv6CP')
        serve()
        pd = self.root / 'router-sync.json'
        state = Path(f'/run/wan-switch-pd-{os.getpid()}/state.json')
        self.write_json(pd, dict(vpp_socket=str(self.root / 'cli.sock'), state_file=str(state),
            interval_seconds=1, routes_file=str(self.root / 'routes.json'),
            wan=dict(config_dir=str(self.conf), state_dir=str(state.parent / 'wan')),
            ipv6=dict(enabled=True, pppoe_pd=True, wan_interface='pppoe0', lan_interface='loop0',
                      pd_hint_file=str(self.root / 'pd-hint.json'),
                      prefix_group='wan-pd', withdraw_seconds=12, ra_max_interval_seconds=10,
                      deprecate_seconds=40, deprecate_max_seconds=40, deprecate_refresh_seconds=15)))
        self.clients.append(self.spawn('router-sync', [sys.executable, str(SOURCE / 'deploy/sync/router-sync.py'),
                                                   '--config', str(pd)]))
        def check(label, prefix):
            wait(lambda: any(not old for old in self.lan_addresses(prefix).values()), 'LAN SLAAC ' + label, 90)
            address = next(a for a, old in self.lan_addresses(prefix).items() if not old)
            wait(lambda: self.ns('lan', 'ping', '-6', '-c', '1', '-W', '1', '-I', address, '2001:db8:ff::1'),
                 'LAN IPv6 forwarding ' + label)
            status = json.loads(state.read_text())
            assert status['wan']['follow']['interface'] == 'pppoe0', status
            self.report.append(dict(phase=label, prefix=prefix, lan_address=address,
                                    pool=status.get('pool_prefix'), wan=status['wan']['follow']['status']))
            print(json.dumps(self.report[-1]), flush=True)
            return address
        lan = check('ipv6-pppoe-initial', '2001:db8:4500:')
        self.ipv6_firewall(lan)
        wait(lambda: (self.root / 'pd-hint.json').exists() and
             json.loads((self.root / 'pd-hint.json').read_text())['prefix'] == '2001:db8:4500::/56', 'PD prefix saved')
        session = re.search(r'session-id (\d+)', self.cli('show pppoe client detail'))[1]
        # Drop the session from the server side: the client redials with a new
        # session and IPv6CP link-local, and pd-sync must rebind DHCPv6-PD.
        # The ISP would hand the new session another prefix, but gives the hinted one again.
        (self.root / 'pd-prefix').write_text('2001:db8:4700::/56\n')
        (self.root / 'pd-honor-hint').touch()
        events = len((self.root / 'pd-events.jsonl').read_text().splitlines())
        self.ns('isp', 'pkill', '-TERM', '-x', 'pppd')
        wait(lambda: (lambda m: m and m[1] != session)(
            re.search(r'session-state PPPOE_CLIENT_SESSION session-id (\d+)', self.cli('show pppoe client detail'))),
            'PPPoE redial', 60)
        wait(lambda: 'ipv6cp-link-local local fe80' in self.cli('show pppoe client detail'), 'IPv6CP again')
        serve()
        wait(lambda: any(json.loads(line)['kind'] in (1, 3) for line in
                         (self.root / 'pd-events.jsonl').read_text().splitlines()[events:]), 'DHCPv6 rebind', 60)
        check('ipv6-pppoe-redial', '2001:db8:4500:')
        solicits = [json.loads(line) for line in (self.root / 'pd-events.jsonl').read_text().splitlines()[events:]
                    if json.loads(line)['kind'] == 1]
        assert solicits and solicits[-1]['hint'] == '2001:db8:4500::/56', solicits
        assert not self.lan_addresses('2001:db8:4700:'), 'the per-session prefix reached the LAN'
        self.report.append(dict(phase='ipv6-pppoe-redial-hint', hint=solicits[-1]['hint']))
        print(json.dumps(self.report[-1]), flush=True)
        (self.root / 'pd-honor-hint').unlink()
        # The ISP delegates another prefix: the new one is published and the
        # old one stays announced as deprecated (preferred lifetime 0).
        (self.root / 'pd-prefix').write_text('2001:db8:4600::/56\n')
        check('ipv6-pppoe-new-prefix', '2001:db8:4600:')
        wait(lambda: self.lan_addresses('2001:db8:4500:') and all(self.lan_addresses('2001:db8:4500:').values()),
             'old prefix deprecated', 60)
        self.report.append(dict(phase='ipv6-pppoe-old-deprecated', addresses=self.lan_addresses('2001:db8:4500:')))
        print(json.dumps(self.report[-1]), flush=True)

    def ipv6_firewall(self, lan):
        """The IPv6 firewall covers pppoe0 although the file names only the access interface."""
        self.write_json(self.conf / 'firewall.json', {'wan_interfaces': ['host-wan-v'], 'ipv6_firewall': True,
                                                      'forwards': [], 'ports': [], 'next_id': 1})
        self.start_unit('firewall', self.args.firewall, ['--config', str(self.conf / 'firewall.json')])
        # ICMPv6 echo is allowed by default; an unsolicited UDP datagram is what must stop.
        self.spawn('lan-echo6', ['ip', 'netns', 'exec', self.names['lan'], sys.executable, '-u', '-c', ECHO, lan, '9006'])
        def inbound():
            return subprocess.run(['ip', 'netns', 'exec', self.names['isp'], sys.executable, '-c', QUERY, lan, '9006'],
                                  capture_output=True, timeout=10).returncode == 0
        def sources():
            state = self.firewall()
            return state['acl_applied'] and {w['name']: w['sources'] for w in state['wan']}.get('pppoe0')
        wait(lambda: sources() == ['nat', 'default'], 'firewall on pppoe0 (NAT exit)')
        wait(lambda: not inbound(), 'unsolicited IPv6 blocked')
        # pppoe0 carries only ::/0 now, no NAT44: still a WAN, still filtered.
        self.cli('set interface nat44 ei out pppoe0 output-feature del')
        wait(lambda: sources() == ['default'], 'firewall on pppoe0 (default route only)')
        assert not inbound(), 'unsolicited IPv6 reached the LAN'
        wait(lambda: self.ns('lan', 'ping', '-6', '-c', '1', '-W', '1', '-I', lan, '2001:db8:ff::1'), 'outbound IPv6 through the ACL')
        self.firewall('ipv6', {'enable': False})
        wait(inbound, 'inbound with the IPv6 firewall off (control)')
        self.firewall('ipv6', {'enable': True})
        wait(lambda: not inbound(), 'unsolicited IPv6 blocked again')
        self.cli('set interface nat44 ei out pppoe0 output-feature')
        self.report.append(dict(phase='ipv6-firewall-default-route-wan', pppoe0_sources=['default'],
                                inbound_blocked=True, outbound=True))
        print(json.dumps(self.report[-1]), flush=True)

    def cleanup(self):
        for unit in self.units:
            subprocess.run(['systemctl', 'stop', unit], capture_output=True)
            Path('/run/systemd/system', unit).unlink(missing_ok=True)
        if self.units:
            subprocess.run(['systemctl', 'daemon-reload'], capture_output=True)
        for child in reversed(self.processes):
            self.stop(child)
        for ns in reversed(list(self.names.values())):
            listed = subprocess.run(['ip', 'netns', 'pids', ns], capture_output=True, text=True)
            for pid in listed.stdout.split():
                try:
                    os.kill(int(pid), signal.SIGTERM)
                except ProcessLookupError:
                    pass
            subprocess.run(['ip', 'netns', 'del', ns], capture_output=True)
        state = Path(f'/run/wan-switch-pd-{os.getpid()}')
        if state.exists():
            shutil.rmtree(state)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--vpp', type=Path, required=True)
    parser.add_argument('--vppctl', type=Path, default=Path('/usr/local/bin/vppctl'))
    parser.add_argument('--wireguard', type=Path, required=True)
    parser.add_argument('--interfaces', type=Path, required=True)
    parser.add_argument('--firewall', type=Path, default=Path('/usr/local/bin/vpp-firewall'))
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--ipv6', action='store_true', help='run the IPv6-PD over PPPoE scenario instead')
    args = parser.parse_args()
    if os.geteuid() != 0:
        parser.error('root is required for private namespaces')
    args.output.mkdir(parents=True, exist_ok=True, mode=0o700)
    lab = Lab(args.output, args)
    try:
        lab.setup()
        if args.ipv6:
            try:
                lab.ipv6_pppoe()
            except Exception:
                for name, command in (('pppoe-detail', 'show pppoe client detail'),
                                      ('prefixes', 'show ip6 prefixes'), ('addresses', 'show interface address')):
                    try:
                        (args.output / (name + '.txt')).write_text(lab.cli(command))
                    except (OSError, RuntimeError, subprocess.SubprocessError):
                        pass
                raise
            (args.output / 'results.json').write_text(json.dumps(lab.report, indent=2) + '\n')
            return
        lab.start()
        pid = lab.vpp.pid
        lab.switch('pppoe', rollback=True)
        lab.switch('pppoe')
        lab.switch('dhcp', rollback=True)
        lab.switch('dhcp')
        lab.renew_dhcp()
        lab.switch('pppoe')
        lab.cli('create pppoe client host-wan-v host-uniq 1 del')
        lab.wan = 'host-wan-v'
        lab.verify('cli-pppoe-delete')
        assert lab.vpp.pid == pid and lab.vpp.poll() is None
        (args.output / 'results.json').write_text(json.dumps(lab.report, indent=2) + '\n')
    finally:
        lab.cleanup()


if __name__ == '__main__':
    main()
