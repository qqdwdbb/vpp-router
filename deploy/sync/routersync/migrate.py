"""Plan and atomically apply WAN-dependent service configuration changes."""
import argparse
import datetime
import ipaddress
import json
from pathlib import Path
import re
import shutil
import subprocess

from .atomic import write_atomic


def old_interface(conf):
    env = conf / 'router.env'
    text = env.read_text() if env.exists() else ''
    for key in ('WAN_INTERFACE', 'IPSEC_WAN'):
        match = re.search(r'^' + key + r'=([A-Za-z0-9_.:-]+)$', text, re.M)
        if match:
            return match[1]
    cli = conf / 'router.vpp'
    text = cli.read_text() if cli.exists() else ''
    match = re.search(r'^nat44 (?:ei )?add interface address (\S+)', text, re.M)
    return match[1] if match else None


def interface_addresses(text, interface):
    block = re.search(r'(?ms)^' + re.escape(interface) + r' \(up\):\s*(.*?)(?=^\S+ \(|\Z)', text)
    return {str(ipaddress.ip_interface(value).ip)
            for value in re.findall(r'\bL3 (\S+)', block[1] if block else '')}


def rewrite_cli(text, old, new, path):
    allowed = ('ip route ', 'ip6 route ', 'ip punt redirect ', 'ip6 punt redirect ',
               'nat44 ', 'set interface nat44 ', 'set interface nat66 ',
               'set interface ipsec ', 'ipsec spd add ', 'set interface tcp-mss-clamp ')
    lines = []
    for number, line in enumerate(text.splitlines(keepends=True), 1):
        command, marker, comment = line.partition('#')
        if old != new and old in command.split():
            if not command.lstrip().startswith(allowed):
                raise ValueError(f'{path}:{number}: cannot migrate custom WAN command automatically')
            command = re.sub(r'\S+', lambda m: new if m[0] == old else m[0], command)
        lines.append(command + marker + comment)
    return ''.join(lines)


def plan(conf, new, mode, addresses='', *, old_addresses=None, move_pd=True, rewrite_exec=True,
         move_env=False, wan6=None):
    """Files to rewrite for moving the primary WAN to `new`.

    The old WAN's addresses come from `old_addresses` or the CLI text in
    `addresses`; they identify fixed-source tunnels bound to it.
    """
    conf = conf.resolve()
    old = old_interface(conf)
    if not old:
        return {}
    files = {}
    def change(path, before, after):
        if before == after:
            return
        if path.is_symlink():
            raise ValueError(f'{path}: refusing to replace symlink')
        files[str(path)] = dict(before=before, after=after, mode=path.stat().st_mode & 0o777)
    def document(relative, update):
        path = conf / relative
        if not path.exists():
            return
        before = path.read_text()
        value = json.loads(before)
        update(value)
        if value != json.loads(before):
            change(path, before, json.dumps(value, indent=2) + '\n')
    def firewall(value):
        if 'wan_interfaces' in value:
            value['wan_interfaces'] = list(dict.fromkeys(new if x == old else x for x in value['wan_interfaces']))
        for rule in value.get('forwards', []) + value.get('ports', []):
            if rule.get('interface') == old:
                rule['interface'] = new
    document('firewall.json', firewall)
    own_addresses = set(old_addresses) if old_addresses is not None else interface_addresses(addresses, old)
    startup = conf / 'router.vpp'
    if startup.exists():
        for value in re.findall(r'^set interface ip address ' + re.escape(old) + r' (\S+)', startup.read_text(), re.M):
            own_addresses.add(str(ipaddress.ip_interface(value).ip))
    def wireguard(value):
        configs = value.get('configs', [])
        if old != new and not own_addresses and any(not c.get('source_interface') for c in configs) and not any(c.get('source_interface') == old for c in configs):
            raise ValueError('cannot identify old WAN addresses; start VPP or set WireGuard source_interface explicitly')
        for config in value.get('configs', []):
            follow = config.get('source_interface')
            if follow == old or (not follow and config.get('source') in own_addresses):
                config['source_interface'] = new
            for key in ('after_up', 'before_down'):
                if key in config:
                    config[key] = [rewrite_cli(line, old, new, conf / 'wireguard/wireguard.json')
                                   for line in config[key]]
    document('wireguard/wireguard.json', wireguard)
    def pd(value):
        ipv6 = value.get('ipv6', value)  # sections, or the old flat pd-sync file
        if ipv6.get('wan_interface') == old:
            ipv6.update(wan_interface=new, pppoe_pd=mode == 'pppoe')
    if move_pd:
        document('router-sync.json', pd)
        document('router-pd-sync.json', pd)
    if move_env and (conf / 'router.env').exists():
        path = conf / 'router.env'
        before = path.read_text()
        values = dict(re.findall(r'^([A-Z_0-9]+)=([^\n]*)', before, re.M))
        updates = {'WAN_INTERFACE': new}
        if values.get('IPSEC') == '1':
            updates.update(IPSEC_WAN=new, IPSEC_WAN6=wan6 or values.get('IPSEC_WAN6') or old)
        after = before
        for key, value in updates.items():
            if re.search(r'^' + key + '=', after, re.M):
                after = re.sub(r'^' + key + r'=[^\n]*', key + '=' + value, after, flags=re.M)
            else:
                after = after.rstrip('\n') + '\n' + key + '=' + value + '\n'
        change(path, before, after)
    # Follow only explicit exec files, recursively. Do not rewrite the generated
    # root CLI: the installer recreates it from the chosen WAN mode.
    visited = set()
    def visit(path, root=False):
        if path in visited:
            return
        visited.add(path)
        before = path.read_text()
        for value in re.findall(r'^\s*exec\s+(\S+)\s*$', before, re.M):
            child = Path(value)
            if not child.is_absolute():
                raise ValueError(f'{path}: exec paths must be absolute for WAN migration')
            visit(child)
        if not root:
            change(path, before, rewrite_cli(before, old, new, path))
    if rewrite_exec and startup.exists():
        visit(startup, root=True)
    # Explicit Gate exits can contain a fixed upstream next hop. Refuse to
    # guess the DHCP/PPPoE next hop or leave a dead interface in the policy.
    gate = conf / 'egress-gate.json'
    if old != new and gate.exists():
        def check(value):
            if isinstance(value, dict):
                if value.get('interface') == old:
                    raise ValueError(f'{gate}: explicit WAN exit needs its interface and next hop updated')
                for item in value.values():
                    check(item)
            elif isinstance(value, list):
                for item in value:
                    check(item)
        check(json.loads(gate.read_text()))
    return files


def apply(files, backup):
    write = write_atomic
    for name, entry in files.items():
        path = Path(name)
        if path.is_symlink() or path.read_text() != entry['before']:
            raise ValueError(f'{path}: changed since WAN migration was planned')
    if not files:
        return
    backup.mkdir(parents=True, mode=0o700)
    for name in files:
        saved = backup / name.lstrip('/')
        saved.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        shutil.copy2(name, saved)
    written = []
    try:
        for name, entry in files.items():
            path = Path(name)
            if path.read_text() != entry['before']:
                raise ValueError(f'{path}: changed during WAN migration')
            write(path, entry['after'], entry['mode'])
            written.append(name)
    except (OSError, ValueError):
        for name in reversed(written):
            entry = files[name]
            write(Path(name), entry['before'], entry['mode'])
        raise


def main(argv=None):
    parser = argparse.ArgumentParser(prog='router-sync.py migrate', description=__doc__)
    parser.add_argument('--config-dir', type=Path, required=True)
    parser.add_argument('--new-interface', required=True)
    parser.add_argument('--mode', choices=('pppoe', 'dhcp', 'static'), required=True)
    parser.add_argument('--plan', type=Path, required=True)
    parser.add_argument('--backup-dir', type=Path)
    parser.add_argument('--vppctl', default='vppctl')
    args = parser.parse_args(argv)
    if not re.fullmatch(r'[A-Za-z0-9_.:-]+', args.new_interface):
        raise ValueError('invalid WAN interface')
    if args.backup_dir is not None:
        files = json.loads(args.plan.read_text())
        backup = args.backup_dir / datetime.datetime.now().strftime('%Y%m%d-%H%M%S-%f')
        apply(files, backup)
        print(f'WAN migration: {len(files)} files; backups: {backup}')
        args.plan.unlink()
        return
    addresses = ''
    if old_interface(args.config_dir):
        try:
            result = subprocess.run([args.vppctl, 'show interface address'], capture_output=True, text=True, timeout=10)
            addresses = result.stdout if result.returncode == 0 else ''
        except (OSError, subprocess.TimeoutExpired):
            pass
    files = plan(args.config_dir, args.new_interface, args.mode, addresses)
    args.plan.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    if args.plan.is_symlink():
        raise ValueError('refusing to replace symlink migration plan')
    write_atomic(args.plan, json.dumps(files) + '\n', 0o600)
    args.plan.chmod(0o600)

