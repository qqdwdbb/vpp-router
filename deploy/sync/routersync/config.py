"""router-sync.json: one configuration with a section per reconciler.

    {
      "vpp_socket": "/run/vpp/cli.sock",
      "state_file": "/run/vpp-router-sync/state.json",
      "interval_seconds": 2,
      "wan":   {"config_dir": "/etc/vpp", "state_dir": "...", "wireguard_unit": "..."},
      "ipsec": {"command": ["vpp-router-ctl", "ipsec"], "interfaces": ["wan0"]},
      "ipv6":  {"enabled": true, "wan_interface": "wan0", "lan_interface": "loop0", ...},
      "gso":   {"enabled": true}
    }

A missing `wan` or `ipsec` section disables that reconciler. `ipv6.wan_interface`
is kept even when IPv6-PD is off: WAN follow uses it as the IPv6 IPsec endpoint.
The old flat pd-sync format (router-pd-sync.json) is converted on load.
"""
import json
import re

TOP = ('vpp_socket', 'state_file', 'interval_seconds', 'generated_by', 'routes_file')
# Old flat keys that are not IPv6 settings.
_NOT_IPV6 = TOP + ('wan_sync', 'ipsec_update_command', 'ipsec_wan_interface', 'ipv6_pd')
NAME = re.compile(r'[A-Za-z0-9_.:/-]+')
DEPRECATE_SECONDS = 6 * 3600
DEPRECATE_MAX_SECONDS = 3 * 86400
DEPRECATE_REFRESH_SECONDS = 1800
DEPRECATED_VALID = 7200


def is_legacy(value):
    return 'ipv6' not in value and any(key in value for key in ('wan_interface', 'lan_interface', 'wan_sync', 'ipv6_pd'))


def convert(old):
    """Translate the flat pd-sync configuration into sections."""
    if not is_legacy(old):
        return dict(old)
    new = {key: old[key] for key in TOP if key in old}
    ipv6 = {key: value for key, value in old.items() if key not in _NOT_IPV6}
    ipv6['enabled'] = old.get('ipv6_pd', True)
    new['ipv6'] = ipv6
    wan = dict(old.get('wan_sync') or {})
    command = wan.pop('ipsec_command', None) or old.get('ipsec_update_command')
    if wan:
        new['wan'] = wan
    if command:
        ipsec = {'command': list(command)}
        if not wan and 'wan_interface' in old:
            # Without WAN follow there is no router.env to name the endpoints.
            ipsec['interfaces'] = list(dict.fromkeys(
                [old['wan_interface'], old.get('ipsec_wan_interface', old['wan_interface'])]))
        new['ipsec'] = ipsec
    return new


def load(path):
    return convert(json.loads(path.read_text()))


def validate(config):
    """Reject a configuration the daemon cannot run safely. Returns it."""
    if not 0.2 <= config.get('interval_seconds', 2) <= 30:
        raise ValueError('interval_seconds out of range')
    ipv6 = config.get('ipv6') or {}
    for key in ('lan_interface', 'wan_interface', 'prefix_group'):
        if key in ipv6 and not NAME.fullmatch(ipv6[key]):
            raise ValueError('invalid ipv6.' + key)
    hint = ipv6.get('pd_hint_file')
    if hint is not None and not (isinstance(hint, str) and hint.startswith('/') and not hint.startswith('/run/')):
        raise ValueError('ipv6.pd_hint_file must be an absolute path that outlives a reboot')
    if ipv6.get('wan_interface') == 'WAN_INTERFACE':
        raise ValueError('Configure the actual WAN interface before starting')
    if ipv6.get('enabled', True) and ipv6:
        if ipv6['withdraw_seconds'] <= ipv6['ra_max_interval_seconds']:
            raise ValueError('withdraw_seconds must exceed LAN maximum RA interval')
        refresh = ipv6.get('deprecate_refresh_seconds', DEPRECATE_REFRESH_SECONDS)
        if not ipv6['ra_max_interval_seconds'] < refresh <= DEPRECATED_VALID // 2:
            raise ValueError('deprecate_refresh_seconds out of range')
        if not 0 <= ipv6.get('deprecate_seconds', DEPRECATE_SECONDS) <= ipv6.get('deprecate_max_seconds', DEPRECATE_MAX_SECONDS):
            raise ValueError('deprecate_seconds must not exceed deprecate_max_seconds')
    delegation = ipv6.get('downstream_pd')
    if delegation is not None:
        if not isinstance(delegation, dict):
            raise ValueError('ipv6.downstream_pd must be an object')
        if delegation.get('enabled') and not (ipv6 and ipv6.get('enabled', True)):
            raise ValueError('ipv6.downstream_pd needs IPv6-PD enabled')
        if not 48 <= delegation.get('prefix_length', 64) <= 64:
            raise ValueError('ipv6.downstream_pd.prefix_length must be 48 to 64')
        if not 0 <= delegation.get('first_subnet', 1) or delegation.get('lease_seconds', 3600) < 60:
            raise ValueError('ipv6.downstream_pd.first_subnet or lease_seconds out of range')
        if 'interface' in delegation and not NAME.fullmatch(delegation['interface']):
            raise ValueError('invalid ipv6.downstream_pd.interface')
    gso = config.get('gso')
    if gso is not None and not (isinstance(gso, dict) and isinstance(gso.get('enabled', False), bool)):
        raise ValueError('gso must be an object with a boolean enabled')
    ipsec = config.get('ipsec')
    if ipsec is not None and not (isinstance(ipsec.get('command'), list) and ipsec['command']):
        raise ValueError('ipsec.command must be a non-empty list')
    return config
