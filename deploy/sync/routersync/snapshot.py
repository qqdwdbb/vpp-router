"""One read of VPP state per reconciliation, parsed once and shared.

Every synchroniser used to re-read and re-parse the same CLI output with its
own regular expressions. A Snapshot runs each show command at most once per
tick (lazily, so IPv4-only installs never ask for IPv6 state) and offers the
parsed views the reconcilers need.
"""
import ipaddress
import re

_HEADER = re.compile(r'^(\S+) \((up|dn)\):')


def interfaces(text):
    """{name: (up, [addresses as 'ip/len'])} from `show interface address`."""
    result, current = {}, None
    for line in text.splitlines():
        match = _HEADER.match(line)
        if match:
            current = match[1]
            result[current] = (match[2] == 'up', [])
            continue
        match = re.match(r'\s+L3 (\S+)', line)
        if match and current:
            result[current][1].append(match[1])
    return result


def up_addresses(text, interface, version=None):
    """Addresses (without prefix length) of an up interface, in CLI order."""
    up, values = interfaces(text).get(interface, (False, []))
    if not up:
        return []
    found = [ipaddress.ip_interface(value) for value in values]
    return [str(value.ip) for value in found if version is None or value.version == version]


def usable_ipv4(addresses):
    result = []
    for value in addresses:
        address = ipaddress.ip_address(value)
        if address.version == 4 and not (address.is_unspecified or address.is_loopback
                                          or address.is_link_local or address.is_multicast):
            result.append(value)
    return result


def default_interfaces(text, version=4):
    """Interfaces table 0's default route forwards through, in path order.

    The CLI prints defaults for every table and inactive paths too; only table
    zero's forwarding chain is authoritative. A table may have any name (Gate's
    are gate-dns-N), so the next heading is told by its fib_index.
    """
    family = 'ipv%d' % version
    table = re.search(r'(?ms)^' + family + r'-VRF:0,.*?(?=^(?:\S[^\n]*, fib_index:|' + family + r'-VRF:)|\Z)', text)
    if not table or 'forwarding:' not in table[0]:
        return []
    active = table[0].split('forwarding:', 1)[1]
    return list(dict.fromkeys(re.findall(family + r' via \S+ (\S+?):(?:\s|$)', active)))


def default4_interface(text, previous=None):
    """The one interface the IPv4 default forwards through: with several equal
    paths keep the previous choice, otherwise refuse to guess."""
    names = default_interfaces(text, 4)
    if previous in names:
        return previous
    return names[0] if len(names) == 1 else None


def default6_gateway(text, interface):
    match = re.search(r'ipv6 via (\S+) ' + re.escape(interface) + r'(?::|\s|$)', text)
    return match[1] if match else None


def pd_leases(text, group):
    """[(prefix, preferred, valid, remaining)] of live leases in a prefix group."""
    result = []
    for line in text.splitlines():
        match = re.search(r'prefix: (\S+), prefix group: (\S+), preferred lifetime: (\d+), '
                          r'valid lifetime: (\d+) \(([\d.]+) remaining\)', line)
        if match and match[2] == group:
            result.append((ipaddress.ip_network(match[1]), int(match[3]), int(match[4]), float(match[5])))
    return result


def has_pd_lease(text, group):
    return re.search(r'prefix group: ' + re.escape(group) + r',', text) is not None


def pppoe_client(text, interface):
    """True if VPP has a PPPoE client whose PPPoX interface is interface."""
    return re.search(r'runtime pppox-interface ' + re.escape(interface) + r'\s', text) is not None


def pppoe_session(text, interface):
    """(session id, IPv6CP local link-local) once both are up, else None."""
    for block in re.split(r'(?m)(?=^\[\d+\] access-interface )', text):
        if not re.search(r'runtime pppox-interface ' + re.escape(interface) + r'\s', block):
            continue
        session = re.search(r'session-state PPPOE_CLIENT_SESSION session-id (\d+)', block)
        local = re.search(r'ipv6cp-link-local local (fe80:\S+) peer (fe80:\S+)', block)
        if session and local:
            return session[1], local[1]
    return None


class Snapshot:
    """Lazily cached CLI output for one reconciliation pass."""

    COMMANDS = {
        'addresses': 'show interface address',
        'interfaces': 'show interface',
        'default4': 'show ip fib 0.0.0.0/0',
        'default6': 'show ip6 fib ::/0',
        'prefixes': 'show ip6 prefixes',
        'pppoe': 'show pppoe client detail',
    }

    def __init__(self, cli, generation):
        self.cli, self.generation, self._text = cli, generation, {}

    def text(self, name):
        if name not in self._text:
            self._text[name] = self.cli(self.COMMANDS[name])
        return self._text[name]

    def refresh(self, name):
        self._text.pop(name, None)
        return self.text(name)

    addresses = property(lambda self: self.text('addresses'))
    interfaces = property(lambda self: self.text('interfaces'))
    default4 = property(lambda self: self.text('default4'))
    default6 = property(lambda self: self.text('default6'))
    prefixes = property(lambda self: self.text('prefixes'))
    pppoe = property(lambda self: self.text('pppoe'))
