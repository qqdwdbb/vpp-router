"""feature gso on every VPP interface, once a TAP passes GSO packets into VPP.

A TAP created with `gso` hands VPP TCP segments of up to 64 KiB. VPP cuts them into
packets only on an interface with `feature gso`; it never enables that by itself, and
an interface without it sends the oversized packet as it is: a TAP without gso drops
it, IPsec encrypts it whole into one ESP packet beyond the MTU (IPv6 cannot fragment
it, so IPv6 through the tunnel breaks), and a NIC without TSO sends a frame nobody
takes. The gso node passes everything else through, and does nothing on an interface
that can take GSO packets itself, so every interface gets it.

`set interface feature gso` is not idempotent: enabling it twice puts the node twice
on the ip4-output and ip6-output arcs. Each interface is enabled only after its
features show no gso, and this daemon is the only program that enables it.
"""
import logging
import re

LOG = logging.getLogger('vpp-router-sync')
_ROW = re.compile(r'^(\S+)\s+(\d+)\s+(?:up|down)\s')
_ENABLED = re.compile(r'(?m)^\s+gso-ip4\s*$')
# An interface whose features cannot be read or set is retried a few times, then left
# until it is recreated or VPP restarts, so one odd interface does not flood the log.
ATTEMPTS = 3


def interface_indexes(text):
    """{(name, index)} from `show interface`; local0 is never an output."""
    found = set()
    for line in text.splitlines():
        match = _ROW.match(line)
        if match and match[1] != 'local0':
            found.add((match[1], int(match[2])))
    return found


class GsoFeature:
    def __init__(self, cli):
        self.cli = cli
        self.done, self.failures = set(), {}

    def restart(self):
        self.done.clear()
        self.failures.clear()

    def sync(self, snapshot):
        current = interface_indexes(snapshot.interfaces)
        # A name that comes back with another index is a new interface.
        self.done &= current
        self.failures = {key: count for key, count in self.failures.items() if key in current}
        failed = []
        for key in sorted(current - self.done):
            name = key[0]
            try:
                if not _ENABLED.search(self.cli('show interface features ' + name)):
                    self.cli('set interface feature gso %s enable' % name)
                    LOG.info('feature gso enabled on %s', name)
                self.done.add(key)
            except (OSError, RuntimeError, ValueError):
                self.failures[key] = self.failures.get(key, 0) + 1
                if self.failures[key] >= ATTEMPTS:
                    LOG.warning('feature gso could not be enabled on %s; leaving it', name)
                    self.done.add(key)
                else:
                    failed.append(name)
        if failed:
            raise RuntimeError('feature gso not yet enabled on ' + ', '.join(failed))
        return {'interfaces': len(self.done)}
