"""IPsec endpoints: run the IPsec address command when their addresses change."""
from pathlib import Path
import re
import subprocess

from . import snapshot as snap


def read_env(path):
    text = path.read_text() if path.exists() else ''
    return dict(re.findall(r'^([A-Z_0-9]+)=([^\n]*)', text, re.M))


class IpsecEndpoint:
    """Run the IPsec address command when the endpoint interfaces' addresses change.

    With a router.env the endpoints are IPSEC_WAN / IPSEC_WAN6 (kept current by
    Controller); without one, the configured interfaces are used.
    """

    @classmethod
    def from_config(cls, section, wan, wan6=None):
        """`wan6` (ipv6.wan_interface) is the endpoint when nothing else names one."""
        env = Path(wan['config_dir']) / 'router.env' if wan else None
        return cls(section['command'], env, section.get('interfaces') or ([wan6] if wan6 else []))

    def __init__(self, command, env=None, interfaces=(), run=None):
        self.command, self.env, self.interfaces = list(command), env, tuple(interfaces)
        self.run = run or (lambda *args, **kwargs: subprocess.run(*args, **kwargs))
        self.applied = None

    def endpoints(self):
        if self.env is None or not self.env.exists():
            return self.interfaces
        values = read_env(self.env)
        if values.get('IPSEC') != '1':
            return ()
        v4 = values.get('IPSEC_WAN') or (self.interfaces[0] if self.interfaces else '')
        return tuple(dict.fromkeys(name for name in (v4, values.get('IPSEC_WAN6') or v4) if name))

    def sync(self, snapshot):
        endpoints = self.endpoints()
        if not endpoints:
            return {'status': 'disabled'}
        found = snap.interfaces(snapshot.addresses)
        signature = snapshot.generation, tuple(
            (name, tuple(sorted(found[name][1])) if name in found and found[name][0] else ())
            for name in endpoints)
        if signature != self.applied:
            self.run(self.command, check=True, capture_output=True, timeout=20)
            self.applied = signature
        return {'status': 'ready', 'endpoints': list(endpoints)}
