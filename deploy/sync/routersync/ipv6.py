"""IPv6-PD: DHCPv6-PD rebind (PPPoE redial, upstream renumbering) and the RA prefix lifecycle on the LAN."""
import ipaddress as ip
import json
import logging
from pathlib import Path

from . import snapshot as snap
from .atomic import write_atomic
from .config import DEPRECATE_MAX_SECONDS, DEPRECATE_REFRESH_SECONDS, DEPRECATE_SECONDS, DEPRECATED_VALID

LOG = logging.getLogger('vpp-router-sync')

# A withdrawn prefix stays in the RA with preferred lifetime 0 for as long as clients may still
# prefer an address from it: what VPP last advertised as its preferred lifetime, and at least
# deprecate_seconds, which covers RA senders that mirror the LAN (dnsmasq's constructor gives
# 6 hours). Clients that were asleep or missed an RA then still hear it once. VPP counts a
# finite lifetime down from the time it is configured and logs a BUG when it would advertise
# valid 0, so the command is issued again every deprecate_refresh_seconds with at most
# DEPRECATED_VALID, which clients cap at two hours anyway (RFC 4862 5.5.3 e).
#
# Only the latest few: every redial brings a new prefix, and clients hold a limited number
# (macOS 16 prefixes, Linux 16 addresses per interface, two or more to a prefix). With that
# many old ones announced they ignore the new one and have no IPv6 at all.
DEPRECATED_KEEP = 4


def consumed(prefixes, addresses, interface, group):
    """{LAN /64: (valid, preferred)} for leased prefixes actually configured on the LAN."""
    up, values = snap.interfaces(addresses).get(interface, (False, []))
    networks = {ip.ip_interface(a).network for a in values if up and ':' in a}
    result = {}
    for parent, preferred, valid, remaining in snap.pd_leases(prefixes, group):
        if preferred > valid or remaining <= 0:
            continue
        for network in networks:
            if network.version == 6 and network.prefixlen == 64 and network.subnet_of(parent):
                result[str(network)] = (int(remaining), max(0, int(remaining - (valid-preferred))))
    return result


class Prefixes:
    """Publish consumed PD prefixes as LAN PIOs and withdraw them gracefully."""

    def __init__(self, config, cli, saved=None):
        saved = saved or {}
        self.config, self.cli = config, cli
        self.managed = {prefix: dict(value) for prefix, value in saved.get('managed', {}).items()}
        self.published = {}
        self.generation = saved.get('vpp_generation')
        self.pppoe_pd_identity = None
        # The VPP run whose PD client already asks for the hint before IPv6CP.
        self.pppoe_pd_armed = None
        # Global /64s on the WAN in the last pass; None until the first one is seen.
        self.wan_prefixes = set(saved['wan_prefixes']) if saved.get('wan_prefixes') else None
        # The delegated prefix last held, asked for again after a new PPPoE session (VPP 0060).
        self.hint_path = Path(config['pd_hint_file']) if config.get('pd_hint_file') else None
        self.hint = self.load_hint()
        self.hint_supported = True
        self.hint_unsaved = None

    def load_hint(self):
        if not self.hint_path:
            return None
        try:
            prefix = ip.ip_network(json.loads(self.hint_path.read_text())['prefix'])
        except (OSError, ValueError, KeyError, TypeError):
            return None
        return str(prefix) if prefix.version == 6 and 0 < prefix.prefixlen < 128 else None

    def remember_lease(self, snapshot):
        """Keep the delegated prefix in /var/lib, so the next session, VPP or system start asks for it.

        A delegating router that assigns prefixes per PPPoE session gives a new one to every
        empty request; each one renumbers the LAN, and clients that collect deprecated
        addresses from many of them in a day reach their cap and lose IPv6. The file is
        written only when the prefix changes.
        """
        if not self.hint_path:
            return
        leases = [prefix for prefix, preferred, valid, remaining
                  in snap.pd_leases(snapshot.prefixes, self.config['prefix_group'])
                  if remaining > 0 and prefix.version == 6 and 0 < prefix.prefixlen < 128]
        if not leases:
            return
        prefix = str(min(leases))
        if prefix == self.hint:
            return
        self.hint = prefix
        try:
            write_atomic(self.hint_path, json.dumps({'prefix': prefix}) + '\n')
        except OSError as exc:
            # Best effort: still used while this daemon runs; RA publication goes on.
            if self.hint_unsaved != prefix:
                LOG.warning('Cannot save the DHCPv6-PD prefix %s to %s (%s)', prefix, self.hint_path, exc)
            self.hint_unsaved = prefix
            return
        LOG.info('DHCPv6-PD prefix %s saved; asked for again after a new session', prefix)

    def restart(self, generation):
        """VPP starts without our PIOs. Working prefixes are cleared and published again;
        withdrawn ones are announced again at once and keep their end."""
        managed = {}
        for prefix, state in self.managed.items():
            if state.get('phase') == 'withdrawing' and 'until' in state:
                managed[prefix] = dict(state, issued=None)
            else:
                managed[prefix] = {'phase': 'new', 'since': 0}
                if 'preferred_until' in state:
                    managed[prefix]['preferred_until'] = state['preferred_until']
        self.managed = managed
        self.published.clear()
        self.generation = generation
        # A new VPP solicits its lease afresh; its first RA is no renumbering.
        self.wan_prefixes = None
        # It may be one with patch 0060 now.
        self.hint_supported = True

    def command(self, prefix, value):
        self.cli(f"ip6 nd {self.config['lan_interface']} prefix {prefix} {value}")

    def sync_pppoe_pd(self, snapshot):
        """Re-arm DHCPv6-PD for each new PPPoE session (VyOS: pppoe ipv6-up restarts dhcp6c)."""
        if not self.config.get('pppoe_pd'):
            return False
        interface = self.config['wan_interface']
        session = snap.pppoe_session(snapshot.pppoe, interface)
        if not session:
            # Keep the last identity while the link is down: None means "this
            # daemon just started" and would skip the rebind after a redial
            # while VPP still holds the old lease (with a stale source address).
            self.arm_pppoe_pd(snapshot, interface)
            return False
        identity = (self.generation,) + session
        if identity == self.pppoe_pd_identity:
            return False
        has_lease = snap.has_pd_lease(snapshot.prefixes, self.config['prefix_group'])
        # DHCPv6 caches the source link-local address when it builds its
        # retransmit buffer. Startup can precede IPv6CP replacing that address.
        # Preserve a working lease on daemon restart; rebind after a new session.
        rebind = not has_lease or self.pppoe_pd_identity is not None
        if rebind:
            hinted = self.rebind(interface, self.hint)
            LOG.info('Reinitialized DHCPv6-PD after IPv6CP on %s%s', interface,
                     f', asking for {self.hint}' if hinted else '')
        self.pppoe_pd_identity = identity
        return rebind

    def arm_pppoe_pd(self, snapshot, interface):
        """Before IPv6CP, make the PD client ask for the saved prefix from the start.

        The startup file enables the client without a hint, and it solicits at once
        (again after about 1, 2, 4, 8 s). One of those that reaches the delegating
        router between IPv6CP and the rebind above gets a new prefix bound to our
        DUID, and the hinted Solicit after it is given that binding. Replacing the
        client while the session is still down leaves only hinted Solicits.
        """
        if (not self.hint or not self.hint_supported or self.pppoe_pd_armed == self.generation
                or not snap.pppoe_client(snapshot.pppoe, interface)
                or snap.has_pd_lease(snapshot.prefixes, self.config['prefix_group'])):
            return
        if self.rebind(interface, self.hint):
            LOG.info('DHCPv6-PD on %s asks for %s before IPv6CP', interface, self.hint)
        self.pppoe_pd_armed = self.generation

    def rebind(self, interface, hint=None):
        """Start DHCPv6-PD on interface again; with hint, ask for that prefix. True if hinted."""
        self.cli(f'dhcp6 pd client {interface} disable')
        command = f"dhcp6 pd client {interface} prefix group {self.config['prefix_group']}"
        if hint and self.hint_supported:
            # Without 0060 VPP rejects the line before it enables anything.
            if 'unexpected input' not in self.cli(f'{command} hint {hint}'):
                return True
            self.hint_supported = False
            LOG.warning('This VPP has no DHCPv6-PD prefix hint (patch 0060); asking without it')
        self.cli(command)
        return False

    def sync_wan_renumbering(self, snapshot):
        """Rebind DHCPv6-PD when a new global /64 appears on the WAN.

        A delegating router that gets a new prefix itself (a PPPoE redial)
        announces the new on-link prefix at once, but hands its downstream
        routers new prefixes only at their next Renew, up to T1 later; until
        then the LAN keeps a prefix the upstream no longer routes. The RA
        that renumbers the WAN is the signal to ask again: the delegating
        router has its new lease by then. RFC 8415 Reconfigure would be the
        server's way, but needs authentication the VPP client lacks.

        Only a prefix added to an already numbered WAN counts: the first RA
        after a start or a VPP restart is not a change. The old prefix stays
        on the WAN, deprecated, until its valid lifetime ends.
        """
        interface = self.config['wan_interface']
        up, values = snap.interfaces(snapshot.addresses).get(interface, (False, []))
        current = set()
        for value in values if up else []:
            network = ip.ip_interface(value).network
            if network.version == 6 and network.prefixlen == 64 and network.is_global:
                current.add(str(network))
        added = sorted(current - self.wan_prefixes) if self.wan_prefixes else []
        if added and snap.has_pd_lease(snapshot.prefixes, self.config['prefix_group']):
            # No hint: the upstream has a new prefix to give, not the old one.
            self.rebind(interface)
            LOG.info('Reinitialized DHCPv6-PD after the upstream renumbered %s (%s)',
                     interface, ', '.join(added))
            rebound = True
        else:
            rebound = False
        # A failed rebind raises above and is tried again on the next pass.
        self.wan_prefixes = current or self.wan_prefixes
        return rebound

    def withdrawal_lifetime(self, no_autoconfig=False):
        """Return a finite deprecated lifetime for a withdrawing prefix.

        VPP logs a BUG when it tries to advertise an RA PIO with valid_time
        zero.  The preferred lifetime is zero; the valid lifetime outlasts
        the grace period, since the prefix is removed only on the first sync
        after it ends and VPP counts the advertised lifetime down meanwhile.
        """
        suffix = ' no-autoconfig' if no_autoconfig else ''
        return f"{2 * self.config['withdraw_seconds']} 0{suffix}"

    def withdrawal(self, state, now):
        """Start withdrawing a prefix: until when it is announced as deprecated."""
        held = max(0, state.get('preferred_until', 0) - now)
        hold = max(self.config.get('deprecate_seconds', DEPRECATE_SECONDS),
                   min(held, self.config.get('deprecate_max_seconds', DEPRECATE_MAX_SECONDS)),
                   self.config['withdraw_seconds'])
        return {'phase': 'withdrawing', 'since': now, 'until': now + hold, 'issued': None}

    def deprecated_lifetime(self, remaining):
        """Lifetimes of a withdrawn prefix: preferred 0, valid until a little past its end."""
        valid = int(min(DEPRECATED_VALID, max(0, remaining)) + 2 * self.config['withdraw_seconds'])
        return f'{valid} 0'

    def sync(self, snapshot, now):
        """Returns ({preferred prefix: preferred lifetime}, IPv6 default gateway or None)."""
        redialled = self.sync_pppoe_pd(snapshot)
        if self.sync_wan_renumbering(snapshot) or redialled:
            snapshot.refresh('prefixes')
        self.remember_lease(snapshot)
        active = consumed(snapshot.prefixes, snapshot.addresses,
                          self.config['lan_interface'], self.config['prefix_group'])
        gateway = snap.default6_gateway(snapshot.default6, self.config['wan_interface'])
        if not gateway:
            active = {}
        # Remove expired publications before introducing the new pool.
        refresh = self.config.get('deprecate_refresh_seconds', DEPRECATE_REFRESH_SECONDS)
        old = [prefix for prefix in self.managed if prefix not in active]
        # One not withdrawn yet is withdrawn below, at now: it is the latest.
        old.sort(key=lambda prefix: self.managed[prefix]['since']
                 if self.managed[prefix]['phase'] == 'withdrawing' else now, reverse=True)
        for position, prefix in enumerate(old):
            state = self.managed[prefix]
            if state['phase'] != 'withdrawing' or 'until' not in state:
                # A withdrawal an older version started has no end yet: it gets one now.
                state = self.withdrawal(state, now)
                self.managed[prefix] = state
                self.published.pop(prefix, None)
            if now >= state['until'] or position >= DEPRECATED_KEEP:
                self.cli(f"ip6 nd {self.config['lan_interface']} no prefix {prefix}")
                del self.managed[prefix]
                continue
            if state['issued'] is None or now - state['issued'] >= refresh:
                self.command(prefix, self.deprecated_lifetime(state['until'] - now))
                state['issued'] = now
        ready = {}
        for prefix, lifetimes in active.items():
            state = self.managed.get(prefix, {'phase': 'new', 'since': now})
            if state['phase'] in ('new', 'withdrawing'):
                # Clear a cached L=1 route before advertising SLAAC with L=0.
                self.command(prefix, self.withdrawal_lifetime(no_autoconfig=True))
                state = {'phase': 'clearing', 'since': now}
                self.managed[prefix] = state
                self.published.pop(prefix, None)
            if state['phase'] == 'clearing':
                if now - state['since'] < self.config['withdraw_seconds']:
                    # PD renewals also update lifetimes in native RA code.
                    self.command(prefix, self.withdrawal_lifetime(no_autoconfig=True))
                    continue
                state['phase'] = 'active'
            valid, preferred = lifetimes
            if valid <= 0:
                continue
            previous = self.published.get(prefix)
            expires = (now + valid, now + preferred if preferred else 0)
            if previous is None or any(abs(a-b) > 2 for a, b in zip(previous, expires)):
                self.command(prefix, f'{valid} {preferred} off-link')
                self.published[prefix] = expires
                # Clients may prefer it until then, so a withdrawal is announced as long.
                state['preferred_until'] = now + preferred
            if preferred > 0:
                ready[prefix] = preferred
        return ready, gateway
