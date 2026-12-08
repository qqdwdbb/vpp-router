"""vpp-router-sync: WAN follow, IPsec endpoints and IPv6-PD publication for VPP.

daemon     main loop, signals, lock, state file; runs the reconcilers in order
snapshot   one read of VPP CLI state per pass, parsed once
wan        WAN follow (IPv4 default route) and IKE listener re-pointing
migrate    plan/apply of WAN-dependent configuration files
ipsec      IPsec endpoint address command
ipv6       PPPoE DHCPv6-PD rebind and RA prefix lifecycle
vpnpool    VPN IPv6 pool: host address, NAT66, IPsec pool file and routes
delegation DHCPv6-PD server for routers on the LAN, routes to their prefixes
config     router-sync.json sections and conversion of the old pd-sync format
"""
