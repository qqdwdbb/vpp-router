package main

import (
	"fmt"
	"net/netip"
	"strings"
)

// LANDenyRule blocks a destination before LAN traffic is routed. Other traffic passes.
type LANDenyRule struct {
	Interface   string `json:"interface"`
	Destination string `json:"destination"`
	Protocol    string `json:"protocol"`
}

func (c *Config) restrictedForwards() bool {
	for _, f := range c.Forwards {
		if len(f.Sources) > 0 {
			return true
		}
	}
	return false
}
func (c *Config) hasFilters() bool {
	return c.IPv6Firewall || c.BlockPing || c.restrictedForwards() || len(c.LANDeny) > 0
}
func validateFilters(c *Config) error {
	for _, f := range c.Forwards {
		for _, source := range f.Sources {
			p, err := netip.ParsePrefix(source)
			if err != nil || !p.Addr().Is4() || p != p.Masked() {
				return fmt.Errorf("invalid IPv4 forward source: %s", source)
			}
		}
	}
	for _, rule := range c.LANDeny {
		p, err := netip.ParsePrefix(rule.Destination)
		if err != nil || p != p.Masked() {
			return fmt.Errorf("invalid LAN destination: %s", rule.Destination)
		}
		if rule.Interface == "" || len(rule.Interface) > 40 || strings.ContainsAny(rule.Interface, " \t\n/") {
			return fmt.Errorf("invalid LAN interface")
		}
		if _, err := protocols(rule.Protocol, true); err != nil {
			return err
		}
	}
	return nil
}
