package main

import (
	"fmt"
	"net/netip"
	"regexp"
	"strings"
)

var wgSourceLine = regexp.MustCompile(`(?m)^\[\d+\] (\S+) src:(\S+) port:`)

// The CLI reply contains keys. Consume only these two fields; never expose or
// log the reply. This also enforces a restored fixed source after panel rollback.
func (a *Service) liveWGSources() (map[string]string, error) {
	output, err := a.sys.vppCLI("show wireguard interface")
	if err != nil {
		return nil, err
	}
	found := map[string]string{}
	for _, match := range wgSourceLine.FindAllStringSubmatch(output, -1) {
		found[match[1]] = match[2]
	}
	return found, nil
}

// Keep the selected address while it remains on the up interface. Address
// changes recreate only the affected tunnel; keys, peers and enabled state stay.
func wgFollowSource(c *wgStored, output string) (string, error) {
	if !wgDNSInterface.MatchString(c.SourceInterface) {
		return "", fmt.Errorf("无效的源接口")
	}
	previous, err := netip.ParseAddr(c.Source)
	if err != nil {
		return "", fmt.Errorf("无效的源地址")
	}
	var first string
	active := false
	for _, raw := range strings.Split(output, "\n") {
		line := strings.TrimSpace(raw)
		if match := wgAddrInterfaceLine.FindStringSubmatch(line); match != nil {
			active = match[1] == c.SourceInterface && strings.Contains(line, "(up):")
			continue
		}
		if !active {
			continue
		}
		match := wgAddrL3Line.FindStringSubmatch(raw)
		if match == nil {
			continue
		}
		prefix, err := netip.ParsePrefix(match[1])
		if err != nil || prefix.Addr().Is4() != previous.Is4() || !prefix.Addr().IsGlobalUnicast() {
			continue
		}
		address := prefix.Addr().String()
		if address == c.Source {
			return address, nil
		}
		if first == "" {
			first = address
		}
	}
	if first == "" {
		return "", fmt.Errorf("源接口 %s 尚未取得同地址族的地址", c.SourceInterface)
	}
	return first, nil
}
