package gate

import (
	"fmt"
	"net/netip"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"
)

// TestLiveHijackVPP sends packets through a VPP set up for it, never the one carrying traffic:
// tests/integration/integration_dns_intercept_acl.py starts it and names its API socket in
// GATE_LIVE_HIJACK_SOCK. With GATE_LIVE_HIJACK_ABF set that VPP lacks dns_intercept. What
// happens to each packet must be the same with both.
func TestLiveHijackVPP(t *testing.T) {
	sock := os.Getenv("GATE_LIVE_HIJACK_SOCK")
	if sock == "" {
		t.Skip("GATE_LIVE_HIJACK_SOCK is not set")
	}
	withABF := os.Getenv("GATE_LIVE_HIJACK_ABF") != ""
	cfg := &Config{APISocket: sock}
	cli := func(command string) string {
		t.Helper()
		apiMu <- struct{}{}
		defer func() { <-apiMu }()
		s, err := vppAPI(cfg)
		if err != nil {
			t.Fatal(err)
		}
		out, err := s.cli(command)
		if err != nil {
			t.Fatalf("%s: %v", command, err)
		}
		return out
	}
	run := func(command string) {
		t.Helper()
		if out := strings.TrimSpace(cli(command)); out != "" && !regexp.MustCompile(`^(pg\d+\s*)+$|^ACL index:\d+$`).MatchString(out) {
			t.Fatalf("%s: %s", command, out)
		}
	}
	// pg0 is the LAN with Linux at .2, pg1 the way to the internet.
	for _, command := range []string{
		"create packet-generator interface pg0", "create packet-generator interface pg1",
		"set interface mac address pg0 02:00:00:00:00:01", "set interface mac address pg1 02:00:00:00:01:01",
		"set interface state pg0 up", "set interface state pg1 up",
		"set interface ip address pg0 192.0.2.1/24", "set interface ip address pg0 2001:db8:1::1/64",
		"set interface ip address pg1 198.51.100.1/24", "set interface ip address pg1 2001:db8:2::1/64",
		"set ip neighbor static pg0 192.0.2.2 02:00:00:00:00:02", "set ip neighbor static pg0 2001:db8:1::2 02:00:00:00:00:02",
		"set ip neighbor static pg1 198.51.100.2 02:00:00:00:01:02", "set ip neighbor static pg1 2001:db8:2::2 02:00:00:00:01:02",
		"ip route add 0.0.0.0/0 via 198.51.100.2 pg1", "ip route add ::/0 via 2001:db8:2::2 pg1",
	} {
		run(command)
	}
	streams := 0
	// out sends one packet from the LAN and says which interface it left by.
	out := func(src, dst, proto string, port int) string {
		t.Helper()
		family, filler := "IP4", "incrementing 30"
		if strings.Contains(src, ":") {
			family = "IP6"
		}
		l4 := fmt.Sprintf("UDP: 40000 -> %d %s", port, filler)
		if proto == "TCP" {
			l4 = fmt.Sprintf("TCP: 40000 -> %d %s", port, filler)
		}
		name := fmt.Sprintf("s%d", streams)
		streams++
		run(fmt.Sprintf("packet-generator new { name %s limit 1 size 120-120 interface pg0 node ethernet-input "+
			"data { %s: 02:00:00:00:00:0a -> 02:00:00:00:00:01 %s: %s -> %s %s } }", name, family, proto, src, dst, l4))
		// The trace follows this packet; interface counters also count what VPP sends itself.
		run("clear trace")
		run("trace add pg-input 1")
		run("packet-generator enable-stream " + name)
		for range 100 {
			trace := cli("show trace")
			for where, mark := range map[string]string{"linux": ": pg0-tx", "internet": ": pg1-tx", "nowhere": ": drop\n"} {
				if strings.Contains(trace, mark) {
					return where
				}
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatalf("lost sight of the packet:\n%s", cli("show trace"))
		return ""
	}
	check := func(step string, dns string) {
		t.Helper()
		for _, c := range []struct {
			src, dst, proto string
			port            int
			want            string
		}{
			{"192.0.2.10", "203.0.113.53", "UDP", 53, dns},
			{"192.0.2.10", "203.0.113.53", "TCP", 53, dns},
			{"192.0.2.10", "203.0.113.53", "UDP", 5353, "internet"},
			{"192.0.2.10", "203.0.113.53", "TCP", 443, "internet"},
			{"192.0.2.2", "203.0.113.53", "UDP", 53, "internet"},  // Linux's own upstream query
			{"10.99.0.10", "203.0.113.53", "UDP", 53, "internet"}, // not one of the clients
			{"2001:db8:1::10", "2001:db8:9::53", "UDP", 53, dns},
			{"2001:db8:1::10", "2001:db8:9::53", "TCP", 53, dns},
			{"2001:db8:1::10", "2001:db8:9::53", "UDP", 5353, "internet"},
			{"2001:db8:1::2", "2001:db8:9::53", "UDP", 53, "internet"},
		} {
			if got := out(c.src, c.dst, c.proto, c.port); got != c.want {
				t.Errorf("%s: %s %s -> %s:%d went %s, want %s\n%s", step, c.proto, c.src, c.dst, c.port, got, c.want, cli("show trace"))
			}
		}
	}
	gate := func(extra int) []vppHijackPolicy {
		g := &GateFile{HijackVPP: []HijackVPPEntry{hijackEntry("pg0", "192.0.2.2", "2001:db8:1::2", "192.0.2.0/24", "2001:db8:1::/64")}}
		// A router has dozens of IPv6 addresses of its own: the command gets long.
		for i := range extra {
			g.Listen = append(g.Listen, Upstream{Host: netip.MustParseAddr(fmt.Sprintf("2001:db8:ffff:eeee:dddd:cccc:bbbb:%x", 0x1000+i)).String()})
		}
		return vppHijackPolicies(g)
	}
	apply := func(wanted []vppHijackPolicy) {
		t.Helper()
		if err := applyVPPHijack(cfg, wanted); err != nil {
			t.Fatal(err)
		}
	}

	check("before", "internet")
	if !withABF {
		// What an earlier Gate left: ABF, to be taken over.
		apiMu <- struct{}{}
		s, err := vppAPI(cfg)
		if err == nil {
			err = s.syncABFHijack(gate(0))
		}
		<-apiMu
		if err != nil {
			t.Fatal(err)
		}
		check("earlier Gate", "linux")
		// vpp-firewall's LAN filters must see a query before it is steered away.
		run("classify table mask l3 ip4 dst buckets 2")
		run("set interface input acl intfc pg0 ip4-table 0")
	}
	apply(gate(0))
	check("intercepting", "linux")
	apply(gate(100))
	check("many addresses", "linux")

	features, policies := cli("show interface features pg0"), cli("show abf policy")
	if plugin := strings.Contains(features, "dns-intercept-ip4") && strings.Contains(features, "dns-intercept-ip6"); plugin == withABF {
		t.Fatalf("dns-intercept on pg0: %v\n%s", plugin, features)
	}
	if strings.Contains(policies, "policy:") != withABF || strings.Contains(features, "abf-input-ip4") != withABF {
		t.Fatalf("ABF: %s\n%s", policies, features)
	}
	if !withABF {
		if filter, steer := strings.Index(features, "ip4-inacl"), strings.Index(features, "dns-intercept-ip4"); filter < 0 || steer < filter {
			t.Fatalf("a LAN filter would be passed by:\n%s", features)
		}
		if tables := cli("show ip table"); strings.Count(tables, "gate-dns-") != 1 {
			t.Fatalf("tables:\n%s", tables)
		}
	}

	apply(nil)
	check("stopped", "internet")
	for _, command := range []string{"show dns intercept", "show abf policy", "show ip table", "show ip6 table", "show acl-plugin acl"} {
		if left := cli(command); strings.Contains(left, "gate-dns-") || strings.Contains(left, "policy:") || strings.Contains(left, "53") && command == "show dns intercept" && !withABF {
			t.Errorf("%s still has\n%s", command, left)
		}
	}
	// A table deleted with its route still in it leaves the route to the next table, which then
	// drops every query.
	for range 3 {
		apply(gate(0))
		check("started again", "linux")
		apply(nil)
		check("stopped again", "internet")
	}
}
