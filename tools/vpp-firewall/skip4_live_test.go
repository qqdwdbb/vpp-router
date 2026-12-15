package main

import (
	"fmt"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
)

// TestLiveIPv4SkipsOutboundACL runs the IPv6 firewall against a VPP set up for it, never the
// one carrying traffic: tests/integration/integration_dns_intercept_acl.py starts it and names
// its API socket in FIREWALL_LIVE_SOCK.
func TestLiveIPv4SkipsOutboundACL(t *testing.T) {
	sock := os.Getenv("FIREWALL_LIVE_SOCK")
	if sock == "" {
		t.Skip("FIREWALL_LIVE_SOCK is not set")
	}
	api, err := dialVPP(sock, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer api.Close()
	v := api.(*realVPP)
	cli := func(command string) string {
		t.Helper()
		out, err := v.CLI(command)
		if err != nil {
			t.Fatalf("%s: %v", command, err)
		}
		return out
	}
	run := func(command string) string {
		t.Helper()
		out := strings.TrimSpace(cli(command))
		if out != "" && !regexp.MustCompile(`^(pg\d+\s*)+$|^ACL index:\d+$`).MatchString(out) {
			t.Fatalf("%s: %s", command, out)
		}
		return out
	}
	for _, command := range []string{
		"create packet-generator interface pg2", "create packet-generator interface pg3",
		"set interface mac address pg2 02:00:00:00:02:01", "set interface mac address pg3 02:00:00:00:03:01",
		"set interface state pg2 up", "set interface state pg3 up",
		"set interface ip address pg2 192.0.2.1/24", "set interface ip address pg2 2001:db8:1::1/64",
		"set interface ip address pg3 198.51.100.1/24", "set interface ip address pg3 2001:db8:2::1/64",
		"set ip neighbor static pg2 2001:db8:1::10 02:00:00:00:02:0a",
		"set ip neighbor static pg3 198.51.100.2 02:00:00:00:03:02", "set ip neighbor static pg3 2001:db8:2::2 02:00:00:00:03:02",
		"ip route add 0.0.0.0/0 via 198.51.100.2 pg3", "ip route add ::/0 via 2001:db8:2::2 pg3",
		"nat44 ei plugin enable sessions 1024", "nat44 ei add interface address pg3", "set interface nat44 ei out pg3 output-feature",
		// Translated packets go on along the arc, as with the panel's several exits. Without this
		// NAT44-EI sends them straight out, past the ACL whether it is there or not.
		"nat44 ei output-chain pg3",
	} {
		run(command)
	}
	streams := 0
	// passes sends one UDP packet in by an interface and says whether it left by the other.
	passes := func(from, to, src, dst string, sport, dport int) bool {
		t.Helper()
		family, mac := "IP4", "02:00:00:00:02:01"
		if strings.Contains(src, ":") {
			family = "IP6"
		}
		if from == "pg3" {
			mac = "02:00:00:00:03:01"
		}
		name := fmt.Sprintf("f%d", streams)
		streams++
		run(fmt.Sprintf("packet-generator new { name %s limit 1 size 120-120 interface %s node ethernet-input "+
			"data { %s: 02:00:00:00:00:99 -> %s UDP: %s -> %s UDP: %d -> %d incrementing 30 } }", name, from, family, mac, src, dst, sport, dport))
		// The trace follows this packet; interface counters also count what VPP sends itself.
		run("clear trace")
		run("trace add pg-input 1")
		run("packet-generator enable-stream " + name)
		for range 100 {
			trace := cli("show trace")
			if strings.Contains(trace, ": "+to+"-tx") {
				return true
			}
			if strings.Contains(trace, ": drop\n") {
				return false
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatalf("lost sight of the packet:\n%s", cli("show trace"))
		return false
	}
	apply := func(cfg *Config) {
		t.Helper()
		st, err := v.Read(true, true, func(string, bool) bool { return true })
		if err != nil {
			t.Fatal(err)
		}
		if err := reconcile(v, cfg, st, false); err != nil {
			t.Fatal(err)
		}
	}
	nodes := func(arc, name string) int {
		n := 0
		for _, f := range arcFeatures(cli("show interface features pg3"), arc) {
			if f == name {
				n++
			}
		}
		return n
	}
	// expect checks the nodes and what they do: IPv4 always gets out, IPv6 only in as a reply.
	expect := func(step string, out4 int) {
		t.Helper()
		if got := nodes(outputArc4, outputACL4); got != out4 {
			t.Fatalf("%s: %d IPv4 output ACL nodes, want %d\n%s", step, got, out4, cli("show interface features pg3"))
		}
		if nodes("ip6-output", "acl-plugin-out-ip6-fa") != 1 || nodes("ip6-unicast", "acl-plugin-in-ip6-fa") != 1 || nodes("ip4-unicast", "acl-plugin-in-ip4-fa") != 1 {
			t.Fatalf("%s: the other ACL nodes changed\n%s", step, cli("show interface features pg3"))
		}
		port := 20000 + streams
		if passes("pg3", "pg2", "2001:db8:9::9", "2001:db8:1::10", 7000, port) {
			t.Fatalf("%s: IPv6 came in from the internet", step)
		}
		if !passes("pg2", "pg3", "2001:db8:1::10", "2001:db8:9::9", port, 7000) {
			t.Fatalf("%s: IPv6 does not go out", step)
		}
		if !passes("pg3", "pg2", "2001:db8:9::9", "2001:db8:1::10", 7000, port) {
			t.Fatalf("%s: an IPv6 reply was dropped", step)
		}
		if !passes("pg2", "pg3", "192.0.2.10", "203.0.113.5", port, 7000) {
			t.Fatalf("%s: IPv4 does not go out\n%s", step, cli("show errors"))
		}
	}

	on := &Config{IPv6Firewall: true}
	apply(on)
	expect("on", 0)
	apply(on)
	expect("again", 0)

	// Somebody else's filter, there before ours (the first match decides): IPv4 is checked
	// again, and once, not twice.
	apply(&Config{})
	var other uint32
	if _, err := fmt.Sscanf(run("set acl-plugin acl deny dst 203.0.113.66/32, permit dst 0.0.0.0/0, permit src ::/0 dst ::/0 tag other"), "ACL index:%d", &other); err != nil {
		t.Fatal(err)
	}
	run(fmt.Sprintf("set acl-plugin interface pg3 output acl %d", other))
	apply(on)
	if got := nodes(outputArc4, outputACL4); got != 1 {
		t.Fatalf("%d IPv4 output ACL nodes with another filter there", got)
	}
	apply(on)
	if got := nodes(outputArc4, outputACL4); got != 1 {
		t.Fatalf("%d IPv4 output ACL nodes after another run", got)
	}
	if passes("pg2", "pg3", "192.0.2.10", "203.0.113.66", 21000, 7000) {
		t.Fatal("another program's outbound filter is passed by")
	}
	if !passes("pg2", "pg3", "192.0.2.10", "203.0.113.67", 21000, 7000) {
		t.Fatal("another program's outbound filter stops what it permits")
	}
	run(fmt.Sprintf("set acl-plugin interface pg3 output acl %d del", other))
	apply(on)
	expect("the other filter is gone", 0)

	// Off and on: the plugin's own bookkeeping still fits.
	apply(&Config{})
	if features := cli("show interface features pg3"); strings.Contains(features, "acl-plugin") {
		t.Fatalf("off, but\n%s", features)
	}
	if !passes("pg2", "pg3", "192.0.2.10", "203.0.113.5", 22000, 7000) {
		t.Fatal("off: IPv4 does not go out")
	}
	apply(on)
	expect("on again", 0)
	if features := arcFeatures(cli("show interface features pg3"), outputArc4); !slices.ContainsFunc(features, func(f string) bool { return strings.HasPrefix(f, "nat44-ei") }) {
		t.Fatalf("NAT is gone from the WAN: %v", features)
	}
}
