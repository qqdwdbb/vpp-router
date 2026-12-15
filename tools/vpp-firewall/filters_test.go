package main

import (
	"bytes"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"go.fd.io/govpp/binapi/acl_types"
)

func TestRestrictedForwardPreservesIPv6Firewall(t *testing.T) {
	f := newFake()
	st, _ := f.Read(true, true, nil)
	cfg := &Config{IPv6Firewall: true, Forwards: []Forward{{Interface: "port0.100", Protocol: "tcp", ExternalPort: 16161, InternalPort: 16161, InternalIP: "10.61.30.2", Sources: []string{"198.18.0.0/20"}}}}
	rules := inboundRules(cfg, st, []*iface{st.byName("port0.100")}, nil)
	if len(rules) < 4 || rules[0].IsPermit != acl_types.ACL_ACTION_API_PERMIT || rules[0].SrcPrefix.Len != 20 || rules[1].IsPermit != acl_types.ACL_ACTION_API_DENY || rules[1].DstportOrIcmpcodeFirst != 16161 {
		t.Fatalf("missing source restriction: %v", rules)
	}
	last := rules[len(rules)-1]
	if last.IsPermit != acl_types.ACL_ACTION_API_DENY || last.DstPrefix.Address.Af != 1 {
		t.Fatal("IPv6 default deny was lost")
	}
}

func lanApply(t *testing.T, f *fakeVPP, cfg *Config) error {
	t.Helper()
	st, err := f.Read(true, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	return reconcile(f, cfg, st, false)
}

// dropped runs a packet's IP header through a bound chain as ip4-inacl or ip6-inacl would.
func dropped(tables []*classifyTable, header []byte) bool {
	for _, tb := range tables {
		key := make([]byte, len(tb.Mask))
		for i := range key {
			if i < len(header) {
				key[i] = header[i] & tb.Mask[i]
			}
		}
		for _, s := range tb.Sessions {
			if bytes.Equal(s.Match, key) {
				return s.Hit == lanDeny
			}
		}
	}
	return false
}

func ip4Header(dst string, proto uint8) []byte {
	h := make([]byte, 40)
	h[0], h[8], h[9] = 0x45, 64, proto
	copy(h[12:], netip.MustParseAddr("10.61.30.9").AsSlice())
	copy(h[16:], netip.MustParseAddr(dst).AsSlice())
	return h
}

func ip6Header(dst string, proto uint8) []byte {
	h := make([]byte, 60)
	h[0], h[6], h[7] = 0x60, proto, 64
	copy(h[8:], netip.MustParseAddr("2001:db8:73::9").AsSlice())
	copy(h[24:], netip.MustParseAddr(dst).AsSlice())
	return h
}

func TestLANDenyUsesClassifyWithoutTouchingWANACL(t *testing.T) {
	f := newFake()
	cfg := &Config{IPv6Firewall: true, LANDeny: []LANDenyRule{{Interface: "loop0", Destination: "8.8.8.8/32", Protocol: "tcp"}}}
	if err := lanApply(t, f, cfg); err != nil {
		t.Fatal(err)
	}
	if f.aclByTag(aclInTag) == nil || len(f.lists[2].Input) != 1 {
		t.Fatal("WAN ACL missing")
	}
	if _, ok := f.lists[1]; ok {
		t.Fatal("LAN filter still uses an ACL")
	}
	v4 := f.bound(t, 1, 0)
	if len(v4) != 1 || len(f.bound(t, 1, 1)) != 0 || len(f.tables) != 1 {
		t.Fatalf("tables %v, bound %v", f.tables, f.inputs)
	}
	for _, c := range []struct {
		dst   string
		proto uint8
		drop  bool
	}{{"8.8.8.8", protoTCP, true}, {"8.8.8.8", protoUDP, false}, {"8.8.4.4", protoTCP, false}, {"9.8.8.8", protoTCP, false}} {
		if dropped(v4, ip4Header(c.dst, c.proto)) != c.drop {
			t.Fatalf("%s proto %d: drop %v expected", c.dst, c.proto, c.drop)
		}
	}
	next, calls, reads := f.nextTable, f.calls, f.classifyReads
	if err := lanApply(t, f, cfg); err != nil || f.nextTable != next || f.calls != calls {
		t.Fatalf("unchanged filter was rebuilt: %v", err)
	}
	// The tables, and only the interface with rules.
	if f.classifyReads-reads != 2 {
		t.Fatalf("an unchanged filter took %d classify readings", f.classifyReads-reads)
	}

	cfg.LANDeny = append(cfg.LANDeny,
		LANDenyRule{Interface: "loop0", Destination: "203.0.113.0/24", Protocol: "any"},
		LANDenyRule{Interface: "loop0", Destination: "198.51.100.0/24", Protocol: "both"},
		LANDenyRule{Interface: "loop0", Destination: "2001:db8:dead::/48", Protocol: "udp"})
	if err := lanApply(t, f, cfg); err != nil {
		t.Fatal(err)
	}
	v4, v6 := f.bound(t, 1, 0), f.bound(t, 1, 1)
	if len(v4) != 3 || len(v6) != 1 || len(f.tables) != 4 {
		t.Fatalf("v4 %d tables, v6 %d, %d in all", len(v4), len(v6), len(f.tables))
	}
	for _, c := range []struct {
		h    []byte
		drop bool
	}{
		{ip4Header("8.8.8.8", protoTCP), true}, {ip4Header("203.0.113.77", protoICMP), true},
		{ip4Header("198.51.100.1", protoUDP), true}, {ip4Header("198.51.100.1", protoTCP), true},
		{ip4Header("198.51.100.1", protoICMP), false}, {ip4Header("198.51.101.1", protoUDP), false},
	} {
		if dropped(v4, c.h) != c.drop {
			t.Fatalf("IPv4 to %v: drop %v expected", netip.AddrFrom4([4]byte(c.h[16:20])), c.drop)
		}
	}
	if !dropped(v6, ip6Header("2001:db8:dead:1::5", protoUDP)) || dropped(v6, ip6Header("2001:db8:dead:1::5", protoTCP)) ||
		dropped(v6, ip6Header("2001:db8:deae::5", protoUDP)) {
		t.Fatal("IPv6 rule wrong")
	}

	cfg.LANDeny = nil
	if err := lanApply(t, f, cfg); err != nil {
		t.Fatal(err)
	}
	if len(f.tables) != 0 || f.inputs[1] != [2]uint32{noIndex, noIndex} || len(f.lists[2].Input) != 1 {
		t.Fatalf("removing LAN filters: tables %v, inputs %v, WAN %v", f.tables, f.inputs, f.lists[2])
	}
}

func TestLANDenyAfterVPPRestartAndMigration(t *testing.T) {
	f := newFake()
	// What an earlier version left: an ACL on the LAN interface's input.
	old, _ := f.ReplaceACL(noIndex, lanTag+"loop0", []acl_types.ACLRule{anyRule(acl_types.ACL_ACTION_API_PERMIT, false)})
	f.lists[1] = aclList{Input: []uint32{old}}
	cfg := &Config{LANDeny: []LANDenyRule{{Interface: "loop0", Destination: "8.8.8.8/32", Protocol: "tcp"}}}
	if err := lanApply(t, f, cfg); err != nil {
		t.Fatal(err)
	}
	if f.aclByTag(lanTag+"loop0") != nil || len(f.lists[1].Input) != 0 || len(f.bound(t, 1, 0)) != 1 {
		t.Fatal("earlier LAN ACL not replaced")
	}
	f.restart()
	if err := lanApply(t, f, cfg); err != nil || len(f.bound(t, 1, 0)) != 1 {
		t.Fatalf("not restored after VPP restart: %v", err)
	}
}

func TestLANDenyRemakesTablesWithOtherBucketCount(t *testing.T) {
	f := newFake()
	cfg := &Config{LANDeny: []LANDenyRule{{Interface: "loop0", Destination: "8.8.8.8/32", Protocol: "tcp"}}}
	if err := lanApply(t, f, cfg); err != nil {
		t.Fatal(err)
	}
	old := f.inputs[1][0]
	f.tables[old].Buckets = 16 // made by an earlier version
	if err := lanApply(t, f, cfg); err != nil {
		t.Fatal(err)
	}
	v4 := f.bound(t, 1, 0)
	if len(v4) != 1 || len(f.tables) != 1 || f.tables[old] != nil || v4[0].Buckets != lanBuckets ||
		!dropped(v4, ip4Header("8.8.8.8", protoTCP)) {
		t.Fatalf("table with 16 buckets not remade: tables %v, inputs %v", f.tables, f.inputs)
	}
	next := f.nextTable
	if err := lanApply(t, f, cfg); err != nil || f.nextTable != next {
		t.Fatalf("remade table rebuilt again: %v", err)
	}
}

func TestLANDenyLeavesForeignTables(t *testing.T) {
	f := newFake()
	foreign, _ := f.AddClassifyTable(make([]byte, 16), noIndex)
	f.tables[foreign].Sessions = []classifySession{{Hit: 3, Opaque: 7, Match: make([]byte, 16)}}
	f.SetInputClassify(1, false, foreign, true)
	cfg := &Config{LANDeny: []LANDenyRule{{Interface: "loop0", Destination: "8.8.8.8/32", Protocol: "tcp"}}}
	if err := lanApply(t, f, cfg); err == nil || !strings.Contains(err.Error(), "其他程序") {
		t.Fatalf("expected a conflict, got %v", err)
	}
	cfg.LANDeny = nil
	if err := lanApply(t, f, cfg); err != nil || f.inputs[1][0] != foreign || f.tables[foreign] == nil {
		t.Fatalf("foreign table touched: %v", err)
	}
}

func TestLANDenyChecksFeatureOrder(t *testing.T) {
	f := newFake()
	f.features = []string{"acl-plugin-in-ip4-fa", "abf-input-ip4", "ip4-inacl"}
	cfg := &Config{LANDeny: []LANDenyRule{{Interface: "loop0", Destination: "8.8.8.8/32", Protocol: "tcp"}}}
	if err := lanApply(t, f, cfg); err == nil || !strings.Contains(err.Error(), "abf-input-ip4") {
		t.Fatalf("expected an order error, got %v", err)
	}
}

func TestUnicastFeatures(t *testing.T) {
	out := "Feature paths configured on loop0...\r\n\r\nip4-unicast:\r\n  acl-plugin-in-ip4-fa\r\n  ip4-inacl\r\n  abf-input-ip4\r\n\r\nip6-unicast:\r\n  ip6-inacl\r\n\r\n"
	if got := unicastFeatures(out, false); !slices.Equal(got, []string{"acl-plugin-in-ip4-fa", "ip4-inacl", "abf-input-ip4"}) {
		t.Fatalf("ip4: %q", got)
	}
	if got := unicastFeatures(out, true); !slices.Equal(got, []string{"ip6-inacl"}) {
		t.Fatalf("ip6: %q", got)
	}
}

func TestInvalidForwardSourceRejected(t *testing.T) {
	for _, source := range []string{"not-a-prefix", "2001:db8::/32", "10.61.30.1/24"} {
		if validateFilters(&Config{Forwards: []Forward{{Sources: []string{source}}}}) == nil {
			t.Fatalf("accepted %s", source)
		}
	}
}
