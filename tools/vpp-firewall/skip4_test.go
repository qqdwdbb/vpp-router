package main

import (
	"slices"
	"testing"

	"go.fd.io/govpp/binapi/acl_types"
)

const wanIndex = 2 // port0.100 of newFake

func ipv6Firewall() *Config { return &Config{IPv6Firewall: true} }

func skips(t *testing.T, f *fakeVPP, want bool) {
	t.Helper()
	if f.noACL4[wanIndex] != want {
		t.Fatalf("IPv4 skips the outbound ACL: %v, want %v (lists %v)", f.noACL4[wanIndex], want, f.lists)
	}
}

func TestOutboundACLLeavesIPv4Out(t *testing.T) {
	f := newFake()
	if err := lanApply(t, f, ipv6Firewall()); err != nil {
		t.Fatal(err)
	}
	skips(t, f, true)
	if list := f.lists[wanIndex]; len(list.Input) != 1 || len(list.Output) != 1 {
		t.Fatalf("the ACLs themselves must stay for IPv6: %+v", list)
	}
	if len(f.noACL4) != 1 {
		t.Fatalf("another interface was touched: %v", f.noACL4)
	}
	calls := f.calls
	if err := lanApply(t, f, ipv6Firewall()); err != nil || f.calls != calls {
		t.Fatalf("nothing to do made %d calls, error %v", f.calls-calls, err)
	}

	// Something put the node back (the plugin does when an etype whitelist is set).
	f.noACL4[wanIndex] = false
	if err := lanApply(t, f, ipv6Firewall()); err != nil {
		t.Fatal(err)
	}
	skips(t, f, true)

	// VPP restarts, and the firewall goes off: no feature is left to undo.
	f.restart()
	if err := lanApply(t, f, ipv6Firewall()); err != nil {
		t.Fatal(err)
	}
	skips(t, f, true)
	if err := lanApply(t, f, &Config{}); err != nil {
		t.Fatal(err)
	}
	if len(f.lists) != 0 || len(f.acls) != 0 || len(f.noACL4) != 0 {
		t.Fatalf("left %v %v %v", f.lists, f.acls, f.noACL4)
	}
}

// Another program's ACL must see IPv4, whichever direction it is in and whenever it comes.
func TestOtherACLsKeepIPv4OutboundChecks(t *testing.T) {
	const other = 77
	for name, add := range map[string]func(*aclList){
		"output": func(l *aclList) { l.Output = append([]uint32{other}, l.Output...) },
		"input":  func(l *aclList) { l.Input = append([]uint32{other}, l.Input...) },
	} {
		for _, before := range []bool{true, false} {
			f := newFake()
			f.acls = append(f.acls, aclEntry{Index: other, Tag: "someone", Rules: []acl_types.ACLRule{anyRule(acl_types.ACL_ACTION_API_DENY, false)}})
			f.nextACL = 80
			put := func() {
				list := f.lists[wanIndex]
				add(&list)
				f.lists[wanIndex] = list
			}
			if before {
				put()
			} else {
				if err := lanApply(t, f, ipv6Firewall()); err != nil {
					t.Fatal(err)
				}
				skips(t, f, true)
				put()
			}
			if err := lanApply(t, f, ipv6Firewall()); err != nil {
				t.Fatal(name, err)
			}
			skips(t, f, false)
			list := f.lists[wanIndex]
			if !slices.Contains(append(slices.Clone(list.Input), list.Output...), other) {
				t.Fatalf("%s: the other ACL was dropped: %+v", name, list)
			}
			// It goes away again.
			notOther := func(i uint32) bool { return i == other }
			f.lists[wanIndex] = aclList{slices.DeleteFunc(slices.Clone(list.Input), notOther), slices.DeleteFunc(slices.Clone(list.Output), notOther)}
			if err := lanApply(t, f, ipv6Firewall()); err != nil {
				t.Fatal(name, err)
			}
			skips(t, f, true)
		}
	}
}

// Taking this service's ACL away from an interface that keeps another one gives the other
// its IPv4 back first; if VPP refuses, the list stays and the next round tries again.
func TestIPv4ChecksComeBackBeforeTheListChanges(t *testing.T) {
	for name, cfg := range map[string]*Config{"firewall off": {}, "still on": ipv6Firewall()} {
		f := newFake()
		if err := lanApply(t, f, ipv6Firewall()); err != nil {
			t.Fatal(err)
		}
		list := f.lists[wanIndex]
		list.Output = []uint32{77, list.Output[0]}
		if name == "still on" {
			list.Output = []uint32{77} // ours was taken out by hand, the node is still off
		}
		f.lists[wanIndex] = list
		f.failFeature = true
		if err := lanApply(t, f, cfg); err == nil {
			t.Fatalf("%s: a filter that IPv4 passes by was not reported", name)
		}
		if !slices.Equal(f.lists[wanIndex].Output, list.Output) {
			t.Fatalf("%s: the list changed to %v", name, f.lists[wanIndex])
		}
		f.failFeature = false
		if err := lanApply(t, f, cfg); err != nil {
			t.Fatal(name, err)
		}
		skips(t, f, false)
	}
}

func TestFirewallWorksWhenSkippingFails(t *testing.T) {
	f := newFake()
	f.failFeature = true
	if err := lanApply(t, f, ipv6Firewall()); err != nil {
		t.Fatalf("losing only speed failed the firewall: %v", err)
	}
	skips(t, f, false)
	if list := f.lists[wanIndex]; len(list.Input) != 1 || len(list.Output) != 1 {
		t.Fatalf("lists %+v", list)
	}
}

func TestPassesIPv4(t *testing.T) {
	permit, deny, reflect := acl_types.ACL_ACTION_API_PERMIT, acl_types.ACL_ACTION_API_DENY, acl_types.ACL_ACTION_API_PERMIT_REFLECT
	if !passesIPv4(outboundRules(ipv6Firewall())) {
		t.Fatal("the outbound rules of this service")
	}
	tcp := anyRule(permit, false)
	tcp.Proto = protoTCP
	for name, rules := range map[string][]acl_types.ACLRule{
		"empty":        nil,
		"IPv6 only":    {anyRule(permit, true)},
		"deny":         {anyRule(deny, false)},
		"sessions":     {anyRule(reflect, false)},
		"deny first":   {anyRule(deny, false), anyRule(permit, false)},
		"one protocol": {tcp, anyRule(deny, false)},
	} {
		if passesIPv4(rules) {
			t.Errorf("%s: passes all IPv4", name)
		}
	}
	if !passesIPv4([]acl_types.ACLRule{anyRule(reflect, true), anyRule(permit, false)}) {
		t.Error("an IPv6 rule ahead changes nothing for IPv4")
	}
}

func TestArcFeatures(t *testing.T) {
	out := "Feature paths configured on wan0.100...\r\n\r\nip4-output:\r\n  gso-ip4\r\n  acl-plugin-out-ip4-fa\r\n\r\nip6-output:\r\n  acl-plugin-out-ip6-fa\r\n"
	if got := arcFeatures(out, outputArc4); !slices.Equal(got, []string{"gso-ip4", outputACL4}) {
		t.Fatal(got)
	}
}
