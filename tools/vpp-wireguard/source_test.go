package main

import (
	"strings"
	"testing"
	"time"
)

func TestNewWANConfigurationFollowsSourceAndExplicitEditsCanDetach(t *testing.T) {
	f := newFixture(t)
	f.admin.opts.NATInterface = "port0.100"
	config := addWGConfig(t, f)
	stored := f.store(t).Configs[1]
	if stored.SourceInterface != "port0.100" || config.SourceInterface != "port0.100" {
		t.Fatal("WAN source was stored as a fixed address")
	}
	if _, err := f.admin.UpdateWireGuardSource(config.Interface, stored.Source, "admin"); err != nil {
		t.Fatal(err)
	}
	if f.store(t).Configs[1].SourceInterface != "port0.100" {
		t.Fatal("unchanged source detached WAN following")
	}
	if _, err := f.admin.UpdateWireGuardSource(config.Interface, "192.0.2.10", "admin"); err != nil {
		t.Fatal(err)
	}
	if f.store(t).Configs[1].SourceInterface != "" {
		t.Fatal("an explicit different source must remain fixed")
	}
}

func TestFollowSourceRetainsAddressAndRejectsDownOrWrongFamily(t *testing.T) {
	c := &wgStored{Source: "203.0.113.2", SourceInterface: "wan0.100"}
	output := "wan0.100 (up):\n L3 fe80::1/64\n L3 203.0.113.1/24\n L3 203.0.113.2/24\n"
	if got, err := wgFollowSource(c, output); err != nil || got != c.Source {
		t.Fatalf("source %q: %v", got, err)
	}
	for _, output := range []string{"wan0.100 (dn):\n L3 203.0.113.2/24\n", "wan0.100 (up):\n L3 2001:db8::1/64\n", "wan0 (up):\n L3 203.0.113.2/24\n"} {
		if _, err := wgFollowSource(c, output); err == nil {
			t.Fatalf("accepted unavailable address: %q", output)
		}
	}
}

func TestFollowWANAddressRenewalAndTemporaryLoss(t *testing.T) {
	f := newFixture(t)
	store := f.store(t)
	c := store.Configs[0]
	c.SourceInterface = "pppoe0"
	c.Source = "203.0.113.1"
	if err := f.admin.saveWGStore(store); err != nil {
		t.Fatal(err)
	}
	f.sys.addrs = "pppoe0 (up):\n L3 203.0.113.2/32\n"
	if !f.admin.reconcileWireGuardState(true) {
		t.Fatal("source change failed")
	}
	commands := strings.Join(onlyChanges(f.sys.commands), "\n")
	if !strings.Contains(commands, "wireguard delete wg0") || !strings.Contains(commands, "src 203.0.113.2") || !strings.Contains(commands, "identity mapping external pppoe0") {
		t.Fatalf("missing source or port migration: %s", commands)
	}
	updated := f.store(t).Configs[0]
	if updated.Source != "203.0.113.2" || updated.SourceInterface != "pppoe0" || !updated.Enabled || updated.PrivateKey != c.PrivateKey || len(updated.Peers) != len(c.Peers) {
		t.Fatal("configuration changed beyond its source")
	}
	for _, addrs := range []string{f.sys.addrs, "pppoe0 (up):\n", "pppoe0 (dn):\n L3 203.0.113.2/32\n"} {
		f.sys.commands, f.sys.addrs = nil, addrs
		f.admin.reconcileWireGuardState(true)
		if len(onlyChanges(f.sys.commands)) != 0 || f.store(t).Configs[0].Source != "203.0.113.2" {
			t.Fatal("stable or unavailable WAN changed the running tunnel")
		}
	}
	f.sys.addrs, f.sys.cliFail = "pppoe0 (up):\n L3 203.0.113.3/32\n", "wireguard create"
	if f.admin.reconcileWireGuardState(true) || f.store(t).Configs[0].Source != "203.0.113.2" {
		t.Fatal("failed recreation must be retried from the saved configuration")
	}
	f.sys.cliFail, f.sys.ifaces = "", ""
	if !f.admin.reconcileWireGuardState(true) || f.store(t).Configs[0].Source != "203.0.113.3" {
		t.Fatal("source change did not recover")
	}
}

func TestTickFollowsWANWithoutVPPRestart(t *testing.T) {
	f := newFixture(t)
	store := f.store(t)
	store.Configs[0].SourceInterface = "wan0.100"
	if err := f.admin.saveWGStore(store); err != nil {
		t.Fatal(err)
	}
	stamp := fileStamp{Ino: 7, Ctime: time.Unix(5000, 0).UnixNano()}
	f.admin.stamp = func(string) (fileStamp, error) { return stamp, nil }
	f.admin.wgApplied = stamp
	f.sys.addrs = "wan0.100 (up):\n L3 203.0.113.10/24\n"
	f.admin.wireGuardTick(time.Unix(6000, 0))
	if f.store(t).Configs[0].Source != "203.0.113.10" {
		t.Fatal("DHCP renewal was ignored in the same VPP run")
	}
	f.sys.commands = nil
	f.admin.wireGuardTick(time.Unix(6002, 0))
	if len(onlyChanges(f.sys.commands)) != 0 {
		t.Fatal("stable source reconfigured VPP")
	}
}

func TestRestoredSourceReplacesLiveTunnelAfterManagerRestart(t *testing.T) {
	f := newFixture(t)
	store := f.store(t)
	c := store.Configs[0]
	c.SourceInterface = "wan0.100"
	if err := f.admin.saveWGStore(store); err != nil {
		t.Fatal(err)
	}
	f.sys.addrs = "wan0.100 (up):\n L3 " + c.Source + "/24\n"
	f.sys.wgInterfaces = "[0] wg0 src:203.0.113.250 port:51820 private-key:hidden\n"
	if !f.admin.reconcileWireGuardState(true) {
		t.Fatal("live source was not restored")
	}
	commands := strings.Join(onlyChanges(f.sys.commands), "\n")
	if !strings.Contains(commands, "wireguard delete wg0") || !strings.Contains(commands, "src "+c.Source) {
		t.Fatal("different live source survived reconciliation")
	}
}
