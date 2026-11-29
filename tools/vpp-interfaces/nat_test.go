package main

import (
	"slices"
	"strings"
	"testing"
)

// ownPool100 is what gives eth0.100 (10.61.10.2) a pool of its own in table 100, without its
// output feature, which it has already.
var ownPool100 = []string{
	"ip table add 100",
	"create loopback interface instance 100",
	"set interface ip table loop100 100",
	"set interface state loop100 up",
	"ip route add 0.0.0.0/0 table 100 via ip4-lookup-in-table 0",
	"nat44 ei add address 10.61.10.2 tenant-vrf 100",
	"nat44 ei context eth0.100 loop100",
	"nat44 ei pool receive 10.61.10.2 eth0.100",
}

func TestOwnPoolLinesParse(t *testing.T) {
	file := parseCLI(installerFile + strings.Join(ownPool100, "\n") + "\n")
	file.remove(file.own("eth0.100", lineNATAddress)...)
	pool := exitPool(file, "eth0.100")
	if pool == nil || pool.addr.String() != "10.61.10.2" || pool.vrf != 100 || pool.loop != "loop100" || !pool.block || len(pool.lines) != len(ownPool100) {
		t.Fatalf("pool %+v", pool)
	}
	if !natEnabled(file, "eth0.100") {
		t.Fatal("an exit with its own pool is an exit")
	}
	// The loopback is named by the context: it is not free to delete.
	if len(file.references("loop100")) != 2 {
		t.Fatalf("references of loop100: %d", len(file.references("loop100")))
	}
	// ED's form after the system page's switch: the pool line without tenant-vrf.
	ed := parseCLI(strings.Replace(edFile, "nat44 add interface address eth0.100\n", "nat44 add address 10.61.10.2\n", 1))
	if pool := exitPool(ed, "eth0.100"); pool == nil || pool.vrf != 0 || !natEnabled(ed, "eth0.100") {
		t.Fatalf("ED pool %+v", pool)
	}
}

// A static exit beside one on DHCP gets a pool of its own, inserted with its output feature.
func TestStaticExitBesideADynamicOne(t *testing.T) {
	file := strings.Replace(installerFile, "set interface ip address eth0.100 10.61.10.2/24\nip route add 0.0.0.0/0 via 10.61.10.1 eth0.100\n", "set dhcp client intfc eth0.100\n", 1)
	file += "set interface ip address eth1 192.0.2.2/24\n"
	s, sys, path := setup(t, file, "")
	sys.live.Tables = map[uint32]bool{100: true} // taken in VPP: the next one is used
	if _, err := s.SetNAT("eth1", true, "admin"); err != nil {
		t.Fatal(err)
	}
	want := []string{"ip table add 101", "create loopback interface instance 101", "set interface ip table loop101 101", "set interface state loop101 up",
		"ip route add 0.0.0.0/0 table 101 via ip4-lookup-in-table 0", "nat44 ei add address 192.0.2.2 tenant-vrf 101",
		"set interface nat44 ei out eth1 output-feature", "nat44 ei context eth1 loop101", "nat44 ei pool receive 192.0.2.2 eth1"}
	if !slices.Equal(sys.commands, want) {
		t.Fatalf("commands %q", sys.commands)
	}
	if got := read(t, path); !strings.HasSuffix(got, "set interface ip address eth1 192.0.2.2/24\n"+strings.Join(want, "\n")+"\n") || !strings.Contains(got, "nat44 ei add interface address eth0.100\n") {
		t.Fatalf("file:\n%s", got)
	}
	s.Confirm("admin")
	// The address its pool is cannot change under it.
	if _, err := s.SetAddresses("eth1", []string{"192.0.2.3/24"}, "admin"); err == nil || !strings.Contains(err.Error(), "地址池") {
		t.Fatalf("address change of an own-pool exit: %v", err)
	}
	if _, err := s.SetFamily("eth1", false, Family{Mode: modeDHCP}, "admin"); err == nil || !strings.Contains(err.Error(), "地址池") {
		t.Fatalf("DHCP on an own-pool exit: %v", err)
	}
	// Off again: the pool, the context and the loopback go with it.
	sys.commands = nil
	if _, err := s.SetNAT("eth1", false, "admin"); err != nil {
		t.Fatal(err)
	}
	want = []string{"nat44 ei context eth1 loop101 del", "nat44 ei add address 192.0.2.2 tenant-vrf 101 del", "set interface nat44 ei out eth1 output-feature del",
		"ip route del 0.0.0.0/0 table 101 via ip4-lookup-in-table 0", "delete loopback interface intfc loop101", "ip table del 101"}
	if !slices.Equal(sys.commands, want) {
		t.Fatalf("off %q", sys.commands)
	}
	if got := read(t, path); got != file {
		t.Fatalf("file after off:\n%s", got)
	}
	sys.commands = nil
	s.Rollback("admin")
	want = []string{"ip table add 101", "create loopback interface instance 101", "set interface ip table loop101 101", "set interface state loop101 up",
		"ip route add 0.0.0.0/0 table 101 via ip4-lookup-in-table 0",
		"set interface nat44 ei out eth1 output-feature", "nat44 ei add address 192.0.2.2 tenant-vrf 101", "nat44 ei context eth1 loop101", "nat44 ei pool receive 192.0.2.2 eth1"}
	if !slices.Equal(sys.commands, want) {
		t.Fatalf("undo of off %q", sys.commands)
	}
}

func TestEIExitRefusals(t *testing.T) {
	// Two dynamic exits cannot be told apart under EI.
	file := strings.Replace(installerFile, "set interface ip address eth0.100 10.61.10.2/24\nip route add 0.0.0.0/0 via 10.61.10.1 eth0.100\n", "set dhcp client intfc eth0.100\n", 1)
	s, _, _ := setup(t, file+"set dhcp client intfc eth1\n", "")
	if _, err := s.SetNAT("eth1", true, "admin"); err == nil || !strings.Contains(err.Error(), "NAT44-ED") {
		t.Fatalf("two dynamic exits: %v", err)
	}
	// Without the context plugin.
	s, sys, _ := setup(t, installerFile+"set dhcp client intfc eth1\n", "")
	sys.live.EIContext = false
	if _, err := s.SetNAT("eth1", true, "admin"); err == nil || !strings.Contains(err.Error(), "nat_ei_context") {
		t.Fatalf("no context plugin: %v", err)
	}
	// A single exit needs neither.
	file = strings.Replace(installerFile, "nat44 ei add interface address eth0.100\nset interface nat44 ei out eth0.100 output-feature\n", "", 1)
	s, sys, _ = setup(t, file, "")
	sys.live.EIContext = false
	if _, err := s.SetNAT("eth0.100", true, "admin"); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(sys.commands, []string{"nat44 ei add interface address eth0.100", "set interface nat44 ei out eth0.100 output-feature"}) {
		t.Fatalf("commands %q", sys.commands)
	}
}

// Under ED every exit takes its address from the interface: ED chooses by exit.
func TestEDExitsNeedNoOwnPool(t *testing.T) {
	s, sys, _ := setup(t, edFile+"set dhcp client intfc eth1\n", "")
	sys.live.NAT, sys.live.EIContext = natED, false
	if _, err := s.SetNAT("eth1", true, "admin"); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(sys.commands, []string{"nat44 add interface address eth1", "set interface nat44 out eth1 output-feature"}) {
		t.Fatalf("commands %q", sys.commands)
	}
}

// Off under ED after the system page's switch: the EI lines it keeps as comments go too.
func TestOwnPoolOffUnderED(t *testing.T) {
	file := strings.Replace(edFile, "nat44 add interface address eth0.100\n", "#ei-only: nat44 ei add address 10.61.10.2 tenant-vrf 100\nnat44 add address 10.61.10.2\n#ei-only: nat44 ei context eth0.100 loop100\n#ei-only: nat44 ei pool receive 10.61.10.2 eth0.100\n", 1)
	s, sys, path := setup(t, file, "")
	sys.live.NAT = natED
	if _, err := s.SetNAT("eth0.100", false, "admin"); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(sys.commands, []string{"nat44 add address 10.61.10.2 del", "set interface nat44 out eth0.100 output-feature del"}) {
		t.Fatalf("commands %q", sys.commands)
	}
	if got := read(t, path); strings.Contains(got, "10.61.10.2 ") || strings.Contains(got, "ei-only") || strings.Contains(got, "out eth0.100") {
		t.Fatalf("file:\n%s", got)
	}
}
