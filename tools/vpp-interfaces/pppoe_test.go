package main

import (
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// The installer's line names the NIC's Linux name too (for the PADT sent when VPP exits).
func TestParseInstallerPPPoELine(t *testing.T) {
	text := "create pppoe client port0.100 host-uniq 1 name pppoe0 linux-ifname eth2 username u password p " +
		"use-peer-dns add-default-route4 add-default-route6 ip4-hint-file /var/lib/vpp-router/pppoe0.ip4"
	line := parseLine(text)
	if line.kind != linePPPoE || line.iface != "pppoe0" || line.base != "port0.100" {
		t.Fatalf("line %+v", line)
	}
	if !slices.Equal(line.pppoe.rest, []string{"linux-ifname", "eth2", "use-peer-dns", "add-default-route4", "add-default-route6",
		"ip4-hint-file", "/var/lib/vpp-router/pppoe0.ip4"}) {
		t.Fatalf("rest %q", line.pppoe.rest)
	}
}

func TestParsePPPoELine(t *testing.T) {
	line := parseLine("create pppoe client eth0.100 host-uniq 1 name pppoe0 username u@isp password s3cret use-peer-dns add-default-route4 mtu 1480 ip4-hint-file /var/lib/vpp-router/pppoe0.ip4")
	if line.kind != linePPPoE || line.iface != "pppoe0" || line.base != "eth0.100" {
		t.Fatalf("line %+v", line)
	}
	c := line.pppoe
	if c.hostUniq != 1 || c.username != "u@isp" || c.password != "s3cret" || !slices.Equal(c.rest, []string{"use-peer-dns", "add-default-route4", "mtu", "1480", "ip4-hint-file", "/var/lib/vpp-router/pppoe0.ip4"}) {
		t.Fatalf("config %+v", c)
	}
	if c.command() != "create pppoe client eth0.100 host-uniq 1 name pppoe0 username u@isp password s3cret use-peer-dns add-default-route4 mtu 1480 ip4-hint-file /var/lib/vpp-router/pppoe0.ip4" {
		t.Fatalf("command %q", c.command())
	}
	if c.deleteCommand() != "create pppoe client eth0.100 host-uniq 1 del" {
		t.Fatalf("delete %q", c.deleteCommand())
	}
	if got := line.shownText(); strings.Contains(got, "s3cret") || !strings.Contains(got, "password ******") {
		t.Fatalf("shown %q", got)
	}
	// Lines the panel cannot match with an interface stay other lines.
	for _, text := range []string{
		"create pppoe client eth0.100 host-uniq 1 username u password p", // no name
		"create pppoe client eth0.100 host-uniq 1 del",
		"create pppoe client sw-if-index 2 host-uniq 1 name pppoe0",
		"create pppoe client eth0.100 host-uniq 1 name pppoe0 frobnicate",
	} {
		if parseLine(text).kind != lineOther {
			t.Fatalf("%q read as %v", text, parseLine(text).kind)
		}
	}
}

func TestRedact(t *testing.T) {
	text := "create pppoe client: unknown input `password hunter2 use-peer-dns'"
	if got := redact(text); strings.Contains(got, "hunter2") {
		t.Fatalf("redact %q", got)
	}
}

const pppoeFile = installerFile + "create pppoe client eth0.100 host-uniq 1 name pppoe0 username u@isp password s3cret use-peer-dns add-default-route4\n"

func pppoeLive() *liveState {
	live := installerLive()
	live.Interfaces = append(live.Interfaces, &liveInterface{Index: 6, Name: "pppoe0", Hardware: true, Up: true, Link: true, MTU: 1492,
		Addresses: []netip.Prefix{pfx("100.64.1.2/32")}, PPPoE: &livePPPoE{State: "session", Session: 7, ACMAC: "02:00:00:00:00:09"}})
	return live
}

func TestCreatePPPoEOnAnExit(t *testing.T) {
	s, sys, path := setup(t, installerFile, "")
	state, err := s.CreateDevice(DeviceRequest{Kind: "pppoe", Parent: "eth0.100", Username: "u@isp", Password: "s3cret"}, "admin")
	if err != nil {
		t.Fatal(err)
	}
	create := "create pppoe client eth0.100 host-uniq 1 name pppoe0 username u@isp password s3cret use-peer-dns add-default-route4 add-default-route6 ip4-hint-file /var/lib/vpp-router/pppoe0.ip4"
	want := []string{create, "nat44 ei add interface address pppoe0", "set interface nat44 ei out pppoe0 output-feature"}
	if !slices.Equal(sys.commands, want) {
		t.Fatalf("commands %q", sys.commands)
	}
	text := read(t, path)
	if !strings.Contains(text, "ip route add 0.0.0.0/0 via 10.61.10.1 eth0.100\n"+create+"\n") {
		t.Fatalf("the client does not follow its interface:\n%s", text)
	}
	if !strings.Contains(text, "user-sessions 16384\nnat44 ei add interface address pppoe0\nset interface nat44 ei out pppoe0 output-feature\n") {
		t.Fatalf("exit lines:\n%s", text)
	}
	// The page sees neither the password nor the undo commands, which have it.
	data, _ := json.Marshal(state)
	if strings.Contains(string(data), "s3cret") {
		t.Fatalf("password in the state: %s", data)
	}
	sys.commands = nil
	s.Rollback("admin")
	if !slices.Equal(sys.commands, []string{"set interface nat44 ei out pppoe0 output-feature del", "nat44 ei add interface address pppoe0 del", "create pppoe client eth0.100 host-uniq 1 del"}) {
		t.Fatalf("undo %q", sys.commands)
	}
	if read(t, path) != installerFile {
		t.Fatalf("rollback left\n%s", read(t, path))
	}
}

func TestCreatePPPoERefusals(t *testing.T) {
	s, _, _ := setup(t, pppoeFile, "")
	s.sys.(*fakeSystem).live = pppoeLive()
	for name, q := range map[string]DeviceRequest{
		"no password":       {Kind: "pppoe", Parent: "eth1", Username: "u"},
		"space in password": {Kind: "pppoe", Parent: "eth1", Username: "u", Password: "a b"},
		"bridged":           {Kind: "pppoe", Parent: "eth0", Username: "u", Password: "p"},
		"loopback":          {Kind: "pppoe", Parent: "loop0", Username: "u", Password: "p"},
		"second client":     {Kind: "pppoe", Parent: "eth0.100", Username: "u", Password: "p"},
		"other program's":   {Kind: "pppoe", Parent: "wg0", Username: "u", Password: "p"},
	} {
		if _, err := s.CreateDevice(q, "admin"); err == nil {
			t.Fatalf("%s: accepted", name)
		}
	}
	// A second port gets the next name and Host-Uniq.
	q := DeviceRequest{Kind: "pppoe", Parent: "eth1", Username: "v", Password: "w"}
	file := parseCLI(pppoeFile)
	c, err := pppoeCreate(file, pppoeLive(), q)
	if err != nil || c.name != "pppoe1" || c.hostUniq != 2 {
		t.Fatalf("second client %+v, %v", c, err)
	}
}

func TestPPPoEView(t *testing.T) {
	s, sys, _ := setup(t, pppoeFile, "")
	sys.live = pppoeLive()
	state := s.State()
	for _, v := range state.Interfaces {
		switch v.Name {
		case "pppoe0":
			if v.Kind != "pppoe" || v.IPv4.Mode != modePPPoE || v.PPPoE == nil || v.PPPoE.Username != "u@isp" || !v.PPPoE.Password || v.PPPoE.State != "session" || v.NATReason != "" || v.Reason != "" {
				t.Fatalf("view %+v %+v", v, v.PPPoE)
			}
			if v.DeleteReason != "" {
				t.Fatalf("pppoe0 cannot be deleted: %s", v.DeleteReason)
			}
		case "eth0.100":
			if v.PPPoEReason == "" || v.BridgeReason == "" || v.DeleteReason == "" {
				t.Fatalf("eth0.100 %+v", v)
			}
			for _, ref := range v.References {
				if strings.Contains(ref, "s3cret") {
					t.Fatalf("password in a reference: %q", ref)
				}
			}
		case "eth1":
			if v.PPPoEReason != "" {
				t.Fatalf("eth1 cannot dial: %s", v.PPPoEReason)
			}
		}
	}
	data, _ := json.Marshal(state)
	if strings.Contains(string(data), "s3cret") {
		t.Fatalf("password in the state: %s", data)
	}
}

func TestSetPPPoEAccount(t *testing.T) {
	s, sys, path := setup(t, pppoeFile, "")
	sys.live = pppoeLive()
	if _, err := s.SetPPPoE(PPPoERequest{Interface: "pppoe0", Username: "u@isp"}, "admin"); err == nil {
		t.Fatal("no change accepted")
	}
	if _, err := s.SetPPPoE(PPPoERequest{Interface: "pppoe0", Username: "x y"}, "admin"); err == nil {
		t.Fatal("bad account accepted")
	}
	if _, err := s.SetPPPoE(PPPoERequest{Interface: "pppoe0", Username: "new@isp"}, "admin"); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(sys.commands, []string{"set pppoe client pppoe0 username new@isp password s3cret", "pppoe client restart pppoe0"}) {
		t.Fatalf("commands %q", sys.commands)
	}
	if !strings.Contains(read(t, path), "name pppoe0 username new@isp password s3cret use-peer-dns add-default-route4\n") {
		t.Fatalf("file\n%s", read(t, path))
	}
	sys.commands = nil
	s.Rollback("admin")
	if !slices.Equal(sys.commands, []string{"set pppoe client pppoe0 username u@isp password s3cret", "pppoe client restart pppoe0"}) {
		t.Fatalf("undo %q", sys.commands)
	}
	if read(t, path) != pppoeFile {
		t.Fatalf("rollback left\n%s", read(t, path))
	}
	// Both families are the client's: a PPPoX interface takes no RAs, so no SLAAC or DHCPv6.
	if _, err := s.SetFamily("pppoe0", false, Family{Mode: modeDHCP}, "admin"); err == nil {
		t.Fatal("IPv4 of pppoe0 changed")
	}
	for _, mode := range []string{modeSLAAC, modeDHCP6, modeNone} {
		if _, err := s.SetFamily("pppoe0", true, Family{Mode: mode}, "admin"); err == nil {
			t.Fatalf("IPv6 of pppoe0 set to %s", mode)
		}
	}
	// SLAAC an older panel wrote there can be taken out.
	s, sys, _ = setup(t, pppoeFile+"ip6 nd address autoconfig pppoe0 default-route\n", "")
	sys.live = pppoeLive()
	if _, err := s.SetFamily("pppoe0", true, Family{Mode: modeNone}, "admin"); err != nil {
		t.Fatal(err)
	}
}

func TestDeletePPPoE(t *testing.T) {
	file := pppoeFile + "nat44 ei add interface address pppoe0\nset interface nat44 ei out pppoe0 output-feature\n"
	s, sys, path := setup(t, file, "")
	sys.live = pppoeLive()
	if _, err := s.DeleteDevice("pppoe0", "admin"); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(read(t, path), "out pppoe0") || !strings.Contains(read(t, path), "add interface address eth0.100") {
		t.Fatalf("WAN NAT cleanup: %s", read(t, path))
	}
	if _, err := s.Rollback("admin"); err != nil || read(t, path) != file {
		t.Fatalf("WAN NAT rollback: %v", err)
	}
	if _, err := s.SetBridge("eth0.100", 1, false, "admin"); err == nil {
		t.Fatal("the access interface joined a bridge")
	}
	s, sys, path = setup(t, pppoeFile, "")
	sys.live = pppoeLive()
	if _, err := s.DeleteDevice("pppoe0", "admin"); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(sys.commands, []string{"create pppoe client eth0.100 host-uniq 1 del"}) {
		t.Fatalf("commands %q", sys.commands)
	}
	if read(t, path) != installerFile {
		t.Fatalf("left\n%s", read(t, path))
	}
	sys.commands = nil
	s.Rollback("admin")
	if !slices.Equal(sys.commands, []string{"create pppoe client eth0.100 host-uniq 1 name pppoe0 username u@isp password s3cret use-peer-dns add-default-route4"}) {
		t.Fatalf("undo %q", sys.commands)
	}
}

func TestParsePPPoEStatus(t *testing.T) {
	clients := parsePPPoEClients("[0] sw-if-index 2 host-uniq 1 pppox-sw-if-index 6 state PPPOE_CLIENT_SESSION session-id 7 ac-mac-address 02:00:00:00:00:09\n" +
		"[1] sw-if-index 5 host-uniq 2 pppox-sw-if-index 8 state PPPOE_CLIENT_DISCOVERY session-id 0 ac-mac-address 00:00:00:00:00:00\n")
	if c := clients[6]; c == nil || c.State != "session" || c.Session != 7 || c.ACMAC != "02:00:00:00:00:09" {
		t.Fatalf("client 6 %+v", c)
	}
	c := clients[8]
	if c == nil || c.State != "discovery" || c.ACMAC != "" {
		t.Fatalf("client 8 %+v", c)
	}
	parsePPPoEDebug("[1] access-interface eth1 host-uniq 2\n    pppoe state PPPOE_CLIENT_DISCOVERY session-id 0 pppox-sw-if-index 8\n    reconnects 3 last-disconnect auth-fail next-discovery 25.0s\n    auth-failures 2\n", c)
	if c.Reconnects != 3 || c.Last != "auth-fail" || c.AuthFails != 2 {
		t.Fatalf("debug %+v", c)
	}
}

func TestCreatePPPoEWithoutThePlugin(t *testing.T) {
	s, sys, path := setup(t, installerFile, "")
	sys.live.PPPoEPlugin = false
	if state := s.State(); state.PPPoEPlugin {
		t.Fatal("the page is offered PPPoE without the plugin")
	}
	_, err := s.CreateDevice(DeviceRequest{Kind: "pppoe", Parent: "eth0.100", Username: "u@isp", Password: "s3cret"}, "admin")
	if err == nil || !strings.Contains(err.Error(), "pppoeclient") || strings.Contains(err.Error(), "s3cret") {
		t.Fatalf("error %v", err)
	}
	if len(sys.commands) != 0 || read(t, path) != installerFile {
		t.Fatalf("commands %q, file\n%s", sys.commands, read(t, path))
	}
}

// pppoeIPv6File has the installer's IPv6 lines on the interface the client will dial on.
const pppoeIPv6File = installerFile + `enable ip6 interface eth0.100
ip6 nd eth0.100 ra-suppress
ip6 nd address autoconfig eth0.100 default-route
dhcp6 pd client eth0.100 prefix group wan-pd
enable ip6 interface loop0
set ip6 address loop0 prefix group wan-pd ::1/64
`

const pdSyncConfig = `{
  "lan_interface": "loop0",
  "wan_interface": "eth0.100",
  "prefix_group": "wan-pd"
}
`

// setupPDSync is setup with pd-sync's configuration and a recorder of the commands run outside VPP.
func setupPDSync(t *testing.T, content string) (*Service, *fakeSystem, string, string, *[]string) {
	t.Helper()
	s, sys, path := setup(t, content, "")
	pdsync := filepath.Join(t.TempDir(), "router-sync.json")
	if err := os.WriteFile(pdsync, []byte(pdSyncConfig), 0o644); err != nil {
		t.Fatal(err)
	}
	s.opts.PDSync, s.opts.PDSyncUnit = pdsync, "vpp-router-sync.service"
	var ran []string
	s.run = func(name string, args ...string) error {
		ran = append(ran, name+" "+strings.Join(args, " "))
		return nil
	}
	return s, sys, path, pdsync, &ran
}

func TestCreatePPPoEMovesIPv6(t *testing.T) {
	s, sys, path, pdsync, ran := setupPDSync(t, pppoeIPv6File)
	if state := s.State(); !slices.ContainsFunc(state.Interfaces, func(v InterfaceView) bool { return v.Name == "eth0.100" && v.PD == "wan-pd" && v.PDSync }) {
		t.Fatalf("eth0.100 does not show its delegation: %+v", state.Interfaces)
	}
	if _, err := s.CreateDevice(DeviceRequest{Kind: "pppoe", Parent: "eth0.100", Username: "u@isp", Password: "s3cret", IPv6: true}, "admin"); err != nil {
		t.Fatal(err)
	}
	create := "create pppoe client eth0.100 host-uniq 1 name pppoe0 username u@isp password s3cret use-peer-dns add-default-route4 add-default-route6 ip4-hint-file /var/lib/vpp-router/pppoe0.ip4"
	want := []string{create,
		"dhcp6 pd client eth0.100 disable", "dhcp6 pd client pppoe0 prefix group wan-pd",
		"ip6 nd address autoconfig eth0.100 disable", "ip6 nd address autoconfig eth0.100",
		"nat44 ei add interface address pppoe0", "set interface nat44 ei out pppoe0 output-feature"}
	if !slices.Equal(sys.commands, want) {
		t.Fatalf("commands %q", sys.commands)
	}
	text := read(t, path)
	if !strings.Contains(text, "ip6 nd address autoconfig eth0.100\n") || strings.Contains(text, "dhcp6 pd client eth0.100") ||
		!strings.Contains(text, "\ndhcp6 pd client pppoe0 prefix group wan-pd\n") ||
		strings.Index(text, create) > strings.Index(text, "dhcp6 pd client pppoe0") {
		t.Fatalf("file\n%s", text)
	}
	if got := read(t, pdsync); got != strings.Replace(pdSyncConfig, `"eth0.100"`, `"pppoe0"`, 1) {
		t.Fatalf("pd-sync\n%s", got)
	}
	if !slices.Equal(*ran, []string{"systemctl restart vpp-router-sync.service"}) {
		t.Fatalf("ran %q", *ran)
	}
	sys.commands, *ran = nil, nil
	s.Rollback("admin")
	wantUndo := []string{"set interface nat44 ei out pppoe0 output-feature del", "nat44 ei add interface address pppoe0 del",
		"ip6 nd address autoconfig eth0.100 disable", "ip6 nd address autoconfig eth0.100 default-route",
		"dhcp6 pd client pppoe0 disable", "dhcp6 pd client eth0.100 prefix group wan-pd",
		"create pppoe client eth0.100 host-uniq 1 del"}
	if !slices.Equal(sys.commands, wantUndo) {
		t.Fatalf("undo %q", sys.commands)
	}
	if read(t, path) != pppoeIPv6File || read(t, pdsync) != pdSyncConfig || !slices.Equal(*ran, []string{"systemctl restart vpp-router-sync.service"}) {
		t.Fatalf("rollback left\n%s\n%s\nran %q", read(t, path), read(t, pdsync), *ran)
	}
}

func TestCreatePPPoEKeepsIPv6Unless(t *testing.T) {
	s, sys, path, pdsync, ran := setupPDSync(t, pppoeIPv6File)
	if _, err := s.CreateDevice(DeviceRequest{Kind: "pppoe", Parent: "eth0.100", Username: "u", Password: "p"}, "admin"); err != nil {
		t.Fatal(err)
	}
	if slices.ContainsFunc(sys.commands, func(c string) bool { return strings.HasPrefix(c, "dhcp6") || strings.Contains(c, "autoconfig") }) {
		t.Fatalf("commands %q", sys.commands)
	}
	// eth0.100 keeps its IPv6 default route, so the session does not add a second one.
	if !strings.HasSuffix(sys.commands[0], " use-peer-dns add-default-route4 ip4-hint-file /var/lib/vpp-router/pppoe0.ip4") {
		t.Fatalf("create %q", sys.commands[0])
	}
	if !strings.Contains(read(t, path), "dhcp6 pd client eth0.100 prefix group wan-pd\n") || read(t, pdsync) != pdSyncConfig || len(*ran) != 0 {
		t.Fatalf("IPv6 moved without being asked\n%s", read(t, path))
	}
	// Nothing to move: no delegation on the interface.
	s, _, path = setup(t, installerFile, "")
	if _, err := s.CreateDevice(DeviceRequest{Kind: "pppoe", Parent: "eth0.100", Username: "u", Password: "p", IPv6: true}, "admin"); err == nil {
		t.Fatal("moved a delegation that is not there")
	}
	if read(t, path) != installerFile {
		t.Fatalf("file\n%s", read(t, path))
	}
}

func TestDeletePPPoEMovesIPv6Back(t *testing.T) {
	moved := strings.Replace(strings.Replace(pppoeIPv6File, "ip6 nd address autoconfig eth0.100 default-route\ndhcp6 pd client eth0.100 prefix group wan-pd\n",
		"ip6 nd address autoconfig eth0.100\n", 1), "", "", 1) +
		"create pppoe client eth0.100 host-uniq 1 name pppoe0 username u@isp password s3cret use-peer-dns add-default-route4 add-default-route6\n" +
		"dhcp6 pd client pppoe0 prefix group wan-pd\n"
	s, sys, path, pdsync, ran := setupPDSync(t, moved)
	os.WriteFile(pdsync, []byte(strings.Replace(pdSyncConfig, `"eth0.100"`, `"pppoe0"`, 1)), 0o644)
	sys.live = pppoeLive()
	for _, v := range s.State().Interfaces {
		if v.Name == "pppoe0" && (v.IPv6.Mode != modePPPoE || v.PD != "wan-pd" || !v.PDSync || v.DeleteReason != "") {
			t.Fatalf("pppoe0 %+v", v)
		}
	}
	if _, err := s.DeleteDevice("pppoe0", "admin"); err != nil {
		t.Fatal(err)
	}
	want := []string{"dhcp6 pd client pppoe0 disable", "create pppoe client eth0.100 host-uniq 1 del",
		"dhcp6 pd client eth0.100 prefix group wan-pd",
		"ip6 nd address autoconfig eth0.100 disable", "ip6 nd address autoconfig eth0.100 default-route"}
	if !slices.Equal(sys.commands, want) {
		t.Fatalf("commands %q", sys.commands)
	}
	text := read(t, path)
	if strings.Contains(text, "pppoe0") || !strings.Contains(text, "ip6 nd address autoconfig eth0.100 default-route\n") ||
		!strings.Contains(text, "dhcp6 pd client eth0.100 prefix group wan-pd\n") {
		t.Fatalf("file\n%s", text)
	}
	if read(t, pdsync) != pdSyncConfig || !slices.Equal(*ran, []string{"systemctl restart vpp-router-sync.service"}) {
		t.Fatalf("pd-sync\n%s\nran %q", read(t, pdsync), *ran)
	}
	sys.commands = nil
	s.Rollback("admin")
	if read(t, path) != moved || !strings.Contains(read(t, pdsync), `"pppoe0"`) {
		t.Fatalf("rollback left\n%s", read(t, path))
	}
	if sys.commands[len(sys.commands)-1] != "dhcp6 pd client pppoe0 prefix group wan-pd" {
		t.Fatalf("undo %q", sys.commands)
	}
}

func TestPDSyncSessionTrackingFollowsPPPoEMoveAndRollback(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pd-sync.json")
	before := "{\"wan_interface\":\"eth0.100\",\"pppoe_pd\":false,\"ipv6_pd\":true}\n"
	if err := os.WriteFile(path, []byte(before), 0600); err != nil {
		t.Fatal(err)
	}
	if changed, err := setPDSyncWAN(path, "eth0.100", "pppoe0"); err != nil || !changed {
		t.Fatal(err)
	}
	if !strings.Contains(read(t, path), `"pppoe_pd":true`) {
		t.Fatal("PPPoE IPv6CP tracking stayed disabled")
	}
	if changed, err := setPDSyncWAN(path, "pppoe0", "eth0.100"); err != nil || !changed {
		t.Fatal(err)
	}
	if read(t, path) != before {
		t.Fatal("rollback changed unrelated PD settings")
	}
}

func TestDeletePPPoEMovesKnownListenersAndKeepsCustomReferenceGuard(t *testing.T) {
	file := pppoeFile + "ip punt redirect rx pppoe0 via 10.63.40.2 tap2082\n" +
		"ip6 punt redirect rx pppoe0 via fd00::2 tap2082\n" +
		"nat44 ei add identity mapping external pppoe0 udp 500\n"
	s, sys, path := setup(t, file, "")
	sys.live = pppoeLive()
	if _, err := s.DeleteDevice("pppoe0", "admin"); err != nil {
		t.Fatal(err)
	}
	text := read(t, path)
	if strings.Contains(text, "pppoe0") || !strings.Contains(text, "ip6 punt redirect rx eth0.100") ||
		!strings.Contains(text, "identity mapping external eth0.100 udp 500") {
		t.Fatalf("listeners: %s", text)
	}
	if _, err := s.Rollback("admin"); err != nil || read(t, path) != file {
		t.Fatalf("listener rollback: %v", err)
	}
	s, sys, _ = setup(t, file+"custom-plugin configure pppoe0\n", "")
	sys.live = pppoeLive()
	if _, err := s.DeleteDevice("pppoe0", "admin"); err == nil {
		t.Fatal("deleted an interface with an unknown reference")
	}
}
