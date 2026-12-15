package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"go.fd.io/govpp/binapi/acl_types"
	"go.fd.io/govpp/binapi/ip_types"
)

// fakeVPP keeps what VPP would, with its quirks: a mapping on an interface shows twice once
// the interface has an address, and an applied ACL cannot be deleted.
type fakeVPP struct {
	ifaces   []iface
	outside  []uint32
	mappings []mapping
	acls     []aclEntry
	lists    map[uint32]aclList
	nextACL  uint32
	calls    int
	failAdd  func(m mapping) bool
	noACL    bool
	// reads counts readings, staticReads those that dumped the static mappings.
	reads, staticReads int
	// default4 and default6 are the interfaces of table 0's default routes.
	default4, default6 []uint32
	// topologies counts the two-second checks, natReads those that dumped NAT44 outside.
	topologies, natReads int
	// tables and inputs are classify tables and interfaces' input ACL tables (IPv4, IPv6).
	tables    map[uint32]*classifyTable
	inputs    map[uint32][2]uint32
	nextTable uint32
	// classifyReads counts classify readings; calls counts only changes.
	classifyReads int
	// features is every interface's ip4-unicast and ip6-unicast order with an input ACL.
	features []string
	// noACL4 are the interfaces whose IPv4 output ACL node was taken off by hand.
	noACL4 map[uint32]bool
	// failFeature refuses feature changes.
	failFeature bool
	// held are external ports dynamic sessions hold, as EI's port reservation sees them;
	// dropped lists the sessions DropSession ended.
	held    map[heldPort]bool
	dropped []heldPort
}

type heldPort struct {
	addr  netip.Addr
	proto uint8
	port  uint16
}

func (f *fakeVPP) DropSession(addr netip.Addr, proto uint8, port uint16) error {
	key := heldPort{addr, proto, port}
	if !f.held[key] {
		return errors.New("no such session")
	}
	delete(f.held, key)
	f.dropped = append(f.dropped, key)
	return nil
}

func (f *fakeVPP) Topology(nat bool) (*vppState, error) {
	f.topologies++
	st := &vppState{Default4: slices.Clone(f.default4), Default6: slices.Clone(f.default6)}
	if nat {
		f.natReads++
		st.NATOutside = slices.Clone(f.outside)
	}
	for _, in := range f.ifaces {
		st.Interfaces = append(st.Interfaces, iface{Index: in.Index, Name: in.Name})
	}
	return st, nil
}

func newFake() *fakeVPP {
	return &fakeVPP{
		ifaces: []iface{
			{Index: 1, Name: "loop0", Addrs: []netip.Prefix{netip.MustParsePrefix("10.61.30.1/24"), netip.MustParsePrefix("2001:db8:73::1/64")}},
			{Index: 2, Name: "port0.100", Addrs: []netip.Prefix{netip.MustParsePrefix("10.61.10.3/24"), netip.MustParsePrefix("2001:db8:70::23/64"), netip.MustParsePrefix("fe80::1/64")}},
			{Index: 3, Name: "wg100", Addrs: []netip.Prefix{netip.MustParsePrefix("10.62.10.1/24")}},
		},
		outside:  []uint32{2},
		lists:    map[uint32]aclList{},
		tables:   map[uint32]*classifyTable{},
		inputs:   map[uint32][2]uint32{},
		noACL4:   map[uint32]bool{},
		features: []string{"acl-plugin-in-ip4-fa", "ip4-inacl", "nat44-ei-in2out", "dns-intercept-ip4", "abf-input-ip4"},
	}
}

func (f *fakeVPP) ClassifyTables() (map[uint32]*classifyTable, error) {
	f.classifyReads++
	out := map[uint32]*classifyTable{}
	for index, t := range f.tables {
		c := *t
		c.Sessions = slices.Clone(t.Sessions)
		out[index] = &c
	}
	return out, nil
}

func (f *fakeVPP) InputClassify(sw uint32) ([2]uint32, error) {
	f.classifyReads++
	if heads, ok := f.inputs[sw]; ok {
		return heads, nil
	}
	return [2]uint32{noIndex, noIndex}, nil
}

func (f *fakeVPP) AddClassifyTable(mask []byte, next uint32) (uint32, error) {
	f.calls++
	if len(mask)%16 != 0 {
		return 0, errors.New("mask length")
	}
	index := f.nextTable
	f.nextTable++
	f.tables[index] = &classifyTable{Index: index, Next: next, Miss: noIndex, Match: uint32(len(mask) / 16), Buckets: lanBuckets, Mask: slices.Clone(mask)}
	return index, nil
}

func (f *fakeVPP) AddClassifySession(table uint32, match []byte) error {
	f.calls++
	t := f.tables[table]
	if t == nil || len(match) != len(t.Mask) {
		return errors.New("no such table or match length")
	}
	t.Sessions = append(t.Sessions, classifySession{Hit: lanDeny, Opaque: lanOpaque, Match: slices.Clone(match)})
	return nil
}

func (f *fakeVPP) DeleteClassifyTable(index uint32) error {
	f.calls++
	if f.tables[index] == nil {
		return errors.New("no such table")
	}
	delete(f.tables, index)
	return nil
}

// SetInputClassify keeps VPP's quirks: adding over a bound table does nothing, and removing
// needs the bound table.
func (f *fakeVPP) SetInputClassify(sw uint32, is6 bool, table uint32, add bool) error {
	f.calls++
	family := 0
	if is6 {
		family = 1
	}
	heads, ok := f.inputs[sw]
	if !ok {
		heads = [2]uint32{noIndex, noIndex}
	}
	switch {
	case f.tables[table] == nil:
		return errors.New("no such table")
	case add && heads[family] != noIndex:
		return nil
	case !add && heads[family] != table:
		return errors.New("not bound")
	case add:
		heads[family] = table
	default:
		heads[family] = noIndex
	}
	f.inputs[sw] = heads
	return nil
}

func (f *fakeVPP) UnicastFeatures(name string, is6 bool) ([]string, error) {
	if !is6 {
		return slices.Clone(f.features), nil
	}
	var out []string
	for _, feature := range f.features {
		out = append(out, strings.ReplaceAll(feature, "ip4", "ip6"))
	}
	return out, nil
}

// bound gives the tables in the chain an interface has for one family.
func (f *fakeVPP) bound(t *testing.T, sw uint32, family int) []*classifyTable {
	t.Helper()
	heads, ok := f.inputs[sw]
	if !ok {
		return nil
	}
	return chain(f.tables, heads[family])
}

// wireguard adds an identity mapping the way vpp-wireguard's CLI does: no tag.
func (f *fakeVPP) wireguard(port uint16) {
	f.add(mapping{Identity: true, Proto: protoUDP, ExternalPort: port, ExternalIf: 2})
}

func (f *fakeVPP) wan4(index uint32) (netip.Addr, bool) {
	for _, in := range f.ifaces {
		if in.Index == index {
			for _, a := range in.Addrs {
				if a.Addr().Is4() {
					return a.Addr(), true
				}
			}
		}
	}
	return netip.Addr{}, false
}

func (f *fakeVPP) add(m mapping) {
	f.mappings = append(f.mappings, m)
	if addr, ok := f.wan4(m.ExternalIf); ok {
		resolved := m
		resolved.ExternalIf, resolved.ExternalIP = noIndex, addr
		f.mappings = append(f.mappings, resolved)
	}
}

func (f *fakeVPP) Read(all, statics bool, wanted func(string, bool) bool) (*vppState, error) {
	f.reads++
	if statics {
		f.staticReads++
	}
	st := &vppState{NAT: true, ACL: !f.noACL, NATOutside: slices.Clone(f.outside), Statics: statics, Lists: map[uint32]aclList{},
		Default4: slices.Clone(f.default4), Default6: slices.Clone(f.default6)}
	for _, m := range f.mappings {
		if statics || m.Identity {
			st.Mappings = append(st.Mappings, m)
		}
	}
	for _, in := range f.ifaces {
		copy := iface{Index: in.Index, Name: in.Name}
		candidate := slices.Contains(f.outside, in.Index) || slices.Contains(f.default4, in.Index) || slices.Contains(f.default6, in.Index)
		if all || wanted(in.Name, candidate) {
			copy.Addrs = slices.Clone(in.Addrs)
		}
		st.Interfaces = append(st.Interfaces, copy)
	}
	for _, a := range f.acls {
		st.ACLs = append(st.ACLs, aclEntry{a.Index, a.Tag, slices.Clone(a.Rules)})
	}
	for k, v := range f.lists {
		st.Lists[k] = aclList{slices.Clone(v.Input), slices.Clone(v.Output)}
	}
	return st, nil
}

func (f *fakeVPP) Mapping(m mapping, add bool) error {
	f.calls++
	if add {
		if f.failAdd != nil && f.failAdd(m) {
			return errors.New("VPP refused")
		}
		if addr, ok := f.wan4(m.ExternalIf); ok && f.held[heldPort{addr, m.Proto, m.ExternalPort}] {
			return &portBusyError{m.Proto, m.ExternalPort}
		}
		for _, have := range f.mappings {
			if have.ExternalIf == m.ExternalIf && have.Proto == m.Proto && have.ExternalPort == m.ExternalPort && have.ExternalIf != noIndex {
				return errors.New("exists")
			}
		}
		f.add(m)
		return nil
	}
	n := len(f.mappings)
	addr, _ := f.wan4(m.ExternalIf)
	f.mappings = slices.DeleteFunc(f.mappings, func(h mapping) bool {
		same := h.Identity == m.Identity && h.Proto == m.Proto && h.ExternalPort == m.ExternalPort && h.LocalIP == m.LocalIP && h.LocalPort == m.LocalPort
		return same && (h.ExternalIf == m.ExternalIf || (h.ExternalIf == noIndex && h.ExternalIP == addr))
	})
	if n == len(f.mappings) {
		return errors.New("no such mapping")
	}
	return nil
}

func (f *fakeVPP) ReplaceACL(index uint32, tag string, rules []acl_types.ACLRule) (uint32, error) {
	f.calls++
	if index == noIndex {
		index = f.nextACL
		f.nextACL++
		f.acls = append(f.acls, aclEntry{index, tag, slices.Clone(rules)})
		return index, nil
	}
	for i := range f.acls {
		if f.acls[i].Index == index {
			f.acls[i].Tag, f.acls[i].Rules = tag, slices.Clone(rules)
			return index, nil
		}
	}
	return 0, errors.New("no such ACL")
}

func (f *fakeVPP) DeleteACL(index uint32) error {
	f.calls++
	for _, l := range f.lists {
		if slices.Contains(l.Input, index) || slices.Contains(l.Output, index) {
			return errors.New("ACL in use")
		}
	}
	f.acls = slices.DeleteFunc(f.acls, func(a aclEntry) bool { return a.Index == index })
	return nil
}

func (f *fakeVPP) OutputFeatures(name string) ([]string, error) {
	for _, in := range f.ifaces {
		if in.Name == name {
			if len(f.lists[in.Index].Output) > 0 && !f.noACL4[in.Index] {
				return []string{"nat-ei-context-enter", "acl-plugin-out-ip4-fa"}, nil
			}
			return []string{"nat-ei-context-enter"}, nil
		}
	}
	return nil, errors.New("no such interface")
}

// SetFeature refuses what VPP takes but gets wrong: a second copy of a node, or one the ACL
// plugin will add again by itself.
func (f *fakeVPP) SetFeature(sw uint32, arc, name string, on bool) error {
	f.calls++
	switch {
	case f.failFeature:
		return errors.New("VPP refused")
	case arc != "ip4-output" || name != "acl-plugin-out-ip4-fa":
		return fmt.Errorf("unexpected feature %s %s", arc, name)
	case len(f.lists[sw].Output) == 0:
		return errors.New("no outbound ACL here")
	case on != f.noACL4[sw]:
		return errors.New("feature already so")
	}
	f.noACL4[sw] = !on
	return nil
}

// SetACLList also does what the ACL plugin does to its nodes: they come with the first ACL of
// a direction and go with the last; a change in between leaves them.
func (f *fakeVPP) SetACLList(sw uint32, list aclList) error {
	f.calls++
	if len(list.Output) == 0 {
		delete(f.noACL4, sw)
	}
	if len(list.Input)+len(list.Output) == 0 {
		delete(f.lists, sw)
	} else {
		f.lists[sw] = list
	}
	return nil
}

func (f *fakeVPP) Close() {}

// restart is VPP starting again: it keeps nothing of what was added at run time.
func (f *fakeVPP) restart() {
	f.mappings, f.acls, f.lists, f.nextACL = nil, nil, map[uint32]aclList{}, 0
	f.noACL4 = map[uint32]bool{}
	f.tables, f.inputs, f.nextTable = map[uint32]*classifyTable{}, map[uint32][2]uint32{}, 0
}

func (f *fakeVPP) aclByTag(tag string) *aclEntry {
	for i := range f.acls {
		if f.acls[i].Tag == tag {
			return &f.acls[i]
		}
	}
	return nil
}

func (f *fakeVPP) ours() []mapping {
	var out []mapping
	for _, m := range f.mappings {
		if m.Tag == natTag && m.ExternalIf != noIndex {
			out = append(out, m)
		}
	}
	return out
}

func newTestService(t *testing.T, f *fakeVPP) *Service {
	t.Helper()
	path := filepath.Join(t.TempDir(), "firewall.json")
	s, err := NewService(Options{ConfigFile: path, APISocket: "api.sock", VPPUnit: "vpp-router.service"}, func() (vppAPI, error) { return f, nil })
	if err != nil {
		t.Fatal(err)
	}
	s.stamp = func(string) (fileStamp, error) { return fileStamp{Ino: 1, Ctime: 1}, nil }
	s.unitActive = func(string) bool { return true }
	return s
}

func savedConfig(t *testing.T, s *Service) *Config {
	t.Helper()
	cfg, err := loadConfig(s.opts.ConfigFile)
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func TestForwardsFollowExitNATTable(t *testing.T) {
	f := newFake()
	s := newTestService(t, f)
	add := func(port int) {
		t.Helper()
		if _, err := s.AddForward(Forward{Protocol: "tcp", Interface: "port0.100", ExternalPort: port,
			InternalIP: "10.61.30.10", InternalPort: port}, "admin"); err != nil {
			t.Fatal(err)
		}
	}
	add(20266)
	if f.ours()[0].VRF != 0 {
		t.Fatal("unmanaged exit should use the default table")
	}
	s.exits.run, _ = s.stamp(s.opts.APISocket)
	s.exits.owned["port0.100"] = &ownedExit{Table: 100, Context: true}
	if err := s.reconcileNow(false); err != nil {
		t.Fatal(err)
	}
	if ours := f.ours(); len(ours) != 1 || ours[0].VRF != 100 {
		t.Fatalf("old mapping not migrated: %+v", ours)
	}
	before := f.calls
	if err := s.reconcileNow(false); err != nil || f.calls != before {
		t.Fatalf("settled mappings changed: %v (%d -> %d)", err, before, f.calls)
	}
	add(20267)
	for _, m := range f.ours() {
		if m.VRF != 100 {
			t.Fatalf("new mapping has wrong table: %+v", m)
		}
	}
	if _, err := s.Delete(s.cfg.Forwards[0].ID, "admin"); err != nil {
		t.Fatal(err)
	}
	if ours := f.ours(); len(ours) != 1 || ours[0].ExternalPort != 20267 {
		t.Fatalf("deleting migrated mapping: %+v", ours)
	}
}

func TestForwardAddsTaggedMappingsAndDeletes(t *testing.T) {
	f := newFake()
	s := newTestService(t, f)
	state, err := s.AddForward(Forward{Name: "web", Protocol: "both", ExternalPort: 8080, InternalIP: "10.61.30.10", InternalPort: 80}, "admin")
	if err != nil {
		t.Fatal(err)
	}
	ours := f.ours()
	if len(ours) != 2 || ours[0].Proto != protoTCP || ours[1].Proto != protoUDP || ours[0].ExternalIf != 2 || ours[0].LocalPort != 80 || ours[0].LocalIP != netip.MustParseAddr("10.61.30.10") {
		t.Fatalf("mappings %+v", ours)
	}
	if len(state.Forwards) != 1 || state.Forwards[0].Interface != "port0.100" || state.Forwards[0].ID == 0 {
		t.Fatalf("state %+v", state.Forwards)
	}
	if cfg := savedConfig(t, s); len(cfg.Forwards) != 1 {
		t.Fatalf("saved %+v", cfg)
	}
	if _, err := s.Delete(state.Forwards[0].ID, "admin"); err != nil {
		t.Fatal(err)
	}
	if len(f.mappings) != 0 {
		t.Fatalf("left %+v", f.mappings)
	}
}

func TestForwardRange(t *testing.T) {
	f := newFake()
	s := newTestService(t, f)
	if _, err := s.AddForward(Forward{Protocol: "udp", ExternalPort: 5000, LastPort: 5003, InternalIP: "10.61.30.10", InternalPort: 6000}, "admin"); err != nil {
		t.Fatal(err)
	}
	ours := f.ours()
	if len(ours) != 4 || ours[3].ExternalPort != 5003 || ours[3].LocalPort != 6003 {
		t.Fatalf("mappings %+v", ours)
	}
	if _, err := s.AddForward(Forward{Protocol: "udp", ExternalPort: 10000, LastPort: 10000 + rangeLimit, InternalIP: "10.61.30.10"}, "admin"); err == nil {
		t.Fatalf("a range of %d ports was accepted", rangeLimit+1)
	}
}

func TestLargeRangesAndTheMappingLimit(t *testing.T) {
	f := newFake()
	// coturn's relay range, added by host-path: a thousand mappings someone else owns.
	for port := uint16(49152); port <= 50151; port++ {
		f.add(mapping{Proto: protoUDP, ExternalPort: port, ExternalIf: 2, LocalIP: netip.MustParseAddr("10.61.30.2"), LocalPort: port, Tag: "host-path"})
	}
	s := newTestService(t, f)
	state, err := s.AddForward(Forward{Protocol: "both", ExternalPort: 10000, LastPort: 10000 + rangeLimit - 1, InternalIP: "10.61.30.10"}, "admin")
	if err != nil {
		t.Fatal(err)
	}
	if n := len(f.ours()); n != 2*rangeLimit {
		t.Fatalf("%d mappings, want %d", n, 2*rangeLimit)
	}
	// Adding one more forward adds only its own ports.
	calls := f.calls
	if state, err = s.AddForward(Forward{Protocol: "both", ExternalPort: 20000, LastPort: 20000 + rangeLimit - 1, InternalIP: "10.61.30.11"}, "admin"); err != nil {
		t.Fatal(err)
	}
	if f.calls-calls != 2*rangeLimit {
		t.Fatalf("a second forward made %d calls, want %d", f.calls-calls, 2*rangeLimit)
	}
	// The two fill the limit.
	if _, err := s.AddPort(Port{Protocol: "udp", Port: 30000}, "admin"); err == nil || !strings.Contains(err.Error(), "最多") {
		t.Fatalf("a mapping over the limit: %v", err)
	}
	// A range over someone else's ports names the first one taken.
	if _, err := s.Delete(state.Forwards[1].ID, "admin"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddForward(Forward{Protocol: "udp", ExternalPort: 49000, LastPort: 49999, InternalIP: "10.61.30.12"}, "admin"); err == nil || !strings.Contains(err.Error(), "49152") {
		t.Fatalf("a range over coturn's: %v", err)
	}
	// The page shows coturn's thousand mappings as one row.
	var others []ForwardView
	for _, fw := range s.State().Forwards {
		if fw.Other {
			others = append(others, fw)
		}
	}
	if len(others) != 1 || others[0].ExternalPort != 49152 || others[0].LastPort != 50151 || others[0].InternalPort != 49152 || others[0].Name != "host-path" {
		t.Fatalf("others %+v", others)
	}
}

func TestOthersRowsJoinOnlyConsecutive(t *testing.T) {
	f := newFake()
	host := netip.MustParseAddr("10.61.30.2")
	for _, m := range []mapping{
		{Proto: protoTCP, ExternalPort: 100, LocalPort: 200},
		{Proto: protoTCP, ExternalPort: 101, LocalPort: 201},
		{Proto: protoTCP, ExternalPort: 102, LocalPort: 300}, // another inside port: not part of the run
		{Proto: protoUDP, ExternalPort: 103, LocalPort: 301}, // another protocol
		{Proto: protoTCP, ExternalPort: 105, LocalPort: 303}, // a gap
	} {
		m.ExternalIf, m.LocalIP = 2, host
		f.add(m)
	}
	f.wireguard(51820)
	f.wireguard(51821)
	s := newTestService(t, f)
	state := s.State()
	var got []string
	for _, fw := range state.Forwards {
		got = append(got, fmt.Sprintf("%s %d-%d→%d", fw.Protocol, fw.ExternalPort, fw.LastPort, fw.InternalPort))
	}
	want := []string{"tcp 100-101→200", "tcp 102-0→300", "tcp 105-0→303", "udp 103-0→301"}
	if !slices.Equal(got, want) {
		t.Fatalf("forwards %v, want %v", got, want)
	}
	if len(state.Ports) != 1 || state.Ports[0].Port.Port != 51820 || state.Ports[0].LastPort != 51821 {
		t.Fatalf("ports %+v", state.Ports)
	}
}

func TestPeriodicCheckAndPageSkipStaticDumps(t *testing.T) {
	f := newFake()
	s := newTestService(t, f)
	now := time.Unix(1000, 0)
	s.now = func() time.Time { return now }
	if _, err := s.AddForward(Forward{Protocol: "both", ExternalPort: 20000, LastPort: 21023, InternalIP: "10.61.30.10"}, "admin"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SetPing(false, "admin"); err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	s.applied = fileStamp{Ino: 1, Ctime: 1}
	st, _ := f.Topology(true)
	s.topology, s.natOutside, s.natAt = st.topology(), st.NATOutside, now
	s.mu.Unlock()
	// The periodic check: no static dump, nothing re-added, the ACL kept up.
	reads, statics, calls, classify := f.reads, f.staticReads, f.calls, f.classifyReads
	now = now.Add(checkEvery)
	s.tick(now)
	if f.reads == reads || f.staticReads != statics || f.calls != calls {
		t.Fatalf("check: %d reads, %d static dumps, %d calls", f.reads-reads, f.staticReads-statics, f.calls-calls)
	}
	if f.classifyReads != classify {
		t.Fatal("the periodic check read classify tables without LAN filters")
	}
	// A mapping someone removed by hand is not put back by it either; a VPP restart does that.
	f.mappings = f.mappings[2:]
	now = now.Add(checkEvery)
	s.tick(now)
	if f.calls != calls {
		t.Fatalf("the check touched static mappings: %d calls", f.calls-calls)
	}

	// The page reuses the static mappings of the change for a minute.
	statics = f.staticReads
	state := s.State()
	if f.staticReads != statics || len(state.Forwards) != 1 {
		t.Fatalf("page: %d static dumps, forwards %+v", f.staticReads-statics, state.Forwards)
	}
	f.add(mapping{Proto: protoTCP, ExternalPort: 2222, ExternalIf: 2, LocalIP: netip.MustParseAddr("10.61.30.2"), LocalPort: 22})
	if state = s.State(); len(state.Forwards) != 1 {
		t.Fatalf("a new mapping of someone else's showed before the minute: %+v", state.Forwards)
	}
	now = now.Add(staticsEvery)
	if state = s.State(); f.staticReads != statics+1 || len(state.Forwards) != 2 {
		t.Fatalf("after a minute: %d static dumps, forwards %+v", f.staticReads-statics, state.Forwards)
	}
	// A VPP restart reads them again at once.
	s.stamp = func(string) (fileStamp, error) { return fileStamp{Ino: 2, Ctime: 2}, nil }
	if s.State(); f.staticReads != statics+2 {
		t.Fatalf("after a VPP restart: %d static dumps", f.staticReads-statics)
	}
}

func TestRefusedRangeIsOneMessage(t *testing.T) {
	f := newFake()
	f.failAdd = func(m mapping) bool { return m.ExternalPort >= 5010 }
	s := newTestService(t, f)
	_, err := s.AddForward(Forward{Protocol: "udp", ExternalPort: 5000, LastPort: 5099, InternalIP: "10.61.30.10"}, "admin")
	if err == nil || strings.Count(err.Error(), "VPP refused") != 1 || !strings.Contains(err.Error(), "共 90 个") {
		t.Fatalf("error %v", err)
	}
	if len(f.mappings) != 0 {
		t.Fatalf("%d mappings left after a refused range", len(f.mappings))
	}
}

func TestRouterPortRangeIsOneIPv6Rule(t *testing.T) {
	f := newFake()
	s := newTestService(t, f)
	if _, err := s.AddPort(Port{Protocol: "udp", Port: 40000, LastPort: 40999}, "admin"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SetIPv6Firewall(true, "admin"); err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, r := range f.aclByTag(aclInTag).Rules {
		if r.Proto == protoUDP && r.DstPrefix.Len == 128 && r.DstportOrIcmpcodeFirst >= 40000 && r.DstportOrIcmpcodeLast <= 40999 {
			n++
			if r.DstportOrIcmpcodeFirst != 40000 || r.DstportOrIcmpcodeLast != 40999 {
				t.Fatalf("rule %+v", r)
			}
		}
	}
	if n != 1 {
		t.Fatalf("%d IPv6 rules for one range", n)
	}
}

func TestForwardValidation(t *testing.T) {
	f := newFake()
	f.wireguard(11111)
	s := newTestService(t, f)
	for _, tc := range []struct {
		forward Forward
		want    string
	}{
		{Forward{Protocol: "udp", ExternalPort: 11111, InternalIP: "10.61.30.10"}, "其他程序"},
		{Forward{Protocol: "tcp", ExternalPort: 80, InternalIP: "10.9.9.9"}, "不在"},
		{Forward{Protocol: "tcp", ExternalPort: 80, InternalIP: "10.61.30.1"}, "VPP 自己"},
		{Forward{Protocol: "tcp", ExternalPort: 80, InternalIP: "10.61.30.255"}, "广播"},
		{Forward{Protocol: "tcp", ExternalPort: 80, InternalIP: "10.61.10.50"}, "不在"},
		{Forward{Protocol: "tcp", ExternalPort: 80, InternalIP: "2001:db8:73::5"}, "IPv4"},
		{Forward{Protocol: "icmp", ExternalPort: 80, InternalIP: "10.61.30.10"}, "协议"},
		{Forward{Protocol: "tcp", ExternalPort: 70000, InternalIP: "10.61.30.10"}, "端口"},
		{Forward{Protocol: "tcp", Interface: "loop0", ExternalPort: 80, InternalIP: "10.61.30.10"}, "不是 WAN"},
	} {
		if _, err := s.AddForward(tc.forward, "admin"); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%+v: got %v, want %q", tc.forward, err, tc.want)
		}
	}
	// One inside address and port, one forward.
	if _, err := s.AddForward(Forward{Protocol: "tcp", ExternalPort: 81, InternalIP: "10.61.30.20", InternalPort: 80}, "admin"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddForward(Forward{Protocol: "both", ExternalPort: 82, InternalIP: "10.61.30.20", InternalPort: 80}, "admin"); err == nil || !strings.Contains(err.Error(), "只能转发一次") {
		t.Fatalf("second forward to one inside port: %v", err)
	}
	// Forwarding to a host behind a tunnel is fine.
	if _, err := s.AddForward(Forward{Protocol: "tcp", ExternalPort: 80, InternalIP: "10.62.10.5"}, "admin"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddPort(Port{Protocol: "both", Port: 80}, "admin"); err == nil || !strings.Contains(err.Error(), "转发") {
		t.Fatalf("router port on a forwarded port: %v", err)
	}
}

func TestOverrideWANWithoutNAT(t *testing.T) {
	f := newFake()
	s := newTestService(t, f)
	s.cfg.WANInterfaces = []string{"port0.100", "wg100"}
	if _, err := s.AddPort(Port{Protocol: "udp", Interface: "wg100", Port: 51820}, "admin"); err == nil || !strings.Contains(err.Error(), "NAT 出口") {
		t.Fatalf("router port on a WAN without NAT: %v", err)
	}
	// The IPv6 firewall still covers it.
	if _, err := s.SetIPv6Firewall(true, "admin"); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(f.lists[3].Input, f.aclByTag(aclInTag).Index) {
		t.Fatalf("lists %+v", f.lists)
	}
}

func TestOthersMappingsShownReadOnly(t *testing.T) {
	f := newFake()
	f.wireguard(11111)
	f.add(mapping{Proto: protoTCP, ExternalPort: 2222, ExternalIf: 2, LocalIP: netip.MustParseAddr("10.61.30.2"), LocalPort: 22})
	s := newTestService(t, f)
	state := s.State()
	if len(state.Ports) != 1 || !state.Ports[0].Other || state.Ports[0].Port.Port != 11111 || state.Ports[0].Interface != "port0.100" {
		t.Fatalf("ports %+v", state.Ports)
	}
	if len(state.Forwards) != 1 || !state.Forwards[0].Other || state.Forwards[0].InternalPort != 22 {
		t.Fatalf("forwards %+v", state.Forwards)
	}
	if len(state.Networks) != 2 || state.Networks[0].Prefix != "10.61.30.0/24" {
		t.Fatalf("networks %+v", state.Networks)
	}
}

func hasRule(rules []acl_types.ACLRule, match func(acl_types.ACLRule) bool) int {
	for i, r := range rules {
		if match(r) {
			return i
		}
	}
	return -1
}

func is6(p ip_types.Prefix) bool { return p.Address.Af == ip_types.ADDRESS_IP6 }

func TestIPv6FirewallACLs(t *testing.T) {
	f := newFake()
	f.wireguard(11111)
	// Someone else's ACL on the WAN stays, ahead of ours.
	f.acls = append(f.acls, aclEntry{Index: 0, Tag: "other", Rules: []acl_types.ACLRule{anyRule(acl_types.ACL_ACTION_API_PERMIT, false)}})
	f.nextACL = 1
	f.lists[2] = aclList{Input: []uint32{0}}
	s := newTestService(t, f)
	if _, err := s.AddIPv6Rule(IPv6Rule{Protocol: "tcp", Address: "2001:db8:73::10", Port: 443}, "admin"); err != nil {
		t.Fatal(err)
	}
	if f.aclByTag(aclInTag) != nil {
		t.Fatal("an IPv6 rule alone applied an ACL")
	}
	state, err := s.SetIPv6Firewall(true, "admin")
	if err != nil {
		t.Fatal(err)
	}
	in, out := f.aclByTag(aclInTag), f.aclByTag(aclOutTag)
	if in == nil || out == nil || !state.ACLApplied {
		t.Fatalf("acls %+v", f.acls)
	}
	if l := f.lists[2]; !slices.Equal(l.Input, []uint32{0, in.Index}) || !slices.Equal(l.Output, []uint32{out.Index}) {
		t.Fatalf("WAN list %+v", l)
	}
	if _, ok := f.lists[1]; ok {
		t.Fatal("ACL applied on the LAN")
	}
	rules := in.Rules
	last := rules[len(rules)-1]
	if last.IsPermit != acl_types.ACL_ACTION_API_DENY || !is6(last.DstPrefix) || last.DstPrefix.Len != 0 {
		t.Fatalf("last rule %+v", last)
	}
	if i := hasRule(rules, func(r acl_types.ACLRule) bool {
		return !is6(r.SrcPrefix) && r.IsPermit == acl_types.ACL_ACTION_API_PERMIT && r.Proto == 0
	}); i < 0 {
		t.Fatal("IPv4 is not passed to NAT")
	}
	wgRule := hasRule(rules, func(r acl_types.ACLRule) bool {
		return r.Proto == protoUDP && r.DstportOrIcmpcodeFirst == 11111 && r.DstPrefix.Len == 128 &&
			netip.AddrFrom16(r.DstPrefix.Address.Un.GetIP6()) == netip.MustParseAddr("2001:db8:70::23")
	})
	if wgRule < 0 {
		t.Fatal("WireGuard's port is not open on the WAN's IPv6 address")
	}
	if hasRule(rules, func(r acl_types.ACLRule) bool {
		return r.DstPrefix.Len == 128 && netip.AddrFrom16(r.DstPrefix.Address.Un.GetIP6()).IsLinkLocalUnicast()
	}) >= 0 {
		t.Fatal("a port is open on a link-local address")
	}
	if hasRule(rules, func(r acl_types.ACLRule) bool { return r.Proto == protoTCP && r.DstportOrIcmpcodeFirst == 443 }) < 0 {
		t.Fatal("the IPv6 rule is missing")
	}
	for _, typ := range []uint16{135, 136, 128} {
		if hasRule(rules, func(r acl_types.ACLRule) bool {
			return r.Proto == protoICMPv6 && r.IsPermit == acl_types.ACL_ACTION_API_PERMIT && r.SrcportOrIcmptypeFirst <= typ && typ <= r.SrcportOrIcmptypeLast
		}) < 0 {
			t.Fatalf("ICMPv6 type %d is not let in", typ)
		}
	}
	if out.Rules[1].IsPermit != acl_types.ACL_ACTION_API_PERMIT_REFLECT || !is6(out.Rules[1].SrcPrefix) {
		t.Fatalf("outbound %+v", out.Rules)
	}

	// Nothing changes, nothing is written.
	calls := f.calls
	s.mu.Lock()
	if err := s.reconcileNow(false); err != nil {
		t.Fatal(err)
	}
	s.mu.Unlock()
	if f.calls != calls {
		t.Fatalf("a reconcile with nothing to do made %d calls", f.calls-calls)
	}

	if _, err := s.SetIPv6Firewall(false, "admin"); err != nil {
		t.Fatal(err)
	}
	if f.aclByTag(aclInTag) != nil || f.aclByTag(aclOutTag) != nil || !slices.Equal(f.lists[2].Input, []uint32{0}) {
		t.Fatalf("after turning off: acls %+v lists %+v", f.acls, f.lists)
	}
}

func TestBlockPingAlone(t *testing.T) {
	f := newFake()
	s := newTestService(t, f)
	if _, err := s.SetPing(false, "admin"); err != nil {
		t.Fatal(err)
	}
	in := f.aclByTag(aclInTag)
	if in == nil || f.aclByTag(aclOutTag) != nil {
		t.Fatalf("acls %+v", f.acls)
	}
	r := in.Rules
	if len(r) != 4 || r[0].IsPermit != acl_types.ACL_ACTION_API_DENY || r[0].Proto != protoICMP || r[0].SrcportOrIcmptypeFirst != 8 ||
		r[1].Proto != protoICMPv6 || r[1].SrcportOrIcmptypeFirst != 128 || r[3].IsPermit != acl_types.ACL_ACTION_API_PERMIT || !is6(r[3].SrcPrefix) {
		t.Fatalf("rules %+v", r)
	}
	if _, err := s.SetPing(false, "admin"); err == nil {
		t.Fatal("an unchanged setting was accepted")
	}
	if _, err := s.SetPing(true, "admin"); err != nil {
		t.Fatal(err)
	}
	if len(f.acls) != 0 || len(f.lists) != 0 {
		t.Fatalf("left %+v %+v", f.acls, f.lists)
	}
}

func TestNoACLPlugin(t *testing.T) {
	f := newFake()
	f.noACL = true
	s := newTestService(t, f)
	if _, err := s.SetIPv6Firewall(true, "admin"); err == nil || !strings.Contains(err.Error(), "acl") {
		t.Fatalf("got %v", err)
	}
}

func TestRestoreAfterVPPRestart(t *testing.T) {
	f := newFake()
	s := newTestService(t, f)
	if _, err := s.AddForward(Forward{Protocol: "tcp", ExternalPort: 8080, InternalIP: "10.61.30.10", InternalPort: 80}, "admin"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddPort(Port{Protocol: "udp", Port: 51820}, "admin"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SetIPv6Firewall(true, "admin"); err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1000, 0)
	s.tick(now) // records the run
	f.restart()
	s.stamp = func(string) (fileStamp, error) { return fileStamp{Ino: 2, Ctime: 2}, nil }
	active := false
	s.unitActive = func(string) bool { return active }
	s.tick(now.Add(2 * time.Second))
	if len(f.mappings) != 0 {
		t.Fatal("restored before VPP's unit was active")
	}
	active = true
	s.tick(now.Add(4 * time.Second))
	if len(f.ours()) != 2 || f.aclByTag(aclInTag) == nil || len(f.lists[2].Input) != 1 {
		t.Fatalf("after restart: mappings %+v acls %+v", f.mappings, f.acls)
	}
	// The ACL opens the router port on IPv6 too.
	if hasRule(f.aclByTag(aclInTag).Rules, func(r acl_types.ACLRule) bool { return r.DstportOrIcmpcodeFirst == 51820 }) < 0 {
		t.Fatal("router port is not open on IPv6")
	}
}

func TestWANAddressChangeRebuildsACL(t *testing.T) {
	f := newFake()
	f.wireguard(11111)
	s := newTestService(t, f)
	if _, err := s.SetIPv6Firewall(true, "admin"); err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1000, 0)
	s.tick(now)
	f.ifaces[1].Addrs[1] = netip.MustParsePrefix("2001:db8:99::23/64")
	s.tick(now.Add(2 * time.Second))
	newAddr := func() bool {
		return hasRule(f.aclByTag(aclInTag).Rules, func(r acl_types.ACLRule) bool {
			return r.DstPrefix.Len == 128 && netip.AddrFrom16(r.DstPrefix.Address.Un.GetIP6()) == netip.MustParseAddr("2001:db8:99::23")
		}) >= 0
	}
	if newAddr() {
		t.Fatal("checked again before checkEvery")
	}
	s.tick(now.Add(checkEvery + time.Second))
	if !newAddr() {
		t.Fatal("ACL does not follow the WAN's new address")
	}
}

func TestFailedChangeIsUndone(t *testing.T) {
	f := newFake()
	f.failAdd = func(m mapping) bool { return m.Proto == protoUDP }
	s := newTestService(t, f)
	if _, err := s.AddForward(Forward{Protocol: "both", ExternalPort: 8080, InternalIP: "10.61.30.10"}, "admin"); err == nil {
		t.Fatal("a refused mapping was reported as applied")
	}
	if len(f.mappings) != 0 {
		t.Fatalf("half a change left in VPP: %+v", f.mappings)
	}
	if _, err := os.Stat(s.opts.ConfigFile); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("a failed change was written")
	}
}

func TestConfigSurvivesServiceRestart(t *testing.T) {
	f := newFake()
	s := newTestService(t, f)
	if _, err := s.AddIPv6Rule(IPv6Rule{Protocol: "any", Address: "2001:db8:73::/64", Port: 99}, "admin"); err != nil {
		t.Fatal(err)
	}
	again, err := NewService(s.opts, s.dial)
	if err != nil {
		t.Fatal(err)
	}
	if len(again.cfg.IPv6Rules) != 1 || again.cfg.IPv6Rules[0].Port != 0 || again.cfg.NextID <= again.cfg.IPv6Rules[0].ID {
		t.Fatalf("reloaded %+v", again.cfg)
	}
}

func TestHandler(t *testing.T) {
	f := newFake()
	s := newTestService(t, f)
	handler := s.Handler()
	post := func(path, body string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
		r.Header.Set("X-Panel-User", "admin")
		handler.ServeHTTP(w, r)
		return w
	}
	if w := post("/firewall/forward", `{"protocol":"tcp","external_port":443,"internal_ip":"10.61.30.10"}`); w.Code != http.StatusOK {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if w := post("/firewall/forward", `{"protocol":"tcp","external_port":443,"internal_ip":"10.61.30.11"}`); w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "443") {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if w := post("/firewall/ping", `not json`); w.Code != http.StatusBadRequest {
		t.Fatalf("%d", w.Code)
	}
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/firewall", nil))
	var state State
	if err := json.Unmarshal(w.Body.Bytes(), &state); err != nil || len(state.Forwards) != 1 || state.Forwards[0].InternalPort != 443 || !state.AllowPing {
		t.Fatalf("%v %s", err, w.Body)
	}
}

// An uplink the configured list does not name (a new PPPoE session carrying ::/0) is still
// filtered: the list only adds, and default routes' interfaces are always WAN.
func TestWANSetGrowsWithDefaultRoutesAndPatterns(t *testing.T) {
	f := newFake()
	f.ifaces = append(f.ifaces, iface{Index: 4, Name: "pppoe0", Addrs: []netip.Prefix{netip.MustParsePrefix("2001:db8:80::1/64")}})
	f.default6 = []uint32{4}
	s := newTestService(t, f)
	s.cfg.WANInterfaces = []string{"port0.100"}
	if _, err := s.SetIPv6Firewall(true, "admin"); err != nil {
		t.Fatal(err)
	}
	in := f.aclByTag(aclInTag)
	if in == nil || !slices.Contains(f.lists[4].Input, in.Index) || !slices.Contains(f.lists[2].Input, in.Index) {
		t.Fatalf("pppoe0 unfiltered: lists %+v", f.lists)
	}
	state := s.State()
	var sources []string
	for _, w := range state.WAN {
		if w.Name == "pppoe0" {
			sources = w.Sources
		}
	}
	if !slices.Equal(sources, []string{fromDefault}) {
		t.Fatalf("pppoe0 sources %v in %+v", sources, state.WAN)
	}
	// A pattern adds the tunnel, an exclusion takes it out again.
	s.cfg.WANInterfaces = []string{"port0.*", "wg*"}
	st, _ := f.Read(true, false, nil)
	if list, missing := wan(s.cfg, st); len(list) != 3 || len(missing) != 0 {
		t.Fatalf("patterns: %d WAN, missing %v", len(list), missing)
	}
	s.cfg.WANExclude = []string{"wg100"}
	if list, _ := wan(s.cfg, st); len(list) != 2 || slices.ContainsFunc(list, func(in *iface) bool { return in.Name == "wg100" }) {
		t.Fatalf("exclude: %+v", list)
	}
}

// VPP drops an interface's mappings with it. Recreated under the same name it has a new
// index, and the forwards come back without a VPP restart, with no filter configured.
func TestRecreatedInterfaceGetsMappingsBack(t *testing.T) {
	f := newFake()
	f.default4 = []uint32{2}
	s := newTestService(t, f)
	now := time.Unix(1000, 0)
	if _, err := s.AddForward(Forward{Protocol: "tcp", ExternalPort: 8080, InternalIP: "10.61.30.10"}, "admin"); err != nil {
		t.Fatal(err)
	}
	if s.cfg.Forwards[0].Interface != roleWAN {
		t.Fatalf("a forward on the primary WAN stored %q", s.cfg.Forwards[0].Interface)
	}
	s.tick(now)
	f.mappings = slices.DeleteFunc(f.mappings, func(m mapping) bool { return m.ExternalIf == 2 || m.ExternalIP.Is4() })
	f.ifaces[1].Index = 7
	f.outside, f.default4 = []uint32{7}, []uint32{7}
	s.tick(now.Add(watchEvery))
	ours := f.ours()
	if len(ours) != 1 || ours[0].ExternalIf != 7 {
		t.Fatalf("after recreation: %+v", ours)
	}
	// Settled: an unchanged topology does not apply again.
	calls := f.calls
	s.tick(now.Add(2 * watchEvery))
	if f.calls != calls {
		t.Fatalf("%d calls with nothing changed", f.calls-calls)
	}
}

// Rules on the primary WAN become @wan once and then follow it to a new uplink; a rule on
// another interface keeps its interface.
func TestWANRoleMigrationAndFollow(t *testing.T) {
	f := newFake()
	f.default4 = []uint32{2}
	f.outside = []uint32{2, 3}
	s := newTestService(t, f)
	s.cfg.Forwards = []Forward{
		{ID: 1, Protocol: "tcp", Interface: "port0.100", ExternalPort: 8080, InternalIP: "10.61.30.10", InternalPort: 80},
		{ID: 2, Protocol: "tcp", Interface: "wg100", ExternalPort: 8081, InternalIP: "10.61.30.11", InternalPort: 80},
	}
	s.cfg.NextID = 3
	now := time.Unix(1000, 0)
	s.tick(now)
	saved, err := loadConfig(s.opts.ConfigFile)
	if err != nil || !saved.WANRoleMigrated || saved.Forwards[0].Interface != roleWAN || saved.Forwards[1].Interface != "wg100" {
		t.Fatalf("migration: %+v %v", saved, err)
	}
	// PPPoE dials and takes the default: the @wan forward moves, the wg100 one stays.
	f.ifaces = append(f.ifaces, iface{Index: 4, Name: "pppoe0", Addrs: []netip.Prefix{netip.MustParsePrefix("198.51.100.2/32")}})
	f.outside, f.default4 = []uint32{2, 3, 4}, []uint32{4}
	s.tick(now.Add(watchEvery))
	at := map[uint16]uint32{}
	for _, m := range f.ours() {
		at[m.ExternalPort] = m.ExternalIf
	}
	if at[8080] != 4 || at[8081] != 3 {
		t.Fatalf("after the switch: %v", at)
	}
	if state := s.State(); state.Primary != "pppoe0" {
		t.Fatalf("primary %q", state.Primary)
	}
	// Migration happens once: a rule pinned to the primary by name later stays pinned.
	s.cfg.Forwards[1].Interface = "pppoe0"
	s.tick(now.Add(2 * watchEvery))
	if s.cfg.Forwards[1].Interface != "pppoe0" {
		t.Fatal("migrated twice")
	}
}

// The two-second check dumps NAT44 outside only every checkEvery; an exit set by hand is
// still picked up then, with no filter configured.
func TestTopologyCheckReadsNATOutsideSeldom(t *testing.T) {
	f := newFake()
	f.ifaces = append(f.ifaces, iface{Index: 4, Name: "pppoe0", Addrs: []netip.Prefix{netip.MustParsePrefix("198.51.100.2/32")}})
	s := newTestService(t, f)
	now := time.Unix(1000, 0)
	s.cfg.Ports = []Port{{ID: 1, Protocol: "udp", Interface: "pppoe0", Port: 51820}}
	s.cfg.NextID = 2
	s.tick(now)
	if len(f.ours()) != 0 {
		t.Fatal("a port on a non-WAN interface was applied")
	}
	nat := f.natReads
	f.outside = []uint32{2, 4}
	for i := 1; i < int(checkEvery/watchEvery); i++ {
		s.tick(now.Add(time.Duration(i) * watchEvery))
	}
	if f.natReads != nat || len(f.ours()) != 0 {
		t.Fatalf("NAT44 outside dumped %d times in the first %v", f.natReads-nat, checkEvery)
	}
	s.tick(now.Add(checkEvery))
	if f.natReads != nat+1 || len(f.ours()) != 1 || f.ours()[0].ExternalIf != 4 {
		t.Fatalf("after %v: %d dumps, ours %+v", checkEvery, f.natReads-nat, f.ours())
	}
}

func TestRoutesFile(t *testing.T) {
	dir := t.TempDir()
	socket := filepath.Join(dir, "cli.sock")
	if err := os.WriteFile(socket, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	info, _ := os.Stat(socket)
	inode := info.Sys().(*syscall.Stat_t).Ino
	cmdline, _ := os.ReadFile("/proc/self/cmdline")
	saved := routesWriters
	defer func() { routesWriters = saved }()
	routesWriters = []string{filepath.Base(strings.SplitN(string(cmdline), "\x00", 2)[0])}
	path := filepath.Join(dir, "routes.json")
	write := func(r routesFile) {
		data, _ := json.Marshal(r)
		if err := os.WriteFile(path, data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write(routesFile{PID: os.Getpid(), CLISocket: socket, CLIInode: uint64(inode), Default4: []string{"pppoe0"}, Default6: []string{"pppoe0", "port0.100"}})
	if d4, d6, ok := readRoutes(path); !ok || !slices.Equal(d4, []string{"pppoe0"}) || len(d6) != 2 {
		t.Fatalf("current file: %v %v %v", d4, d6, ok)
	}
	// VPP restarted (another socket inode) or the writer is gone: ask VPP.
	write(routesFile{PID: os.Getpid(), CLISocket: socket, CLIInode: uint64(inode) + 1})
	if _, _, ok := readRoutes(path); ok {
		t.Fatal("trusted a file from an earlier VPP run")
	}
	routesWriters = []string{"router-sync"}
	write(routesFile{PID: os.Getpid(), CLISocket: socket, CLIInode: uint64(inode)})
	if _, _, ok := readRoutes(path); ok {
		t.Fatal("trusted a file whose writer is not running")
	}
	if _, _, ok := readRoutes(""); ok {
		t.Fatal("no file configured")
	}
}

// After VPP moves interfaces or routes, a full apply that fails (a port held by a dynamic NAT
// session, say) waits retryEvery like one after a restart, rather than dumping every static
// mapping on each two-second tick.
func TestFailedReapplyAfterMoveWaits(t *testing.T) {
	f := newFake()
	s := newTestService(t, f)
	now := time.Unix(1000, 0)
	s.now = func() time.Time { return now }
	if _, err := s.AddForward(Forward{Protocol: "udp", ExternalPort: 50101, InternalIP: "10.61.30.10"}, "admin"); err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	s.applied = fileStamp{Ino: 1, Ctime: 1}
	st, _ := f.Topology(true)
	s.topology, s.natOutside, s.natAt = st.topology(), st.NATOutside, now
	s.mu.Unlock()
	f.mappings = nil
	f.default4 = []uint32{2}
	f.failAdd = func(mapping) bool { return true }
	statics := f.staticReads
	for i := 1; i <= 4; i++ {
		now = now.Add(watchEvery)
		s.tick(now)
	}
	if f.staticReads-statics != 1 {
		t.Fatalf("%d full applies within retryEvery", f.staticReads-statics)
	}
	f.failAdd = nil
	now = now.Add(retryEvery)
	s.tick(now)
	if len(f.ours()) != 1 {
		t.Fatalf("not applied after retryEvery: %+v", f.mappings)
	}
}

// After VPP restarts, LAN and the router's own traffic is translated before the mappings are
// back, and a dynamic session may take a forwarded port. Putting the configuration back ends
// that session; a forward the user adds onto a held port is refused instead.
func TestRestoreReclaimsPortsHeldByDynamicSessions(t *testing.T) {
	f := newFake()
	s := newTestService(t, f)
	if _, err := s.AddForward(Forward{Protocol: "tcp", ExternalPort: 8080, InternalIP: "10.61.30.10", InternalPort: 80}, "admin"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddPort(Port{Protocol: "udp", Port: 51820}, "admin"); err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1000, 0)
	s.tick(now)
	f.restart()
	wan := netip.MustParseAddr("10.61.10.3")
	f.held = map[heldPort]bool{{wan, protoTCP, 8080}: true, {wan, protoUDP, 51820}: true, {wan, protoUDP, 40000}: true}
	s.stamp = func(string) (fileStamp, error) { return fileStamp{Ino: 2, Ctime: 2}, nil }
	s.unitActive = func(string) bool { return true }
	s.tick(now.Add(2 * time.Second))
	if len(f.ours()) != 2 || len(f.dropped) != 2 || !f.held[heldPort{wan, protoUDP, 40000}] {
		t.Fatalf("mappings %+v, dropped %+v, held %+v", f.ours(), f.dropped, f.held)
	}
	if s.State().ApplyError != "" {
		t.Fatalf("apply error %q", s.State().ApplyError)
	}
	// A new forward onto a port in use: refused with the reason, the session is left alone.
	_, err := s.AddForward(Forward{Protocol: "udp", ExternalPort: 40000, InternalIP: "10.61.30.10"}, "admin")
	if err == nil || !strings.Contains(err.Error(), "udp 40000 正被动态 NAT 会话占用") {
		t.Fatalf("got %v", err)
	}
	if len(f.dropped) != 2 || len(f.ours()) != 2 {
		t.Fatalf("dropped %+v, mappings %+v", f.dropped, f.ours())
	}
}
