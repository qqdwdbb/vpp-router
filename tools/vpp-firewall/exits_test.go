package main

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"
)

// fakeEI is NAT44-EI, nat-ei-context and the interfaces as far as exits.go uses them, with
// EI's behaviour around registrations and mappings by interface.
type fakeEI struct {
	workers    int
	plugin     bool
	names      map[uint32]string
	addrs      map[uint32][]netip.Addr
	outside    []uint32
	registered []uint32
	static     map[netip.Addr]uint32 // pool addresses added by address: their table
	tables     []uint32
	contexts   map[string]string
	receive    map[string]bool
	maps       []*fakeMap
	sessions   map[string]bool // "addr proto port": a dynamic session holding the port
	after      map[string]func()
	calls      []string
	dumps      int // NATMaps calls
	nextIndex  uint32
}

// fakeMap is a mapping: by interface (If set, Resolved its copy's address or invalid) or by
// address (If noIndex, Resolved the address).
type fakeMap struct {
	natMap
	Resolved netip.Addr
}

func newFakeEI() *fakeEI {
	return &fakeEI{workers: 1, plugin: true, names: map[uint32]string{}, addrs: map[uint32][]netip.Addr{},
		static: map[netip.Addr]uint32{}, contexts: map[string]string{}, receive: map[string]bool{},
		sessions: map[string]bool{}, after: map[string]func(){}, nextIndex: 100}
}

func (f *fakeEI) iface(index uint32, name string, addr string) {
	f.names[index] = name
	if addr != "" {
		f.addrs[index] = []netip.Addr{netip.MustParseAddr(addr)}
	}
}

func (f *fakeEI) index(name string) uint32 {
	for i, n := range f.names {
		if n == name {
			return i
		}
	}
	return noIndex
}

func (f *fakeEI) call(what string) {
	f.calls = append(f.calls, what)
	if fn, ok := f.after[what]; ok {
		delete(f.after, what)
		fn()
	}
}

func (f *fakeEI) current(sw uint32) netip.Addr {
	if a := f.addrs[sw]; len(a) > 0 {
		return a[0]
	}
	return netip.Addr{}
}

func (f *fakeEI) pool() []poolAddr {
	var out []poolAddr
	for a, t := range f.static {
		out = append(out, poolAddr{a, t})
	}
	for _, sw := range f.registered {
		// Registering an interface whose address is in the pool already adds nothing.
		if a := f.current(sw); a.IsValid() && !slices.ContainsFunc(out, func(p poolAddr) bool { return p.Addr == a }) {
			out = append(out, poolAddr{a, noIndex})
		}
	}
	return out
}

func (f *fakeEI) pooled(addr netip.Addr) bool {
	return slices.ContainsFunc(f.pool(), func(p poolAddr) bool { return p.Addr == addr })
}

func (f *fakeEI) busy(addr netip.Addr, proto uint8, port uint16) bool {
	if f.sessions[fmt.Sprint(addr, proto, port)] {
		return true
	}
	return slices.ContainsFunc(f.maps, func(m *fakeMap) bool {
		return m.Resolved == addr && m.Proto == proto && m.ExternalPort == port
	})
}

func (f *fakeEI) NATMode() string                      { return "ei" }
func (f *fakeEI) Workers() (int, error)                { return f.workers, nil }
func (f *fakeEI) Registered() ([]uint32, error)        { return slices.Clone(f.registered), nil }
func (f *fakeEI) Pool() ([]poolAddr, error)            { return f.pool(), nil }
func (f *fakeEI) Tables() ([]uint32, error)            { return append([]uint32{0}, f.tables...), nil }
func (f *fakeEI) IPv4(sw uint32) ([]netip.Addr, error) { return f.addrs[sw], nil }

func (f *fakeEI) CLI(command string) (string, error) {
	w := strings.Fields(command)
	switch {
	case command == "show plugins":
		if f.plugin {
			return " 1. nat_ei_context_plugin.so  26.06  Separate NAT44 EI inside VRFs\n", nil
		}
		return " 1. nat44_ei_plugin.so\n", nil
	case strings.HasPrefix(command, "show interface features "):
		enter := ""
		if _, ok := f.contexts[w[3]]; ok {
			enter = "  nat-ei-context-enter\n"
		}
		return "Feature paths configured on " + w[3] + "...\n\nip4-output:\n" + enter + "  nat44-ei-in2out-output\n\nip4-multicast:\n  none configured\n", nil
	case strings.HasPrefix(command, "nat44 ei context "):
		f.call(command)
		if w[len(w)-1] == "del" {
			delete(f.contexts, w[3])
		} else {
			if _, ok := f.contexts[w[3]]; ok {
				return "", errors.New("context enabled twice")
			}
			f.contexts[w[3]] = w[4]
		}
		return "", nil
	case strings.HasPrefix(command, "nat44 ei pool receive "):
		f.call(command)
		f.receive[w[4]+" "+w[5]] = true
		return "", nil
	}
	return "", fmt.Errorf("unexpected CLI %q", command)
}

func (f *fakeEI) NATMaps() ([]natMap, error) {
	f.dumps++
	var out []natMap
	for _, m := range f.maps {
		if m.ExternalIf != noIndex {
			out = append(out, m.natMap)
		}
		if m.Resolved.IsValid() {
			c := m.natMap
			c.ExternalIf, c.ExternalIP = noIndex, m.Resolved
			out = append(out, c)
		}
	}
	return out, nil
}

func (f *fakeEI) Register(sw uint32, add bool) error {
	f.call(fmt.Sprintf("register %s %v", f.names[sw], add))
	if add {
		f.registered = append(f.registered, sw)
		return nil
	}
	if !slices.Contains(f.registered, sw) {
		return errors.New("not registered")
	}
	f.registered = slices.DeleteFunc(f.registered, func(x uint32) bool { return x == sw })
	// EI deletes the address, whatever table it is bound to, with every mapping resolved to
	// it, and its sessions.
	if a := f.current(sw); a.IsValid() {
		delete(f.static, a)
		f.maps = slices.DeleteFunc(f.maps, func(m *fakeMap) bool { return m.ExternalIf == noIndex && m.Resolved == a })
		for _, m := range f.maps {
			if m.Resolved == a {
				m.Resolved = netip.Addr{}
			}
		}
		for k := range f.sessions {
			if strings.HasPrefix(k, a.String()+" ") {
				delete(f.sessions, k)
			}
		}
	}
	return nil
}

func (f *fakeEI) SetPool(addr netip.Addr, vrf uint32, add bool) error {
	f.call(fmt.Sprintf("pool %s %d %v", addr, vrf, add))
	if add {
		for _, p := range f.pool() {
			if p.Addr == addr {
				return errors.New("NAT address already in use")
			}
		}
		f.static[addr] = vrf
		return nil
	}
	if t, ok := f.static[addr]; !ok || t != vrf {
		return errors.New("no such address")
	}
	if slices.ContainsFunc(f.maps, func(m *fakeMap) bool { return m.Resolved == addr }) {
		return errors.New("address used in static mapping")
	}
	delete(f.static, addr)
	return nil
}

func (f *fakeEI) SetTable(id uint32, add bool) error {
	f.call(fmt.Sprintf("table %d %v", id, add))
	if add {
		f.tables = append(f.tables, id)
	} else {
		f.tables = slices.DeleteFunc(f.tables, func(x uint32) bool { return x == id })
	}
	return nil
}

func (f *fakeEI) CreateLoopback(instance uint32) (uint32, error) {
	name := fmt.Sprintf("loop%d", instance)
	if f.index(name) != noIndex {
		return 0, errors.New("instance in use")
	}
	f.call("create " + name)
	f.nextIndex++
	f.names[f.nextIndex] = name
	return f.nextIndex, nil
}

func (f *fakeEI) DeleteLoopback(sw uint32) error {
	f.call("delete " + f.names[sw])
	delete(f.names, sw)
	return nil
}

func (f *fakeEI) BindTable(sw, table uint32) error {
	f.call(fmt.Sprintf("bind %s %d", f.names[sw], table))
	return nil
}
func (f *fakeEI) SetUp(sw uint32) error { return nil }
func (f *fakeEI) LookupDefault(table uint32, add bool) error {
	f.call(fmt.Sprintf("lookup %d %v", table, add))
	return nil
}

func (f *fakeEI) DropSession(addr netip.Addr, proto uint8, port uint16) error {
	k := fmt.Sprint(addr, proto, port)
	if !f.sessions[k] {
		return errors.New("no such session")
	}
	delete(f.sessions, k)
	return nil
}

func same(a, b natMap) bool {
	return a.Identity == b.Identity && a.Proto == b.Proto && a.ExternalPort == b.ExternalPort &&
		a.LocalIP == b.LocalIP && a.LocalPort == b.LocalPort && a.VRF == b.VRF
}

// SetNATMap behaves as EI: by interface, a request stays recorded even when resolving fails,
// and deleting one deletes the mapping on the interface's address now, whoever holds it.
func (f *fakeEI) SetNATMap(m natMap, add bool) error {
	f.call(fmt.Sprintf("map %v %d %v %d %s %v", m.Identity, m.ExternalPort, m.ExternalIP, m.ExternalIf, f.names[m.ExternalIf], add))
	if m.ExternalIf != noIndex {
		i := slices.IndexFunc(f.maps, func(x *fakeMap) bool { return x.ExternalIf == m.ExternalIf && same(x.natMap, m) })
		if !add {
			if i < 0 {
				return errors.New("no such entry")
			}
			request := f.maps[i]
			f.maps = slices.Delete(f.maps, i, i+1)
			a := f.current(m.ExternalIf)
			if !a.IsValid() || request.Resolved == a {
				return nil
			}
			return f.unresolve(a, m)
		}
		if i >= 0 {
			return errors.New("mapping already exist")
		}
		entry := &fakeMap{natMap: m}
		f.maps = append(f.maps, entry)
		if a := f.current(m.ExternalIf); a.IsValid() && f.pooled(a) {
			if f.busy(a, m.Proto, m.ExternalPort) {
				return errors.New("external address must be allocated")
			}
			entry.Resolved = a
		}
		return nil
	}
	if !add {
		return f.unresolve(m.ExternalIP, m)
	}
	// nat44_ei_reserve_port: a mapping with a port needs its address in the pool.
	if !f.pooled(m.ExternalIP) {
		return errors.New("no such entry")
	}
	if f.busy(m.ExternalIP, m.Proto, m.ExternalPort) {
		return errors.New("mapping already exist")
	}
	f.maps = append(f.maps, &fakeMap{natMap: m, Resolved: m.ExternalIP})
	return nil
}

func (f *fakeEI) unresolve(a netip.Addr, m natMap) error {
	found := false
	f.maps = slices.DeleteFunc(f.maps, func(x *fakeMap) bool {
		hit := x.Resolved == a && x.Proto == m.Proto && x.ExternalPort == m.ExternalPort && x.Identity == m.Identity
		if hit {
			found = true
			if x.ExternalIf != noIndex {
				x.Resolved = netip.Addr{}
				return false
			}
		}
		return hit
	})
	if !found {
		return errors.New("no such entry")
	}
	return nil
}

// resolvedOn lists the mappings on addr, as "identity port", whoever holds them: EI's
// resolving of a request, or a copy written with the address.
func (f *fakeEI) resolvedOn(addr string) []string {
	var out []string
	for _, m := range f.maps {
		if m.Resolved.String() == addr {
			out = append(out, fmt.Sprintf("%v %d", m.Identity, m.ExternalPort))
		}
	}
	sort.Strings(out)
	return out
}

func writeFile(t *testing.T, path, text string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

func identity(sw uint32, port uint16) natMap {
	return natMap{Identity: true, Proto: protoUDP, ExternalPort: port, ExternalIf: sw}
}

func forward(sw uint32, port uint16, local string) natMap {
	return natMap{Proto: protoTCP, ExternalPort: port, LocalPort: port, LocalIP: netip.MustParseAddr(local), ExternalIf: sw}
}

// twoExits is an installer's PPPoE WAN beside an Ethernet exit the panel added, with IKE's
// identity mappings, a port forward on each and one forward written with the address.
func twoExits() *fakeEI {
	f := newFakeEI()
	f.iface(1, "wan0", "192.0.2.2")
	f.iface(2, "pppoe0", "198.51.100.7")
	f.iface(3, "loop0", "10.0.0.1")
	f.outside, f.registered = []uint32{2, 1}, []uint32{2, 1}
	for _, m := range []natMap{identity(2, 500), identity(1, 500), forward(2, 2222, "10.0.0.5"), forward(1, 8080, "10.0.0.6")} {
		if err := f.SetNATMap(m, true); err != nil {
			panic(err)
		}
	}
	literal := forward(noIndex, 5000, "10.0.0.7")
	literal.ExternalIP = netip.MustParseAddr("198.51.100.7")
	if err := f.SetNATMap(literal, true); err != nil {
		panic(err)
	}
	f.calls = nil
	return f
}

func reconciler(t *testing.T) *exitsReconciler {
	r := newExitsReconciler(nil, filepath.Join(t.TempDir(), "exits.json"), filepath.Join(t.TempDir(), "wireguard.json"))
	r.logf = func(string, ...any) {}
	return r
}

func (f *fakeEI) sync(t *testing.T, r *exitsReconciler, run fileStamp, now time.Time) bool {
	t.Helper()
	changed, err := r.sync(f, run, f.names, f.outside, now)
	if err != nil {
		t.Fatal(err)
	}
	return changed
}

func TestExitsGetPoolsAndKeepTheirMappings(t *testing.T) {
	f, r := twoExits(), reconciler(t)
	run, now := fileStamp{Ino: 1}, time.Unix(1000, 0)
	// A dynamic session takes a forwarded port the moment the address has no mapping.
	f.after["pool 198.51.100.7 100 true"] = func() { f.sessions[fmt.Sprint(netip.MustParseAddr("198.51.100.7"), protoTCP, 2222)] = true }
	if !f.sync(t, r, run, now) {
		t.Fatal("mappings were redone: the firewall must apply its own again")
	}
	if r.view.Status != "ready" || r.view.Exits["pppoe0"].Table != 100 || r.view.Exits["wan0"].Table != 101 {
		t.Fatalf("view %+v", r.view)
	}
	pool := f.pool()
	slices.SortFunc(pool, func(a, b poolAddr) int { return int(a.VRF) - int(b.VRF) })
	if fmt.Sprint(pool) != "[{198.51.100.7 100} {192.0.2.2 101}]" || len(f.registered) != 0 {
		t.Fatalf("pool %v registered %v", pool, f.registered)
	}
	if f.contexts["pppoe0"] != "loop100" || f.contexts["wan0"] != "loop101" || !f.receive["198.51.100.7 pppoe0"] {
		t.Fatalf("contexts %v receive %v", f.contexts, f.receive)
	}
	// Every mapping is back on its address, the one written with the address too.
	if got := f.resolvedOn("198.51.100.7"); fmt.Sprint(got) != "[false 2222 false 5000 true 500]" {
		t.Fatalf("on pppoe0: %v", got)
	}
	if got := f.resolvedOn("192.0.2.2"); fmt.Sprint(got) != "[false 8080 true 500]" {
		t.Fatalf("on wan0: %v", got)
	}
	maps, _ := f.NATMaps()
	for _, m := range maps {
		if m.ExternalIf != noIndex {
			continue
		}
		want := uint32(100)
		if m.ExternalIP == netip.MustParseAddr("192.0.2.2") {
			want = 101
		}
		if m.Identity {
			want = 0
		}
		if m.VRF != want {
			t.Fatalf("mapping uses table %d, want %d: %+v", m.VRF, want, m)
		}
	}
	// Settled: nothing more, within the check interval or after it.
	f.calls = nil
	if f.sync(t, r, run, now.Add(2*time.Second)) || f.sync(t, r, run, now.Add(40*time.Second)) || len(f.calls) != 0 {
		t.Fatalf("calls %v", f.calls)
	}
	// A redial with a new address: EI does not follow an interface no longer registered, so
	// the mappings by interface move with the pool address; the one written with the old
	// address goes, as EI deletes it with a registered interface's address.
	f.addrs[2] = []netip.Addr{netip.MustParseAddr("198.51.100.9")}
	if !f.sync(t, r, run, now.Add(42*time.Second)) {
		t.Fatal("redial: not redone")
	}
	if got := f.resolvedOn("198.51.100.9"); fmt.Sprint(got) != "[false 2222 true 500]" {
		t.Fatalf("after the redial: %v", got)
	}
	if got := f.resolvedOn("198.51.100.7"); len(got) != 0 {
		t.Fatalf("left on the old address: %v", got)
	}
	// Down without an address: the copies go, the requests stay; up again, they are back.
	f.addrs[2] = nil
	f.sync(t, r, run, now.Add(44*time.Second))
	if got := f.resolvedOn("198.51.100.9"); len(got) != 0 || r.view.Exits["pppoe0"].Address != "" {
		t.Fatalf("down: %v %+v", got, r.view)
	}
	f.addrs[2] = []netip.Addr{netip.MustParseAddr("198.51.100.9")}
	f.sync(t, r, run, now.Add(46*time.Second))
	if got := f.resolvedOn("198.51.100.9"); len(got) != 2 {
		t.Fatalf("up again: %v", got)
	}
	// Its owner deletes a forward by interface, as vpp-firewall does: the copy goes with it.
	if err := f.SetNATMap(forward(2, 2222, "10.0.0.5"), false); err != nil {
		t.Fatal(err)
	}
	if got := f.resolvedOn("198.51.100.9"); fmt.Sprint(got) != "[true 500]" {
		t.Fatalf("after the owner deleted the forward: %v", got)
	}
}

func TestExitReleaseRestoresForwardTable(t *testing.T) {
	for _, excluded := range []bool{false, true} {
		t.Run(fmt.Sprint("excluded=", excluded), func(t *testing.T) {
			f, r := twoExits(), reconciler(t)
			run, now := fileStamp{Ino: 1}, time.Unix(1000, 0)
			f.sync(t, r, run, now)
			// A forward created after the exit was managed has its request in table 100.
			m := forward(2, 2222, "10.0.0.5")
			if err := f.SetNATMap(m, false); err != nil {
				t.Fatal(err)
			}
			m.VRF = 100
			if err := f.SetNATMap(m, true); err != nil {
				t.Fatal(err)
			}
			if excluded {
				r.exclude = []string{"pppoe0"}
			} else {
				f.outside = []uint32{1}
			}
			f.sync(t, r, run, now.Add(40*time.Second))
			maps, _ := f.NATMaps()
			for _, m := range maps {
				if m.VRF == 100 {
					t.Fatalf("mapping still references removed table: %+v", m)
				}
			}
			if slices.Contains(f.tables, uint32(100)) {
				t.Fatal("table 100 left behind")
			}
		})
	}
}

// Listing the mappings stops VPP's workers, so the periodic check does not. A forward another
// program adds in the default table is moved once a reading made for another reason shows it.
func TestExitsPeriodicCheckDoesNotListMappings(t *testing.T) {
	f, r := twoExits(), reconciler(t)
	run, now := fileStamp{Ino: 1}, time.Unix(1000, 0)
	f.sync(t, r, run, now)
	addr := netip.MustParseAddr("198.51.100.7")
	late := forward(noIndex, 6000, "10.0.0.8")
	late.ExternalIP = addr
	if err := f.SetNATMap(late, true); err != nil {
		t.Fatal(err)
	}
	f.dumps = 0
	for i := 1; i <= 100; i++ {
		f.sync(t, r, run, now.Add(time.Duration(i)*watchEvery))
	}
	if f.dumps != 0 {
		t.Fatalf("%d mapping dumps while nothing changed", f.dumps)
	}
	seen := func(vrf uint32) []mapping {
		return []mapping{{Identity: true, Proto: protoUDP, ExternalPort: 500, ExternalIf: noIndex, ExternalIP: addr},
			{Proto: protoTCP, ExternalPort: 6000, ExternalIf: noIndex, ExternalIP: addr, VRF: vrf}}
	}
	later := now.Add(101 * watchEvery)
	r.checkTables(seen(100))
	if f.sync(t, r, run, later) || f.dumps != 0 {
		t.Fatal("a mapping in its exit's table is no reason to list them")
	}
	r.checkTables(seen(0))
	if !f.sync(t, r, run, later) {
		t.Fatal("not moved")
	}
	for _, m := range f.maps {
		if m.ExternalPort == 6000 && m.VRF != 100 {
			t.Fatalf("still in table %d", m.VRF)
		}
	}
}

func TestExitsAcrossRestarts(t *testing.T) {
	f, r := twoExits(), reconciler(t)
	run, now := fileStamp{Ino: 1}, time.Unix(1000, 0)
	f.sync(t, r, run, now)
	// The firewall restarts, VPP does not: its saved state makes the contexts its own.
	again := newExitsReconciler(nil, r.statePath, r.wireguard)
	again.logf = r.logf
	f.calls = nil
	f.sync(t, again, run, now)
	if len(f.calls) != 0 || again.view.Status != "ready" {
		t.Fatalf("calls %v view %+v", f.calls, again.view)
	}
	// VPP restarts: everything again, from what its startup file made; someone's loop100 now.
	g := twoExits()
	g.iface(50, "loop100", "")
	g.tables = []uint32{100}
	g.sync(t, again, fileStamp{Ino: 2}, now)
	if again.view.Exits["pppoe0"].Table != 101 || again.view.Exits["wan0"].Table != 102 {
		t.Fatalf("after a VPP restart: %+v", again.view)
	}
}

func TestExitsLeftAlone(t *testing.T) {
	f, r := twoExits(), reconciler(t)
	run, now := fileStamp{Ino: 1}, time.Unix(1000, 0)
	// One exit: nothing changes.
	f.outside = []uint32{2}
	if f.sync(t, r, run, now); r.view.Status != "single" || len(f.calls) != 0 {
		t.Fatalf("single: %+v %v", r.view, f.calls)
	}
	// A hand-written context (the RK3588 board's loop10, with its own table) and a
	// vpp-wireguard exit: theirs; with them the only plain exit is still single.
	f.iface(10, "loop10", "172.16.20.3")
	f.iface(11, "wg1", "10.62.30.2")
	f.contexts["loop10"] = "loop102"
	f.static[netip.MustParseAddr("172.16.20.3")] = 102
	f.static[netip.MustParseAddr("10.62.30.2")] = 101
	f.outside = []uint32{2, 10, 11}
	writeFile(t, r.wireguard, `{"configs":[{"after_up":["set interface nat44 ei out wg1 output-feature","nat44 ei context wg1 loop101"]}]}`)
	if f.sync(t, r, run, now.Add(time.Minute)); r.view.Status != "single" || fmt.Sprint(r.view.Unmanaged) != "[loop10 wg1]" || len(f.calls) != 0 {
		t.Fatalf("theirs: %+v %v", r.view, f.calls)
	}
	// A second plain exit: tables 101 and 102 are others' pools, so 100 and 103.
	f.outside = append(f.outside, 1)
	f.sync(t, r, run, now.Add(2*time.Minute))
	if r.view.Exits["pppoe0"].Table != 100 || r.view.Exits["wan0"].Table != 103 || f.contexts["loop10"] != "loop102" {
		t.Fatalf("beside theirs: %+v", r.view)
	}
	// No workers, no plugin, ED: nothing.
	for name, g := range map[string]*fakeEI{"needs-workers": twoExits(), "needs-plugin": twoExits()} {
		g.workers, g.plugin = map[bool]int{true: 0, false: 1}[name == "needs-workers"], name != "needs-plugin"
		q := reconciler(t)
		g.sync(t, q, run, now)
		if q.view.Status != name || len(g.calls) != 0 {
			t.Fatalf("%s: %+v %v", name, q.view, g.calls)
		}
	}
}

func TestExitThatGoesTakesItsPool(t *testing.T) {
	f, r := twoExits(), reconciler(t)
	run, now := fileStamp{Ino: 1}, time.Unix(1000, 0)
	f.sync(t, r, run, now)
	// wan0 is no longer an exit (the panel took the output feature away): as EI leaves an
	// unregistered interface, its mappings stay requests, with no pool address to sit on.
	f.outside = []uint32{2}
	f.sync(t, r, run, now.Add(time.Second))
	if _, ok := f.contexts["wan0"]; ok || f.index("loop101") != noIndex || slices.Contains(f.tables, 101) {
		t.Fatalf("left: contexts %v tables %v", f.contexts, f.tables)
	}
	if f.pooled(netip.MustParseAddr("192.0.2.2")) || len(f.registered) != 0 || len(f.resolvedOn("192.0.2.2")) != 0 {
		t.Fatalf("pool %v registered %v on it %v", f.pool(), f.registered, f.resolvedOn("192.0.2.2"))
	}
	if n := len(slices.DeleteFunc(slices.Clone(f.maps), func(m *fakeMap) bool { return m.ExternalIf != 1 })); n != 2 {
		t.Fatalf("wan0's requests: %d", n)
	}
	// The one left keeps its pool: it works alone.
	if r.view.Status != "ready" || len(r.view.Exits) != 1 {
		t.Fatalf("view %+v", r.view)
	}
}

func TestExitExcludedGoesBackToEI(t *testing.T) {
	f, r := twoExits(), reconciler(t)
	run, now := fileStamp{Ino: 1}, time.Unix(1000, 0)
	f.sync(t, r, run, now)
	r.exclude = []string{"wan*"}
	f.sync(t, r, run, now.Add(time.Second))
	if !slices.Contains(f.registered, uint32(1)) || f.index("loop101") != noIndex {
		t.Fatalf("registered %v", f.registered)
	}
	if got := f.resolvedOn("192.0.2.2"); fmt.Sprint(got) != "[false 8080 true 500]" {
		t.Fatalf("mappings on wan0: %v", got)
	}
	if fmt.Sprint(r.view.Unmanaged) != "[wan0]" {
		t.Fatalf("view %+v", r.view)
	}
}
