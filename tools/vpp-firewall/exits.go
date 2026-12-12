package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
)

// NAT44-EI does not choose the outside address by where a packet leaves. Among the pool
// addresses not bound to a table it starts at (inside address mod pool size) and takes the last
// free one it passes. When two exits each put their address in the pool ("nat44 ei add
// interface address"), the inside hosts whose address picks the other exit's leave with a
// source that upstream never routes back; the 10.x VPN clients hit it first.
//
// So with two or more exits (interfaces with the EI output feature) every exit gets a pool of
// its own, through plugins/nat-ei-context: what leaves by exit E counts as coming from loopN's
// table N, whose only pool address is E's address now. Reverse-translated replies are routed
// in table 0 again (table N's default looks up table 0):
//
//	ip table add N; create loopback interface instance N; set interface ip table loopN N
//	set interface state loopN up; ip route add 0.0.0.0/0 table N via ip4-lookup-in-table 0
//	nat44 ei add address A tenant-vrf N; nat44 ei pool receive A E; nat44 ei context E loopN
//
// None of it is in a startup file. The exits stay written as the installer and the panel write
// them ("add interface address" and the output feature); this takes the registration over after
// every VPP start, and follows the address of a DHCP or PPPoE exit itself.
//
// Taking the registration over costs EI's own care of the mappings on the exit's address, which
// this then does instead:
//   - deleting the registration deletes every static and identity mapping resolved to the
//     address (port forwards, IKE, WireGuard listen ports): those written with the address are
//     added back as they were, those written with the interface are resolved again;
//   - EI resolves mappings written with an interface again on an address change only for
//     registered interfaces: on a change the copies on the old address go, and the mappings
//     are resolved onto the new one.
// Resolving is done as EI does it: a copy of the mapping on the address. Deleting the mapping by
// interface later deletes that copy too. A dynamic session that took a mapping's port meanwhile
// is deleted, and the copy added again.
//
// Left alone: exits with a context someone else made (a hand-written multi-exit file), the
// interfaces vpp-wireguard sets NAT up on in wireguard.json (its before-down commands delete
// their registration themselves), and `nat_exits.exclude`. A single exit, NAT44-ED (it chooses
// by exit, VPP patch 0034) and a VPP without nat_ei_context change nothing. Nor does a VPP with
// no worker threads: there nat-ei-context-exit drops what EI translates (cursor-mismatch,
// plugins/nat-ei-context/README.md).

const exitsCheckEvery = 30 * time.Second

// ExitsView is the reconciler's state for the page and the API.
type ExitsView struct {
	Status    string              `json:"status"` // ready, single, off, not-ei, needs-workers, needs-plugin, error
	Exits     map[string]ExitView `json:"exits,omitempty"`
	Unmanaged []string            `json:"unmanaged,omitempty"`
	Error     string              `json:"error,omitempty"`
}

type ExitView struct {
	Table   uint32 `json:"table"`
	Address string `json:"address,omitempty"`
}

// ownedExit is an exit this gave a pool of its own, in one VPP run.
type ownedExit struct {
	Table   uint32     `json:"table"`
	Address netip.Addr `json:"address"`
	Context bool       `json:"context"`
}

type exitsSaved struct {
	Run   fileStamp             `json:"run"`
	Owned map[string]*ownedExit `json:"owned"`
}

type exitsReconciler struct {
	base      uint32
	exclude   []string
	statePath string
	wireguard string // wireguard.json, for the interfaces vpp-wireguard sets NAT up on
	run       fileStamp
	owned     map[string]*ownedExit
	foreign   map[string]bool
	signature string
	checked   time.Time
	basicsRun fileStamp
	workers   int
	plugin    bool
	view      ExitsView
	logf      func(string, ...any)
}

func newExitsReconciler(cfg *NATExits, statePath, wireguard string) *exitsReconciler {
	r := &exitsReconciler{base: 100, statePath: statePath, wireguard: wireguard, owned: map[string]*ownedExit{},
		foreign: map[string]bool{}, logf: log.Printf}
	if cfg != nil {
		if cfg.TableBase != 0 {
			r.base = cfg.TableBase
		}
		r.exclude = cfg.Exclude
	}
	if data, err := os.ReadFile(statePath); err == nil {
		var saved exitsSaved
		if json.Unmarshal(data, &saved) == nil && saved.Owned != nil {
			r.run, r.owned = saved.Run, saved.Owned
		}
	}
	return r
}

func (r *exitsReconciler) save() {
	if r.statePath == "" {
		return
	}
	data, _ := json.Marshal(exitsSaved{Run: r.run, Owned: r.owned})
	os.MkdirAll(filepath.Dir(r.statePath), 0o700)
	tmp := r.statePath + ".tmp"
	if os.WriteFile(tmp, data, 0o600) == nil {
		os.Rename(tmp, r.statePath)
	}
}

var wireguardOutside = regexp.MustCompile(`^set interface nat44 (?:ei )?out (\S+) output-feature$`)

// wireguardExits are the interfaces vpp-wireguard makes NAT outside in its after-up commands.
func (r *exitsReconciler) wireguardExits() []string {
	data, err := os.ReadFile(r.wireguard)
	if err != nil {
		return nil
	}
	var store struct {
		Configs []struct {
			AfterUp []string `json:"after_up"`
		} `json:"configs"`
	}
	if json.Unmarshal(data, &store) != nil {
		return nil
	}
	var out []string
	for _, c := range store.Configs {
		for _, line := range c.AfterUp {
			if m := wireguardOutside.FindStringSubmatch(strings.Join(strings.Fields(line), " ")); m != nil {
				out = append(out, m[1])
			}
		}
	}
	return out
}

// cliDo runs a CLI command that prints nothing when it works.
func cliDo(v exitsVPP, command string) error {
	out, err := v.CLI(command)
	if err != nil {
		return err
	}
	if text := strings.TrimSpace(out); text != "" {
		return fmt.Errorf("%s: %s", command, text)
	}
	return nil
}

var contextEnter = regexp.MustCompile(`(?ms)^ip4-output:\n(.*?)(?:^\S|\z)`)

// hasContext tells whether the exit's ip4-output has nat-ei-context's entry node.
func hasContext(v exitsVPP, name string) (bool, error) {
	out, err := v.CLI("show interface features " + name)
	if err != nil {
		return false, err
	}
	m := contextEnter.FindStringSubmatch(out)
	return m != nil && slices.Contains(strings.Fields(m[1]), "nat-ei-context-enter"), nil
}

func firstUsable(addrs []netip.Addr) netip.Addr {
	for _, a := range addrs {
		if a.Is4() && !a.IsUnspecified() && !a.IsLoopback() && !a.IsLinkLocalUnicast() && !a.IsMulticast() {
			return a
		}
	}
	return netip.Addr{}
}

// sync brings the exits' pools in line. names maps interface indexes to names; outside are
// NAT44's output-feature interfaces. changed tells the caller that mappings were redone, so
// the firewall applies its own again.
func (r *exitsReconciler) sync(v exitsVPP, run fileStamp, names map[uint32]string, outside []uint32, now time.Time) (changed bool, err error) {
	if run != r.run {
		// A new VPP: nothing of ours is in it, and its loopbacks and tables may be others'.
		r.run, r.owned, r.foreign, r.signature = run, map[string]*ownedExit{}, map[string]bool{}, ""
		r.save()
	}
	if r.basicsRun != run {
		if r.workers, err = v.Workers(); err != nil {
			return false, err
		}
		plugins, err := v.CLI("show plugins")
		if err != nil {
			return false, err
		}
		r.plugin, r.basicsRun = strings.Contains(plugins, "nat_ei_context_plugin.so"), run
		if r.workers == 0 {
			r.logf("NAT exits: VPP has no worker threads, so exits cannot get pools of their own; use NAT44-ED")
		}
	}
	switch {
	case r.workers == 0:
		r.view = ExitsView{Status: "needs-workers"}
		return false, nil
	case !r.plugin:
		r.view = ExitsView{Status: "needs-plugin"}
		return false, nil
	}
	byName := map[string]uint32{}
	for index, name := range names {
		byName[name] = index
	}
	wireguard := r.wireguardExits()
	var exits []string
	addrs := map[string]netip.Addr{}
	for _, index := range outside {
		name, ok := names[index]
		if !ok {
			continue
		}
		list, err := v.IPv4(index)
		if err != nil {
			return false, err
		}
		exits, addrs[name] = append(exits, name), firstUsable(list)
	}
	signature := fmt.Sprint(exits, addrs, wireguard, r.exclude)
	fresh := signature != r.signature
	if !fresh && now.Sub(r.checked) < exitsCheckEvery {
		return false, nil
	}
	for _, name := range exits {
		if _, known := r.foreign[name]; !known && r.owned[name] == nil {
			if r.foreign[name], err = hasContext(v, name); err != nil {
				return false, err
			}
		}
	}
	var managed, unmanaged []string
	for _, name := range exits {
		excluded := slices.ContainsFunc(r.exclude, func(p string) bool { return nameMatches(p, name) })
		if excluded || slices.Contains(wireguard, name) || (r.owned[name] == nil && r.foreign[name]) {
			unmanaged = append(unmanaged, name)
		} else {
			managed = append(managed, name)
		}
	}
	registered, err := v.Registered()
	if err != nil {
		return false, err
	}
	pool, err := v.Pool()
	if err != nil {
		return false, err
	}
	tables, err := v.Tables()
	if err != nil {
		return false, err
	}
	w := &exitsWork{v: v, names: names, byName: byName, registered: registered, pool: pool, tables: tables, logf: r.logf}
	var errs []error
	for _, name := range sortedKeys(r.owned) {
		if !slices.Contains(managed, name) {
			if err := w.release(name, r.owned[name], slices.Contains(exits, name)); err != nil {
				errs = append(errs, err)
				continue
			}
			delete(r.owned, name)
			changed = true
		}
	}
	if len(managed) >= 2 || slices.ContainsFunc(managed, func(n string) bool { return r.owned[n] != nil }) {
		for _, name := range managed {
			o := r.owned[name]
			if o == nil {
				o = &ownedExit{Table: w.freeTable(r.base, r.owned)}
				r.owned[name] = o
			}
			moved, err := w.ensure(name, byName[name], addrs[name], o)
			changed = changed || moved
			if err != nil {
				errs = append(errs, err)
			}
		}
	}
	// The periodic check leaves the mappings alone: listing them stops the workers for
	// milliseconds (2000 mappings: 7-10 ms on an A55). See checkTables.
	if fresh || changed {
		rebound, err := w.rebindMappings(r.owned)
		changed = changed || rebound
		if err != nil {
			errs = append(errs, err)
		}
	}
	r.save()
	r.view = ExitsView{Status: "single", Unmanaged: unmanaged, Exits: map[string]ExitView{}}
	if len(r.owned) > 0 {
		r.view.Status = "ready"
	}
	for name, o := range r.owned {
		view := ExitView{Table: o.Table}
		if o.Address.IsValid() {
			view.Address = o.Address.String()
		}
		r.view.Exits[name] = view
	}
	if err := errors.Join(errs...); err != nil {
		r.view.Status, r.view.Error = "error", err.Error()
		return changed, err
	}
	r.signature, r.checked = signature, now
	return changed, nil
}

func sortedKeys[T any](m map[string]T) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

// exitsWork is one pass's view of VPP, kept up to date as the pass changes it.
type exitsWork struct {
	v          exitsVPP
	names      map[uint32]string
	byName     map[string]uint32
	registered []uint32
	pool       []poolAddr
	tables     []uint32
	logf       func(string, ...any)
}

func (w *exitsWork) loop(table uint32) string { return fmt.Sprintf("loop%d", table) }

// freeTable is the first table from base that VPP has neither as a table, nor bound to a pool
// address (another context's), nor as a loopN, nor given to another exit.
func (w *exitsWork) freeTable(base uint32, owned map[string]*ownedExit) uint32 {
	for n := base; ; n++ {
		taken := slices.Contains(w.tables, n)
		if _, ok := w.byName[w.loop(n)]; ok {
			taken = true
		}
		for _, p := range w.pool {
			taken = taken || p.VRF == n
		}
		for _, o := range owned {
			taken = taken || o.Table == n
		}
		if !taken {
			return n
		}
	}
}

func (w *exitsWork) inPool(addr netip.Addr) (uint32, bool) {
	for _, p := range w.pool {
		if p.Addr == addr {
			return p.VRF, true
		}
	}
	return 0, false
}

// ensure gives exit name (index sw, address addr, invalid while it has none) its pool. moved:
// its mappings were redone.
func (w *exitsWork) ensure(name string, sw uint32, addr netip.Addr, o *ownedExit) (moved bool, err error) {
	n, loop := o.Table, w.loop(o.Table)
	previous := o.Address
	var literal []natMap
	if slices.Contains(w.registered, sw) {
		if addr.IsValid() {
			maps, err := w.v.NATMaps()
			if err != nil {
				return false, err
			}
			literal = writtenWithAddress(maps, sw, addr)
		}
		if err := w.v.Register(sw, false); err != nil {
			return false, err
		}
		w.registered = slices.DeleteFunc(w.registered, func(x uint32) bool { return x == sw })
		w.pool = slices.DeleteFunc(w.pool, func(p poolAddr) bool { return p.Addr == addr && p.VRF == noIndex })
		previous, moved = netip.Addr{}, true
	}
	if !slices.Contains(w.tables, n) {
		if err := w.v.SetTable(n, true); err != nil {
			return moved, err
		}
		w.tables = append(w.tables, n)
	}
	if _, ok := w.byName[loop]; !ok {
		index, err := w.v.CreateLoopback(n)
		if err != nil {
			return moved, err
		}
		for _, step := range []func() error{
			func() error { return w.v.BindTable(index, n) },
			func() error { return w.v.SetUp(index) },
			func() error { return w.v.LookupDefault(n, true) },
		} {
			if err := step(); err != nil {
				return moved, err
			}
		}
		w.byName[loop], w.names[index] = index, loop
	}
	// The new address first, the mappings onto it, then the old one: EI refuses to delete an
	// address a mapping still uses.
	if addr.IsValid() {
		if vrf, ok := w.inPool(addr); !ok || vrf != n {
			if err := w.v.SetPool(addr, n, true); err != nil {
				return moved, err
			}
			w.pool = append(w.pool, poolAddr{addr, n})
			if err := cliDo(w.v, fmt.Sprintf("nat44 ei pool receive %s %s", addr, name)); err != nil {
				return moved, err
			}
		}
	}
	if moved || addr != previous {
		if err := w.moveMappings(name, sw, addr, previous, literal); err != nil {
			return true, err
		}
		moved = true
	}
	for _, p := range slices.Clone(w.pool) {
		if p.VRF == n && p.Addr != addr {
			if err := w.v.SetPool(p.Addr, n, false); err != nil {
				return moved, err
			}
			w.pool = slices.DeleteFunc(w.pool, func(q poolAddr) bool { return q == p })
		}
	}
	if !o.Context {
		// Enabling it twice would put the context's nodes twice on the exit's chain.
		on, err := hasContext(w.v, name)
		if err != nil {
			return moved, err
		}
		if !on {
			if err := cliDo(w.v, fmt.Sprintf("nat44 ei context %s %s", name, loop)); err != nil {
				return moved, err
			}
		}
		o.Context = true
	}
	o.Address = addr
	return moved, nil
}

// sameMapping is the same external endpoint: external addresses and ports are unique.
func sameMapping(a, b natMap) bool {
	return a.Identity == b.Identity && a.Proto == b.Proto && a.ExternalPort == b.ExternalPort
}

// writtenWithAddress are the mappings resolved to addr that no mapping written with the
// exit's interface stands for.
func writtenWithAddress(maps []natMap, sw uint32, addr netip.Addr) []natMap {
	var out []natMap
	for _, m := range maps {
		if m.ExternalIf != noIndex || m.ExternalIP != addr {
			continue
		}
		if !slices.ContainsFunc(maps, func(r natMap) bool { return r.ExternalIf == sw && sameMapping(r, m) }) {
			out = append(out, m)
		}
	}
	return out
}

// moveMappings puts the mappings written with the exit's interface onto addr, drops their
// copies on previous, and adds literal back.
func (w *exitsWork) moveMappings(name string, sw uint32, addr, previous netip.Addr, literal []natMap) error {
	maps, err := w.v.NATMaps()
	if err != nil {
		return err
	}
	at := func(m natMap, a netip.Addr) (natMap, bool) {
		for _, c := range maps {
			if c.ExternalIf == noIndex && c.ExternalIP == a && sameMapping(c, m) {
				return c, true
			}
		}
		return natMap{}, false
	}
	var errs []error
	count := 0
	for _, m := range maps {
		if m.ExternalIf != sw {
			continue
		}
		count++
		if previous.IsValid() && previous != addr {
			if old, ok := at(m, previous); ok {
				if err := w.v.SetNATMap(old, false); err != nil {
					errs = append(errs, err)
				}
			}
		}
		if !addr.IsValid() {
			continue
		}
		if _, ok := at(m, addr); ok {
			continue
		}
		// The copy on the address is what EI's resolving would make: deleting the mapping by
		// interface later deletes it too. The request on the interface is not touched: EI
		// matches it by fields an identity mapping does not keep reliably.
		onAddr := m
		onAddr.ExternalIf, onAddr.ExternalIP = noIndex, addr
		if err := w.add(onAddr, addr); err != nil {
			errs = append(errs, err)
		}
	}
	for _, m := range literal {
		if err := w.add(m, addr); err != nil {
			errs = append(errs, err)
		}
	}
	// What was written with the old address goes with it, as EI deletes it when a registered
	// interface's address goes (and the old address cannot leave the pool before).
	if previous.IsValid() && previous != addr {
		for _, m := range writtenWithAddress(maps, sw, previous) {
			if err := w.v.SetNATMap(m, false); err != nil {
				errs = append(errs, err)
			}
		}
	}
	if !addr.IsValid() {
		w.logf("NAT exits: %s has no address for now; its %d mappings by interface wait for one", name, count)
	} else {
		w.logf("NAT exits: %s uses %s from its own pool; %d mappings by interface, %d by address", name, addr, count, len(literal))
	}
	return errors.Join(errs...)
}

// add adds a mapping; when a dynamic session holds its port, the session goes and it is tried again.
func (w *exitsWork) add(m natMap, addr netip.Addr) error {
	err := w.v.SetNATMap(m, true)
	if err == nil || !addr.IsValid() || m.ExternalPort == 0 {
		return err
	}
	if w.v.DropSession(addr, m.Proto, m.ExternalPort) != nil {
		return err
	}
	return w.v.SetNATMap(m, true)
}

// misplaced tells whether a mapping resolved to addr is the exit's but not in its table.
func (o *ownedExit) misplaced(addr netip.Addr, vrf uint32) bool {
	return o.Context && o.Address.IsValid() && addr == o.Address && vrf != o.Table
}

// checkTables has the next sync rebind the mappings when a full reading, made for another
// reason, shows one in the wrong table. The firewall writes its own in the right one; this is
// for those other programs add.
func (r *exitsReconciler) checkTables(maps []mapping) {
	for _, m := range maps {
		if m.Identity || m.ExternalIf != noIndex {
			continue
		}
		for _, o := range r.owned {
			if o.misplaced(m.ExternalIP, m.VRF) {
				r.signature = ""
				return
			}
		}
	}
}

// rebindMappings puts resolved forwards in the table their exit selects before EI's
// in2out lookup. Otherwise an inbound session in table 0 and its reply in table N are
// different sessions, and the reply takes a dynamic source port. Identity mappings
// belong to the router itself and keep their original table.
func (w *exitsWork) rebindMappings(owned map[string]*ownedExit) (bool, error) {
	if len(owned) == 0 {
		return false, nil
	}
	maps, err := w.v.NATMaps()
	if err != nil {
		return false, err
	}
	changed := false
	for _, m := range maps {
		if m.Identity || m.ExternalIf != noIndex {
			continue
		}
		for _, o := range owned {
			if !o.misplaced(m.ExternalIP, m.VRF) {
				continue
			}
			if err := w.rebindMapping(m, o.Table); err != nil {
				return changed, err
			}
			changed = true
			break
		}
	}
	return changed, nil
}

func (w *exitsWork) rebindMapping(m natMap, table uint32) error {
	if err := w.v.SetNATMap(m, false); err != nil {
		return err
	}
	next := m
	next.VRF = table
	if err := w.add(next, m.ExternalIP); err != nil {
		return errors.Join(err, w.add(m, m.ExternalIP))
	}
	return nil
}

// release takes a former exit's context, pool, loopback and table away. EI refuses to delete a
// pool address mappings still use, except when an interface's registration goes: so the
// interface is registered for a moment, which deletes the address with the mappings on it.
// An interface that is no longer an exit is left as EI leaves an unregistered one: its
// mappings by interface stay requests (EI puts a mapping with a port only on a pool address).
// One that is still an exit, now left alone (exclude), goes back to EI: registered, with the
// mappings on its address again.
func (w *exitsWork) release(name string, o *ownedExit, stillExit bool) error {
	n, loop := o.Table, w.loop(o.Table)
	sw, exists := w.byName[name]
	if exists {
		// Requests made by the firewall use the owned table too. Put them back in
		// the default table before removing that table, whether the exit stays or goes.
		maps, err := w.v.NATMaps()
		if err != nil {
			return err
		}
		for _, m := range maps {
			if !m.Identity && m.ExternalIf == sw && m.VRF == n {
				if err := w.rebindMapping(m, 0); err != nil {
					return err
				}
			}
		}
	}
	if exists && o.Context {
		if err := cliDo(w.v, fmt.Sprintf("nat44 ei context %s %s del", name, loop)); err != nil {
			return err
		}
		o.Context = false
	}
	if exists && o.Address.IsValid() {
		if vrf, ok := w.inPool(o.Address); ok && vrf == n {
			var literal []natMap
			if stillExit {
				maps, err := w.v.NATMaps()
				if err != nil {
					return err
				}
				literal = writtenWithAddress(maps, sw, o.Address)
				for i := range literal {
					if !literal[i].Identity && literal[i].VRF == n {
						literal[i].VRF = 0
					}
				}
			}
			if err := w.v.Register(sw, true); err != nil {
				return err
			}
			if err := w.v.Register(sw, false); err != nil {
				return err
			}
			w.pool = slices.DeleteFunc(w.pool, func(p poolAddr) bool { return p.Addr == o.Address })
			if stillExit {
				if err := w.v.Register(sw, true); err != nil {
					return err
				}
				w.pool = append(w.pool, poolAddr{o.Address, noIndex})
				if err := w.moveMappings(name, sw, o.Address, netip.Addr{}, literal); err != nil {
					return err
				}
			}
		}
	}
	for _, p := range slices.Clone(w.pool) {
		if p.VRF == n {
			// Refused while mappings still use the address: retried on the next check.
			if err := w.v.SetPool(p.Addr, n, false); err != nil {
				return err
			}
			w.pool = slices.DeleteFunc(w.pool, func(q poolAddr) bool { return q == p })
		}
	}
	if index, ok := w.byName[loop]; ok {
		if err := w.v.LookupDefault(n, false); err != nil {
			return err
		}
		if err := w.v.DeleteLoopback(index); err != nil {
			return err
		}
		delete(w.byName, loop)
		delete(w.names, index)
	}
	if slices.Contains(w.tables, n) {
		if err := w.v.SetTable(n, false); err != nil {
			return err
		}
		w.tables = slices.DeleteFunc(w.tables, func(x uint32) bool { return x == n })
	}
	w.logf("NAT exits: %s is no longer an exit; its table %d went", name, n)
	return nil
}
