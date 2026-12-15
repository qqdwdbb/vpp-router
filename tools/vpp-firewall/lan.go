package main

import (
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"log"
	"net/netip"
	"slices"
	"strings"
)

// LAN filters (lan_deny) are IP input classify tables (ip4-inacl, ip6-inacl) on the LAN
// interface: one table per mask, chained, each rule a session that drops. A miss goes on
// along the interface's features. Unlike the ACL plugin they keep no sessions, and they act
// only on routed input: the ACL plugin also put an input ACL on a BVI's L2 input, which ran
// it again on every packet sent to the LAN.
//
// Earlier versions used ACLs tagged lanTag; those are removed.

const lanTag = "vpp-firewall-lan:"

const (
	// lanOpaque marks the sessions vpp-firewall adds, which is how it knows its own tables.
	lanOpaque = 0x66776c6e
	// lanTableMemory is each table's own heap, locked in memory; a rule takes a few dozen bytes.
	lanTableMemory = 128 << 10
	// lanBuckets: a table with few rules still hashes its keys, and a packet whose key lands
	// in a rule's bucket is compared with that rule. 16 buckets put the receive address of a
	// benchmark in the bucket of the only rule, which cost that flow about 4% on an A55; 64
	// make such collisions a quarter as likely. Tables made with another count are remade.
	lanBuckets = 64
	// lanDeny is the input ACL node's drop next.
	lanDeny = 0
)

// Offsets from the IP header, where the tables start matching (current data).
const (
	ip4Proto, ip4Dst, ip4Len = 9, 16, 32 // two vectors
	ip6Proto, ip6Dst, ip6Len = 6, 24, 48 // three vectors
)

// classifyTable is one classify table as VPP reports it.
type classifyTable struct {
	Index       uint32
	Next, Miss  uint32
	Skip, Match uint32
	Buckets     uint32
	Mask        []byte
	Sessions    []classifySession
}

type classifySession struct {
	Hit, Opaque uint32
	Match       []byte
}

// ours is a table vpp-firewall made: every session marked, and a miss carries on.
func (t *classifyTable) ours() bool {
	if len(t.Sessions) == 0 || t.Miss != noIndex {
		return false
	}
	for _, s := range t.Sessions {
		if s.Opaque != lanOpaque {
			return false
		}
	}
	return true
}

// lanTable is a table vpp-firewall wants: one mask and the rules sharing it.
type lanTable struct {
	Mask    []byte
	Matches [][]byte
}

// lanTables turns an interface's rules into the tables for one family, most specific first.
func lanTables(rules []LANDenyRule, is6 bool) []lanTable {
	type key struct {
		bits  int
		proto bool
	}
	byMask := map[key]*lanTable{}
	var keys []key
	for _, rule := range rules {
		p, err := netip.ParsePrefix(rule.Destination)
		if err != nil || p.Addr().Is6() != is6 {
			continue
		}
		protos, _ := protocols(rule.Protocol, true)
		for _, proto := range protos {
			k := key{p.Bits(), proto != 0}
			t := byMask[k]
			if t == nil {
				t = &lanTable{Mask: lanMask(is6, p.Bits(), proto != 0)}
				byMask[k] = t
				keys = append(keys, k)
			}
			m := lanMatch(t.Mask, p.Addr(), proto)
			if !slices.ContainsFunc(t.Matches, func(b []byte) bool { return bytes.Equal(b, m) }) {
				t.Matches = append(t.Matches, m)
			}
		}
	}
	slices.SortFunc(keys, func(a, b key) int {
		if c := cmp.Compare(b.bits, a.bits); c != 0 {
			return c
		}
		if a.proto != b.proto {
			if a.proto {
				return -1
			}
			return 1
		}
		return 0
	})
	out := make([]lanTable, 0, len(keys))
	for _, k := range keys {
		t := byMask[k]
		slices.SortFunc(t.Matches, bytes.Compare)
		out = append(out, *t)
	}
	return out
}

func lanMask(is6 bool, bits int, proto bool) []byte {
	size, dst, protoAt := ip4Len, ip4Dst, ip4Proto
	if is6 {
		size, dst, protoAt = ip6Len, ip6Dst, ip6Proto
	}
	mask := make([]byte, size)
	for i := 0; i < bits; i++ {
		mask[dst+i/8] |= 0x80 >> (i % 8)
	}
	if proto {
		mask[protoAt] = 0xff
	}
	return mask
}

func lanMatch(mask []byte, addr netip.Addr, proto uint8) []byte {
	match := make([]byte, len(mask))
	dst, protoAt := ip4Dst, ip4Proto
	if addr.Is6() {
		dst, protoAt = ip6Dst, ip6Proto
	}
	copy(match[dst:], addr.AsSlice())
	match[protoAt] = proto
	for i := range match {
		match[i] &= mask[i]
	}
	return match
}

// chain follows a table chain from head; nil when a table is missing or the chain loops.
func chain(tables map[uint32]*classifyTable, head uint32) []*classifyTable {
	var out []*classifyTable
	for index := head; index != noIndex; {
		t := tables[index]
		if t == nil || len(out) > len(tables) {
			return nil
		}
		out = append(out, t)
		index = t.Next
	}
	return out
}

func sameChain(have []*classifyTable, want []lanTable) bool {
	if len(have) != len(want) {
		return false
	}
	for i, t := range have {
		if !t.ours() || t.Skip != 0 || t.Buckets != lanBuckets || int(t.Match)*16 != len(want[i].Mask) || !bytes.Equal(t.Mask, want[i].Mask) ||
			len(t.Sessions) != len(want[i].Matches) {
			return false
		}
		var matches [][]byte
		for _, s := range t.Sessions {
			if s.Hit != lanDeny {
				return false
			}
			matches = append(matches, s.Match)
		}
		slices.SortFunc(matches, bytes.Compare)
		if !slices.EqualFunc(matches, want[i].Matches, bytes.Equal) {
			return false
		}
	}
	return true
}

// buildChain adds the tables last first, so each knows the next, and gives them head last;
// on failure it deletes what it added.
func buildChain(v vppAPI, want []lanTable) ([]uint32, error) {
	next := noIndex
	var made []uint32
	for i := len(want) - 1; i >= 0; i-- {
		index, err := v.AddClassifyTable(want[i].Mask, next)
		if err == nil {
			made = append(made, index)
			for _, m := range want[i].Matches {
				if err = v.AddClassifySession(index, m); err != nil {
					break
				}
			}
		}
		if err != nil {
			deleteTables(v, made)
			return nil, err
		}
		next = index
	}
	return made, nil
}

func deleteTables(v vppAPI, indexes []uint32) {
	for _, index := range indexes {
		if err := v.DeleteClassifyTable(index); err != nil {
			log.Printf("delete classify table %d: %v", index, err)
		}
	}
}

// lanFeaturesAfter are input features that, run before the input ACL, would let a LAN
// filter be bypassed: Gate's DNS takeover and policy routing send packets elsewhere.
var lanFeaturesAfter = []string{"dns-intercept-ip", "abf-input-ip", "nat44-"}

func checkLANOrder(v vppAPI, name string, is6 bool) error {
	features, err := v.UnicastFeatures(name, is6)
	if err != nil {
		return err
	}
	inacl := "ip4-inacl"
	if is6 {
		inacl = "ip6-inacl"
	}
	at := slices.Index(features, inacl)
	if at < 0 {
		return fmt.Errorf("%s 上没有 %s", name, inacl)
	}
	for _, f := range features[:at] {
		for _, later := range lanFeaturesAfter {
			if strings.HasPrefix(f, later) {
				return fmt.Errorf("%s 上 %s 排在 %s 之后，LAN 阻断可能被绕过", name, inacl, f)
			}
		}
	}
	return nil
}

func reconcileLAN(v vppAPI, cfg *Config, previous *vppState) error {
	if err := removeLANACLs(v, previous); err != nil {
		return err
	}
	// Tables left from removed rules are looked for only in full reconciliations (start,
	// changes, new interfaces), which read the static mappings too; not every ten seconds.
	if len(cfg.LANDeny) == 0 && !previous.Statics {
		return nil
	}
	tables, err := v.ClassifyTables()
	if err != nil {
		return err
	}
	anyOurs := false
	for _, t := range tables {
		anyOurs = anyOurs || t.ours()
	}
	if len(cfg.LANDeny) == 0 && !anyOurs {
		return nil
	}
	wanList, _ := wan(cfg, previous)
	wanted := map[string][]LANDenyRule{}
	for _, rule := range cfg.LANDeny {
		in := previous.byName(rule.Interface)
		if in == nil {
			continue
		}
		if isWAN(wanList, in.Index) {
			return fmt.Errorf("LAN filter interface %s is a WAN", rule.Interface)
		}
		wanted[in.Name] = append(wanted[in.Name], rule)
	}

	var errs []error
	kept := map[uint32]bool{}
	unread := false
	visit := func(in iface) {
		rules := wanted[in.Name]
		heads, err := v.InputClassify(in.Index)
		if err != nil {
			errs = append(errs, err)
			unread = true
			return
		}
		for family, head := range heads {
			is6 := family == 1
			wantTables := lanTables(rules, is6)
			have := chain(tables, head)
			if head != noIndex && (have == nil || !slices.ContainsFunc(have, (*classifyTable).ours)) {
				kept[head] = true
				for _, t := range have {
					kept[t.Index] = true
				}
				if len(wantTables) > 0 {
					errs = append(errs, fmt.Errorf("%s 上已有其他程序的输入分类表 %d", in.Name, head))
				}
				continue
			}
			if sameChain(have, wantTables) {
				for _, t := range have {
					kept[t.Index] = true
				}
				continue
			}
			var made []uint32
			if len(wantTables) > 0 {
				if made, err = buildChain(v, wantTables); err != nil {
					errs = append(errs, err)
					continue
				}
			}
			if head != noIndex {
				if err := v.SetInputClassify(in.Index, is6, head, false); err != nil {
					errs = append(errs, err)
					for _, t := range have {
						kept[t.Index] = true
					}
					deleteTables(v, made)
					continue
				}
			}
			if len(made) == 0 {
				log.Printf("removed the LAN filter from %s (IPv6 %v)", in.Name, is6)
				continue
			}
			if err := v.SetInputClassify(in.Index, is6, made[len(made)-1], true); err != nil {
				errs = append(errs, err)
				deleteTables(v, made)
				continue
			}
			log.Printf("LAN filter on %s (IPv6 %v): %d tables", in.Name, is6, len(wantTables))
			if err := checkLANOrder(v, in.Name, is6); err != nil {
				errs = append(errs, err)
			}
		}
	}
	// The interfaces with rules first; the others only while a table of ours is unaccounted
	// for, as each reading stops the workers briefly.
	for _, in := range previous.Interfaces {
		if _, ok := wanted[in.Name]; ok {
			visit(in)
		}
	}
	stray := false
	for index, t := range tables {
		stray = stray || (t.ours() && !kept[index])
	}
	if stray {
		for _, in := range previous.Interfaces {
			if _, ok := wanted[in.Name]; !ok {
				visit(in)
			}
		}
	}
	// Every interface was looked at when a table of ours was unaccounted for, so those still
	// not kept are bound nowhere: VPP does not check before deleting a bound table.
	if stray && !unread {
		var stale []uint32
		for index, t := range tables {
			if t.ours() && !kept[index] {
				stale = append(stale, index)
			}
		}
		slices.Sort(stale)
		for _, index := range stale {
			if err := v.DeleteClassifyTable(index); err != nil {
				errs = append(errs, err)
			}
		}
	}
	return errors.Join(errs...)
}

// removeLANACLs takes away the ACLs earlier versions used for LAN filters.
func removeLANACLs(v vppAPI, previous *vppState) error {
	old := map[uint32]bool{}
	for _, a := range previous.ACLs {
		if strings.HasPrefix(a.Tag, lanTag) {
			old[a.Index] = true
		}
	}
	if len(old) == 0 {
		return nil
	}
	// Read again: WAN reconciliation may have changed ACL lists on this connection.
	st, err := v.Read(true, false, func(string, bool) bool { return true })
	if err != nil {
		return err
	}
	for _, in := range st.Interfaces {
		list := st.Lists[in.Index]
		next := aclList{Input: slices.DeleteFunc(slices.Clone(list.Input), func(i uint32) bool { return old[i] }), Output: list.Output}
		if len(next.Input) != len(list.Input) {
			if err := v.SetACLList(in.Index, next); err != nil {
				return err
			}
		}
	}
	for index := range old {
		if err := v.DeleteACL(index); err != nil {
			return err
		}
	}
	log.Printf("removed %d LAN filter ACLs of an earlier version", len(old))
	return nil
}
