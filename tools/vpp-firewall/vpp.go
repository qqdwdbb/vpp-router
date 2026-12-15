package main

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"go.fd.io/govpp"
	"go.fd.io/govpp/api"
	"go.fd.io/govpp/binapi/acl"
	"go.fd.io/govpp/binapi/acl_types"
	"go.fd.io/govpp/binapi/classify"
	vppif "go.fd.io/govpp/binapi/interface"
	"go.fd.io/govpp/binapi/interface_types"
	"go.fd.io/govpp/binapi/ip"
	"go.fd.io/govpp/binapi/ip_types"
	"go.fd.io/govpp/binapi/nat44_ed"
	"go.fd.io/govpp/binapi/nat44_ei"
	"go.fd.io/govpp/core"
)

// noIndex is VPP's ~0: no interface, or a new ACL.
const noIndex = ^uint32(0)

// iface is a VPP interface and its addresses. Addresses are read only for the interfaces
// a reading asks for.
type iface struct {
	Index uint32
	Name  string
	Addrs []netip.Prefix
}

// mapping is a NAT44 static or identity mapping, of NAT44-EI or NAT44-ED, whichever plugin VPP
// runs; both behave alike here. One made on an interface shows twice in
// VPP's dumps: as the request on the interface (ExternalIf set) and, once the interface has
// an address, as the mapping on that address (ExternalIf is noIndex).
type mapping struct {
	Identity     bool
	Proto        uint8
	ExternalPort uint16
	ExternalIf   uint32
	ExternalIP   netip.Addr
	LocalIP      netip.Addr
	LocalPort    uint16
	VRF          uint32
	Tag          string
}

type aclEntry struct {
	Index uint32
	Tag   string
	Rules []acl_types.ACLRule
}

// aclList is what an interface has applied, in order, for each direction.
type aclList struct{ Input, Output []uint32 }

// vppState is one reading of what the firewall depends on.
type vppState struct {
	Interfaces []iface
	// NATOutside are the interfaces NAT44 translates traffic leaving by (output feature).
	NATOutside []uint32
	// NATTables are the inside tables selected by managed EI exits' output contexts.
	NATTables map[uint32]uint32
	NAT       bool // the NAT44-EI or NAT44-ED API is there
	ACL       bool // the ACL API is there
	// Statics says Mappings has the static mappings too, not only the identity mappings.
	Statics  bool
	Mappings []mapping
	ACLs     []aclEntry
	Lists    map[uint32]aclList
	// Default4 and Default6 are the interfaces table 0's 0.0.0.0/0 and ::/0 leave by, in
	// path order. Gate's default exit uses the /1 halves and leaves these alone.
	Default4, Default6 []uint32
	// Previous names the primary WAN chosen before, kept while it still carries the default.
	Previous string
}

// roleWAN in a rule's interface means the primary WAN: whichever interface the IPv4 default
// route leaves by, so a rule follows a switch between DHCP and PPPoE without being edited.
const roleWAN = "@wan"

// primary is the interface the IPv4 default leaves by: the previous one while it is still a
// path, else the first path.
func (s *vppState) primary() *iface {
	for _, index := range s.Default4 {
		if in := s.byIndex(index); in != nil && in.Name == s.Previous {
			return in
		}
	}
	for _, index := range s.Default4 {
		if in := s.byIndex(index); in != nil {
			return in
		}
	}
	return nil
}

// ruleIface is the interface a rule names, resolving roleWAN.
func (s *vppState) ruleIface(name string) *iface {
	if name == roleWAN {
		return s.primary()
	}
	return s.byName(name)
}

// topology is what decides which interfaces are WAN and where mappings go. When it changes
// (an interface is created, deleted or recreated with a new index, NAT44 outside or a default
// route moves), everything is applied again, static mappings included.
func (s *vppState) topology() string {
	var b strings.Builder
	for _, in := range s.Interfaces {
		fmt.Fprintf(&b, "%d=%s;", in.Index, in.Name)
	}
	fmt.Fprintf(&b, "|nat%v|v4%v|v6%v", s.NATOutside, s.Default4, s.Default6)
	return b.String()
}

func (s *vppState) byName(name string) *iface {
	for i := range s.Interfaces {
		if s.Interfaces[i].Name == name {
			return &s.Interfaces[i]
		}
	}
	return nil
}

func (s *vppState) byIndex(index uint32) *iface {
	for i := range s.Interfaces {
		if s.Interfaces[i].Index == index {
			return &s.Interfaces[i]
		}
	}
	return nil
}

// vppAPI is what the service does to VPP. Values share one connection (conn.go).
type vppAPI interface {
	// Read reads the state; addresses for every interface when all, else for wanted only.
	// Static mappings only when statics: NAT44's dump holds VPP's worker barrier while it
	// lists them all, thousands with large ranges.
	Read(all, statics bool, wanted func(name string, candidate bool) bool) (*vppState, error)
	// Topology reads the interfaces (mp-safe), the default routes (from vpp-router-sync's
	// file when it is current) and, when nat, NAT44 outside: no mapping dump.
	Topology(nat bool) (*vppState, error)
	Mapping(m mapping, add bool) error
	// DropSession deletes the NAT44-EI session translated to addr:port (outside).
	DropSession(addr netip.Addr, proto uint8, port uint16) error
	// ReplaceACL creates an ACL when index is noIndex, else replaces it in place.
	ReplaceACL(index uint32, tag string, rules []acl_types.ACLRule) (uint32, error)
	DeleteACL(index uint32) error
	SetACLList(sw uint32, list aclList) error
	// ClassifyTables reads every classify table with its sessions.
	ClassifyTables() (map[uint32]*classifyTable, error)
	// InputClassify gives an interface's IPv4 and IPv6 input ACL tables, noIndex for none.
	InputClassify(sw uint32) ([2]uint32, error)
	// AddClassifyTable adds a table matching from the IP header; a miss goes on to next.
	AddClassifyTable(mask []byte, next uint32) (uint32, error)
	// AddClassifySession adds a match that drops, marked lanOpaque.
	AddClassifySession(table uint32, match []byte) error
	DeleteClassifyTable(index uint32) error
	SetInputClassify(sw uint32, is6 bool, table uint32, add bool) error
	// UnicastFeatures lists an interface's ip4-unicast or ip6-unicast features in order.
	UnicastFeatures(name string, is6 bool) ([]string, error)
	// OutputFeatures lists an interface's ip4-output features in order.
	OutputFeatures(name string) ([]string, error)
	// SetFeature adds a feature to an interface's arc or takes it off.
	SetFeature(sw uint32, arc, name string, on bool) error
	Close()
}

type realVPP struct {
	conn *core.Connection
	ch   api.Channel
	// routes gives the default-route interfaces by name when another program has read them.
	routes func() (default4, default6 []string, ok bool)
	// mode is the NAT44 plugin VPP runs, found on first use: "ei", "ed" or "none".
	mode string
}

// natMode finds which NAT44 plugin's API VPP has; only the loaded plugin's messages are in
// its table.
func (v *realVPP) natMode() string {
	if v.mode != "" {
		return v.mode
	}
	switch {
	case v.ch.CheckCompatiblity((*nat44_ed.Nat44AddDelStaticMapping)(nil), (*nat44_ed.Nat44AddDelIdentityMapping)(nil),
		(*nat44_ed.Nat44StaticMappingDump)(nil), (*nat44_ed.Nat44StaticMappingDetails)(nil),
		(*nat44_ed.Nat44IdentityMappingDump)(nil), (*nat44_ed.Nat44IdentityMappingDetails)(nil),
		(*nat44_ed.Nat44EdOutputInterfaceGet)(nil), (*nat44_ed.Nat44EdOutputInterfaceGetReply)(nil), (*nat44_ed.Nat44EdOutputInterfaceDetails)(nil)) == nil:
		v.mode = "ed"
	case v.ch.CheckCompatiblity((*nat44_ei.Nat44EiAddDelStaticMapping)(nil), (*nat44_ei.Nat44EiAddDelIdentityMapping)(nil),
		(*nat44_ei.Nat44EiStaticMappingDump)(nil), (*nat44_ei.Nat44EiStaticMappingDetails)(nil),
		(*nat44_ei.Nat44EiIdentityMappingDump)(nil), (*nat44_ei.Nat44EiIdentityMappingDetails)(nil)) == nil:
		v.mode = "ei"
	default:
		v.mode = "none"
	}
	return v.mode
}

func dialVPP(socket string, routes func() ([]string, []string, bool)) (keptConn, error) {
	conn, err := govpp.Connect(socket)
	if err != nil {
		return nil, err
	}
	ch, err := conn.NewAPIChannel()
	if err != nil {
		conn.Disconnect()
		return nil, err
	}
	ch.SetReplyTimeout(5 * time.Second)
	return &realVPP{conn: conn, ch: ch, routes: routes}, nil
}

func (v *realVPP) Close() {
	v.ch.Close()
	v.conn.Disconnect()
}

func dumpAll[T any](ch api.Channel, request api.Message, details func() (*T, api.Message)) ([]*T, error) {
	req := ch.SendMultiRequest(request)
	var out []*T
	for {
		item, message := details()
		last, err := req.ReceiveReply(message)
		if err != nil {
			return nil, err
		}
		if last {
			return out, nil
		}
		out = append(out, item)
	}
}

func checkRetval(what string, retval int32, err error) error {
	if err != nil {
		return fmt.Errorf("%s: %w", what, err)
	}
	if retval != 0 {
		return fmt.Errorf("%s: VPP 返回错误 %d", what, retval)
	}
	return nil
}

func prefixOf(p ip_types.AddressWithPrefix) (netip.Prefix, bool) {
	var addr netip.Addr
	if p.Address.Af == ip_types.ADDRESS_IP6 {
		addr = netip.AddrFrom16(p.Address.Un.GetIP6())
	} else {
		addr = netip.AddrFrom4(p.Address.Un.GetIP4())
	}
	// The interface's own address with its length, not the network.
	prefix := netip.PrefixFrom(addr, int(p.Len))
	return prefix, prefix.IsValid()
}

// readTopology fills the interfaces, NAT44 outside when nat, and the default routes.
func (v *realVPP) readTopology(st *vppState, nat bool) error {
	ifaces, err := dumpAll(v.ch, &vppif.SwInterfaceDump{SwIfIndex: interface_types.InterfaceIndex(noIndex)}, func() (*vppif.SwInterfaceDetails, api.Message) {
		d := &vppif.SwInterfaceDetails{}
		return d, d
	})
	if err != nil {
		return fmt.Errorf("读取接口：%w", err)
	}
	for _, d := range ifaces {
		st.Interfaces = append(st.Interfaces, iface{Index: uint32(d.SwIfIndex), Name: strings.TrimRight(d.InterfaceName, "\x00")})
	}
	st.NAT = v.natMode() != "none"
	if st.NAT && nat {
		if st.NATOutside, err = v.natOutside(); err != nil {
			return err
		}
	}
	if v.routes != nil {
		if default4, default6, ok := v.routes(); ok {
			st.Default4, st.Default6 = st.indexes(default4), st.indexes(default6)
			return nil
		}
	}
	// ip_route_lookup is not mp-safe: each one stops the workers briefly.
	if st.Default4, err = v.defaultPaths(false); err != nil {
		return err
	}
	st.Default6, err = v.defaultPaths(true)
	return err
}

// indexes are the interfaces' indexes, in order, skipping names VPP does not have.
func (s *vppState) indexes(names []string) []uint32 {
	var out []uint32
	for _, name := range names {
		if in := s.byName(name); in != nil && !slices.Contains(out, in.Index) {
			out = append(out, in.Index)
		}
	}
	return out
}

// defaultPaths are the interfaces of table 0's default route, none when there is no route.
func (v *realVPP) defaultPaths(is6 bool) ([]uint32, error) {
	reply := &ip.IPRouteLookupReply{}
	if err := v.ch.SendRequest(&ip.IPRouteLookup{TableID: 0, Exact: 1, Prefix: anyPrefix(is6)}).ReceiveReply(reply); err != nil {
		// VPP answers a missing exact route with an error value: no default route.
		var vppErr api.VPPApiError
		if errors.As(err, &vppErr) {
			return nil, nil
		}
		return nil, fmt.Errorf("读取默认路由：%w", err)
	}
	var out []uint32
	for _, path := range reply.Route.Paths {
		if path.SwIfIndex != noIndex && !slices.Contains(out, path.SwIfIndex) {
			out = append(out, path.SwIfIndex)
		}
	}
	return out, nil
}

func (v *realVPP) Topology(nat bool) (*vppState, error) {
	st := &vppState{}
	if err := v.readTopology(st, nat); err != nil {
		return nil, err
	}
	return st, nil
}

func (v *realVPP) Read(all, statics bool, wanted func(string, bool) bool) (*vppState, error) {
	st := &vppState{Lists: map[uint32]aclList{}, Statics: statics}
	if err := v.readTopology(st, true); err != nil {
		return nil, err
	}
	var err error
	if st.NAT {
		if st.Mappings, err = v.mappings(statics); err != nil {
			return nil, err
		}
	}
	for i := range st.Interfaces {
		in := &st.Interfaces[i]
		// A candidate WAN: NAT44 outside or a default route's interface.
		candidate := slices.Contains(st.NATOutside, in.Index) || slices.Contains(st.Default4, in.Index) ||
			slices.Contains(st.Default6, in.Index)
		if !all && !wanted(in.Name, candidate) {
			continue
		}
		for _, is6 := range []bool{false, true} {
			addrs, err := dumpAll(v.ch, &ip.IPAddressDump{SwIfIndex: interface_types.InterfaceIndex(in.Index), IsIPv6: is6}, func() (*ip.IPAddressDetails, api.Message) {
				d := &ip.IPAddressDetails{}
				return d, d
			})
			if err != nil {
				return nil, fmt.Errorf("读取 %s 的地址：%w", in.Name, err)
			}
			for _, a := range addrs {
				if prefix, ok := prefixOf(a.Prefix); ok {
					in.Addrs = append(in.Addrs, prefix)
				}
			}
		}
	}

	st.ACL = v.ch.CheckCompatiblity((*acl.ACLAddReplace)(nil), (*acl.ACLDel)(nil), (*acl.ACLDump)(nil), (*acl.ACLDetails)(nil),
		(*acl.ACLInterfaceSetACLList)(nil), (*acl.ACLInterfaceListDump)(nil), (*acl.ACLInterfaceListDetails)(nil)) == nil
	if st.ACL {
		acls, err := dumpAll(v.ch, &acl.ACLDump{ACLIndex: noIndex}, func() (*acl.ACLDetails, api.Message) {
			d := &acl.ACLDetails{}
			return d, d
		})
		if err != nil {
			return nil, fmt.Errorf("读取 ACL：%w", err)
		}
		for _, d := range acls {
			st.ACLs = append(st.ACLs, aclEntry{Index: d.ACLIndex, Tag: strings.TrimRight(d.Tag, "\x00"), Rules: d.R})
		}
		lists, err := dumpAll(v.ch, &acl.ACLInterfaceListDump{SwIfIndex: interface_types.InterfaceIndex(noIndex)}, func() (*acl.ACLInterfaceListDetails, api.Message) {
			d := &acl.ACLInterfaceListDetails{}
			return d, d
		})
		if err != nil {
			return nil, fmt.Errorf("读取接口的 ACL：%w", err)
		}
		for _, d := range lists {
			n := min(int(d.NInput), len(d.Acls))
			if len(d.Acls) > 0 {
				st.Lists[uint32(d.SwIfIndex)] = aclList{Input: append([]uint32(nil), d.Acls[:n]...), Output: append([]uint32(nil), d.Acls[n:]...)}
			}
		}
	}
	return st, nil
}

// natOutside reads the output-feature interfaces. VPP 23.10 and later list them with a
// cursor get; older ones with a dump.
func (v *realVPP) natOutside() ([]uint32, error) {
	if v.natMode() == "ed" {
		return v.edOutside()
	}
	var out []uint32
	if v.ch.CheckCompatiblity((*nat44_ei.Nat44EiOutputInterfaceGet)(nil), (*nat44_ei.Nat44EiOutputInterfaceGetReply)(nil), (*nat44_ei.Nat44EiOutputInterfaceDetails)(nil)) == nil {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		stream, err := v.conn.NewStream(ctx)
		if err != nil {
			return nil, err
		}
		defer stream.Close()
		cursor := uint32(0)
		for round := 0; round < 64; round++ {
			if err := stream.SendMsg(&nat44_ei.Nat44EiOutputInterfaceGet{Cursor: cursor}); err != nil {
				return nil, fmt.Errorf("读取 NAT 出口：%w", err)
			}
			for {
				msg, err := stream.RecvMsg()
				if err != nil {
					return nil, fmt.Errorf("读取 NAT 出口：%w", err)
				}
				if d, ok := msg.(*nat44_ei.Nat44EiOutputInterfaceDetails); ok {
					out = append(out, uint32(d.SwIfIndex))
					continue
				}
				reply, ok := msg.(*nat44_ei.Nat44EiOutputInterfaceGetReply)
				if !ok {
					return nil, fmt.Errorf("读取 NAT 出口：意外的消息 %s", msg.GetMessageName())
				}
				// EAGAIN: the reply queue filled; continue from the cursor.
				if reply.Retval == -165 && reply.Cursor != noIndex {
					cursor = reply.Cursor
					break
				}
				return out, nil
			}
		}
		return out, nil
	}
	details, err := dumpAll(v.ch, &nat44_ei.Nat44EiInterfaceOutputFeatureDump{}, func() (*nat44_ei.Nat44EiInterfaceOutputFeatureDetails, api.Message) {
		d := &nat44_ei.Nat44EiInterfaceOutputFeatureDetails{}
		return d, d
	})
	if err != nil {
		return nil, fmt.Errorf("读取 NAT 出口：%w", err)
	}
	for _, d := range details {
		out = append(out, uint32(d.SwIfIndex))
	}
	return out, nil
}

// edOutside is natOutside for NAT44-ED, which has only the cursor get.
func (v *realVPP) edOutside() ([]uint32, error) {
	var out []uint32
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	stream, err := v.conn.NewStream(ctx)
	if err != nil {
		return nil, err
	}
	defer stream.Close()
	cursor := uint32(0)
	for round := 0; round < 64; round++ {
		if err := stream.SendMsg(&nat44_ed.Nat44EdOutputInterfaceGet{Cursor: cursor}); err != nil {
			return nil, fmt.Errorf("读取 NAT 出口：%w", err)
		}
		for {
			msg, err := stream.RecvMsg()
			if err != nil {
				return nil, fmt.Errorf("读取 NAT 出口：%w", err)
			}
			if d, ok := msg.(*nat44_ed.Nat44EdOutputInterfaceDetails); ok {
				out = append(out, uint32(d.SwIfIndex))
				continue
			}
			reply, ok := msg.(*nat44_ed.Nat44EdOutputInterfaceGetReply)
			if !ok {
				return nil, fmt.Errorf("读取 NAT 出口：意外的消息 %s", msg.GetMessageName())
			}
			if reply.Retval == -165 && reply.Cursor != noIndex {
				cursor = reply.Cursor
				break
			}
			return out, nil
		}
	}
	return out, nil
}

// edMappings is mappings for NAT44-ED, whose dumps have the same shape.
func (v *realVPP) edMappings(withStatics bool) ([]mapping, error) {
	var out []mapping
	if withStatics {
		statics, err := dumpAll(v.ch, &nat44_ed.Nat44StaticMappingDump{}, func() (*nat44_ed.Nat44StaticMappingDetails, api.Message) {
			d := &nat44_ed.Nat44StaticMappingDetails{}
			return d, d
		})
		if err != nil {
			return nil, fmt.Errorf("读取 NAT 静态映射：%w", err)
		}
		for _, d := range statics {
			m := mapping{Proto: d.Protocol, ExternalPort: d.ExternalPort, ExternalIf: uint32(d.ExternalSwIfIndex),
				LocalIP: netip.AddrFrom4(d.LocalIPAddress), LocalPort: d.LocalPort, Tag: strings.TrimRight(d.Tag, "\x00")}
			if m.ExternalIf == noIndex {
				m.ExternalIP = netip.AddrFrom4(d.ExternalIPAddress)
			}
			out = append(out, m)
		}
	}
	identities, err := dumpAll(v.ch, &nat44_ed.Nat44IdentityMappingDump{}, func() (*nat44_ed.Nat44IdentityMappingDetails, api.Message) {
		d := &nat44_ed.Nat44IdentityMappingDetails{}
		return d, d
	})
	if err != nil {
		return nil, fmt.Errorf("读取 NAT identity mapping：%w", err)
	}
	for _, d := range identities {
		m := mapping{Identity: true, Proto: d.Protocol, ExternalPort: d.Port, ExternalIf: uint32(d.SwIfIndex), Tag: strings.TrimRight(d.Tag, "\x00")}
		if m.ExternalIf == noIndex {
			m.ExternalIP = netip.AddrFrom4(d.IPAddress)
		}
		out = append(out, m)
	}
	return out, nil
}

func (v *realVPP) mappings(withStatics bool) ([]mapping, error) {
	if v.natMode() == "ed" {
		return v.edMappings(withStatics)
	}
	var out []mapping
	var statics []*nat44_ei.Nat44EiStaticMappingDetails
	var err error
	if withStatics {
		statics, err = dumpAll(v.ch, &nat44_ei.Nat44EiStaticMappingDump{}, func() (*nat44_ei.Nat44EiStaticMappingDetails, api.Message) {
			d := &nat44_ei.Nat44EiStaticMappingDetails{}
			return d, d
		})
	}
	if err != nil {
		return nil, fmt.Errorf("读取 NAT 静态映射：%w", err)
	}
	for _, d := range statics {
		m := mapping{Proto: d.Protocol, ExternalPort: d.ExternalPort, ExternalIf: uint32(d.ExternalSwIfIndex),
			LocalIP: netip.AddrFrom4(d.LocalIPAddress), LocalPort: d.LocalPort, VRF: d.VrfID, Tag: strings.TrimRight(d.Tag, "\x00")}
		if m.ExternalIf == noIndex {
			m.ExternalIP = netip.AddrFrom4(d.ExternalIPAddress)
		}
		out = append(out, m)
	}
	identities, err := dumpAll(v.ch, &nat44_ei.Nat44EiIdentityMappingDump{}, func() (*nat44_ei.Nat44EiIdentityMappingDetails, api.Message) {
		d := &nat44_ei.Nat44EiIdentityMappingDetails{}
		return d, d
	})
	if err != nil {
		return nil, fmt.Errorf("读取 NAT identity mapping：%w", err)
	}
	for _, d := range identities {
		m := mapping{Identity: true, Proto: d.Protocol, ExternalPort: d.Port, ExternalIf: uint32(d.SwIfIndex), Tag: strings.TrimRight(d.Tag, "\x00")}
		if m.ExternalIf == noIndex {
			m.ExternalIP = netip.AddrFrom4(d.IPAddress)
		}
		out = append(out, m)
	}
	return out, nil
}

func ip4(addr netip.Addr) ip_types.IP4Address {
	if !addr.Is4() {
		return ip_types.IP4Address{}
	}
	return addr.As4()
}

func (v *realVPP) Mapping(m mapping, add bool) error {
	if v.natMode() == "ed" {
		if m.Identity {
			reply := &nat44_ed.Nat44AddDelIdentityMappingReply{}
			err := v.ch.SendRequest(&nat44_ed.Nat44AddDelIdentityMapping{IsAdd: add, Protocol: m.Proto, Port: m.ExternalPort,
				SwIfIndex: interface_types.InterfaceIndex(m.ExternalIf), VrfID: noIndex, Tag: m.Tag}).ReceiveReply(reply)
			return checkRetval("NAT identity mapping", reply.Retval, err)
		}
		reply := &nat44_ed.Nat44AddDelStaticMappingReply{}
		err := v.ch.SendRequest(&nat44_ed.Nat44AddDelStaticMapping{IsAdd: add, LocalIPAddress: ip4(m.LocalIP), Protocol: m.Proto,
			LocalPort: m.LocalPort, ExternalPort: m.ExternalPort, ExternalSwIfIndex: interface_types.InterfaceIndex(m.ExternalIf),
			VrfID: noIndex, Tag: m.Tag}).ReceiveReply(reply)
		return checkRetval(fmt.Sprintf("NAT 静态映射 %s %d", protoName(m.Proto), m.ExternalPort), reply.Retval, err)
	}
	if m.Identity {
		reply := &nat44_ei.Nat44EiAddDelIdentityMappingReply{}
		err := v.ch.SendRequest(&nat44_ei.Nat44EiAddDelIdentityMapping{IsAdd: add, Protocol: m.Proto, Port: m.ExternalPort,
			SwIfIndex: interface_types.InterfaceIndex(m.ExternalIf), VrfID: noIndex, Tag: m.Tag}).ReceiveReply(reply)
		if add && reply.Retval == retvalNoSuchEntry {
			return &portBusyError{m.Proto, m.ExternalPort}
		}
		return checkRetval("NAT identity mapping", reply.Retval, err)
	}
	reply := &nat44_ei.Nat44EiAddDelStaticMappingReply{}
	vrf := m.VRF
	if add && vrf == 0 {
		vrf = noIndex // Preserve EI's configured default inside table for ordinary exits.
	}
	err := v.ch.SendRequest(&nat44_ei.Nat44EiAddDelStaticMapping{IsAdd: add, LocalIPAddress: ip4(m.LocalIP), Protocol: m.Proto,
		LocalPort: m.LocalPort, ExternalPort: m.ExternalPort, ExternalSwIfIndex: interface_types.InterfaceIndex(m.ExternalIf),
		VrfID: vrf, Tag: m.Tag}).ReceiveReply(reply)
	// GoVPP reports a non-zero retval as err too, so test the reply itself.
	if add && reply.Retval == retvalNoSuchEntry {
		return &portBusyError{m.Proto, m.ExternalPort}
	}
	return checkRetval(fmt.Sprintf("NAT 静态映射 %s %d", protoName(m.Proto), m.ExternalPort), reply.Retval, err)
}

// portBusyError is NAT44-EI refusing a static or identity mapping in nat44_ei_reserve_port:
// a dynamic session's translation holds the external port, on a WAN address that hands out
// ports from the whole range above 1024.
type portBusyError struct {
	proto uint8
	port  uint16
}

func (e *portBusyError) Error() string {
	return fmt.Sprintf("%s %d 正被动态 NAT 会话占用，等这些连接结束后再试，或改用其他端口", protoName(e.proto), e.port)
}

func (v *realVPP) DropSession(addr netip.Addr, proto uint8, port uint16) error {
	reply := &nat44_ei.Nat44EiDelSessionReply{}
	err := v.ch.SendRequest(&nat44_ei.Nat44EiDelSession{Address: ip4(addr), Protocol: proto, Port: port}).ReceiveReply(reply)
	return checkRetval("删除 NAT 会话", reply.Retval, err)
}

// retvalNoSuchEntry is VNET_API_ERROR_NO_SUCH_ENTRY.
const retvalNoSuchEntry = -6

func (v *realVPP) ReplaceACL(index uint32, tag string, rules []acl_types.ACLRule) (uint32, error) {
	reply := &acl.ACLAddReplaceReply{}
	err := v.ch.SendRequest(&acl.ACLAddReplace{ACLIndex: index, Tag: tag, Count: uint32(len(rules)), R: rules}).ReceiveReply(reply)
	return reply.ACLIndex, checkRetval("写入 ACL "+tag, reply.Retval, err)
}

func (v *realVPP) DeleteACL(index uint32) error {
	reply := &acl.ACLDelReply{}
	err := v.ch.SendRequest(&acl.ACLDel{ACLIndex: index}).ReceiveReply(reply)
	return checkRetval("删除 ACL", reply.Retval, err)
}

func (v *realVPP) SetACLList(sw uint32, list aclList) error {
	acls := append(append([]uint32(nil), list.Input...), list.Output...)
	if len(acls) > 255 || len(list.Input) > 255 {
		return errors.New("接口上的 ACL 太多")
	}
	reply := &acl.ACLInterfaceSetACLListReply{}
	err := v.ch.SendRequest(&acl.ACLInterfaceSetACLList{SwIfIndex: interface_types.InterfaceIndex(sw), Count: uint8(len(acls)),
		NInput: uint8(len(list.Input)), Acls: acls}).ReceiveReply(reply)
	return checkRetval("给接口挂 ACL", reply.Retval, err)
}

func (v *realVPP) ClassifyTables() (map[uint32]*classifyTable, error) {
	ids := &classify.ClassifyTableIdsReply{}
	if err := checkRetval("读取分类表", ids.Retval, v.ch.SendRequest(&classify.ClassifyTableIds{}).ReceiveReply(ids)); err != nil {
		return nil, err
	}
	out := map[uint32]*classifyTable{}
	for _, id := range ids.Ids {
		info := &classify.ClassifyTableInfoReply{}
		if err := checkRetval("读取分类表", info.Retval, v.ch.SendRequest(&classify.ClassifyTableInfo{TableID: id}).ReceiveReply(info)); err != nil {
			return nil, err
		}
		t := &classifyTable{Index: id, Next: info.NextTableIndex, Miss: info.MissNextIndex, Skip: info.SkipNVectors,
			Match: info.MatchNVectors, Buckets: info.Nbuckets, Mask: info.Mask}
		sessions, err := dumpAll(v.ch, &classify.ClassifySessionDump{TableID: id}, func() (*classify.ClassifySessionDetails, api.Message) {
			d := &classify.ClassifySessionDetails{}
			return d, d
		})
		if err != nil {
			return nil, fmt.Errorf("读取分类表 %d：%w", id, err)
		}
		for _, d := range sessions {
			t.Sessions = append(t.Sessions, classifySession{Hit: d.HitNextIndex, Opaque: d.OpaqueIndex, Match: d.Match})
		}
		out[id] = t
	}
	return out, nil
}

func (v *realVPP) InputClassify(sw uint32) ([2]uint32, error) {
	reply := &classify.ClassifyTableByInterfaceReply{}
	err := v.ch.SendRequest(&classify.ClassifyTableByInterface{SwIfIndex: interface_types.InterfaceIndex(sw)}).ReceiveReply(reply)
	return [2]uint32{reply.IP4TableID, reply.IP6TableID}, checkRetval("读取接口的分类表", reply.Retval, err)
}

func (v *realVPP) AddClassifyTable(mask []byte, next uint32) (uint32, error) {
	reply := &classify.ClassifyAddDelTableReply{}
	err := v.ch.SendRequest(&classify.ClassifyAddDelTable{IsAdd: true, TableIndex: noIndex, Nbuckets: lanBuckets,
		MemorySize: lanTableMemory, MatchNVectors: uint32(len(mask) / 16), NextTableIndex: next, MissNextIndex: noIndex,
		CurrentDataFlag: 1, MaskLen: uint32(len(mask)), Mask: mask}).ReceiveReply(reply)
	return reply.NewTableIndex, checkRetval("添加分类表", reply.Retval, err)
}

func (v *realVPP) AddClassifySession(table uint32, match []byte) error {
	reply := &classify.ClassifyAddDelSessionReply{}
	err := v.ch.SendRequest(&classify.ClassifyAddDelSession{IsAdd: true, TableIndex: table, HitNextIndex: lanDeny,
		OpaqueIndex: lanOpaque, MatchLen: uint32(len(match)), Match: match}).ReceiveReply(reply)
	return checkRetval("添加分类规则", reply.Retval, err)
}

func (v *realVPP) DeleteClassifyTable(index uint32) error {
	reply := &classify.ClassifyAddDelTableReply{}
	err := v.ch.SendRequest(&classify.ClassifyAddDelTable{TableIndex: index}).ReceiveReply(reply)
	return checkRetval("删除分类表", reply.Retval, err)
}

func (v *realVPP) SetInputClassify(sw uint32, is6 bool, table uint32, add bool) error {
	req := &classify.InputACLSetInterface{SwIfIndex: interface_types.InterfaceIndex(sw), IP4TableIndex: table,
		IP6TableIndex: noIndex, L2TableIndex: noIndex, IsAdd: add}
	if is6 {
		req.IP4TableIndex, req.IP6TableIndex = noIndex, table
	}
	reply := &classify.InputACLSetInterfaceReply{}
	return checkRetval("给接口挂分类表", reply.Retval, v.ch.SendRequest(req).ReceiveReply(reply))
}

func (v *realVPP) UnicastFeatures(name string, is6 bool) ([]string, error) {
	out, err := v.CLI("show interface features " + name)
	if err != nil {
		return nil, err
	}
	return unicastFeatures(out, is6), nil
}

func unicastFeatures(out string, is6 bool) []string {
	if is6 {
		return arcFeatures(out, "ip6-unicast")
	}
	return arcFeatures(out, "ip4-unicast")
}

// arcFeatures reads one arc of `show interface features`: its header line, then one
// indented feature per line until a blank line.
func arcFeatures(out, arc string) []string {
	var features []string
	in := false
	for _, line := range strings.Split(strings.ReplaceAll(out, "\r", ""), "\n") {
		trimmed := strings.TrimSpace(line)
		switch {
		case trimmed == arc+":":
			in = true
		case in && trimmed == "":
			return features
		case in:
			features = append(features, trimmed)
		}
	}
	return features
}
