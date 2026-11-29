package main

import (
	"fmt"
	"net/netip"
	"strings"

	"go.fd.io/govpp/api"
	"go.fd.io/govpp/binapi/fib_types"
	vppif "go.fd.io/govpp/binapi/interface"
	"go.fd.io/govpp/binapi/interface_types"
	"go.fd.io/govpp/binapi/ip"
	"go.fd.io/govpp/binapi/nat44_ei"
	"go.fd.io/govpp/binapi/vlib"
)

// poolAddr is a NAT44-EI pool address and the table it is bound to (noIndex: none).
type poolAddr struct {
	Addr netip.Addr
	VRF  uint32
}

// natMap is a NAT44-EI static or identity mapping as VPP dumps it, with everything needed to
// add it again as it was. One written with an interface shows twice: the request on the
// interface (ExternalIf set) and, once resolved, the mapping on its address (ExternalIf noIndex).
type natMap struct {
	Identity     bool
	Flags        nat44_ei.Nat44EiConfigFlags
	Proto        uint8
	LocalIP      netip.Addr
	LocalPort    uint16
	ExternalIP   netip.Addr
	ExternalPort uint16
	ExternalIf   uint32
	VRF          uint32
	Tag          string
}

// exitsVPP is what the exits reconciler does to VPP (exits.go), all through the binary API but
// nat-ei-context's context and patch 0008's pool receive, which only have CLI commands.
type exitsVPP interface {
	NATMode() string // ei, ed or none
	Workers() (int, error)
	CLI(command string) (string, error)
	IPv4(sw uint32) ([]netip.Addr, error)
	Registered() ([]uint32, error)
	Pool() ([]poolAddr, error)
	Tables() ([]uint32, error)
	NATMaps() ([]natMap, error)
	Register(sw uint32, add bool) error
	SetPool(addr netip.Addr, vrf uint32, add bool) error
	SetTable(id uint32, add bool) error
	CreateLoopback(instance uint32) (uint32, error)
	DeleteLoopback(sw uint32) error
	BindTable(sw, table uint32) error
	SetUp(sw uint32) error
	LookupDefault(table uint32, add bool) error
	SetNATMap(m natMap, add bool) error
	DropSession(addr netip.Addr, proto uint8, port uint16) error
}

func (v *realVPP) NATMode() string { return v.natMode() }

func (v *realVPP) Workers() (int, error) {
	reply := &vlib.ShowThreadsReply{}
	if err := checkRetval("读取线程", reply.Retval, v.ch.SendRequest(&vlib.ShowThreads{}).ReceiveReply(reply)); err != nil {
		return 0, err
	}
	n := 0
	for _, t := range reply.ThreadData {
		if strings.TrimRight(t.Type, "\x00") == "workers" {
			n++
		}
	}
	return n, nil
}

// CLI runs a CLI command and returns its output; the CLI reports its errors as output.
func (v *realVPP) CLI(command string) (string, error) {
	reply := &vlib.CliInbandReply{}
	err := v.ch.SendRequest(&vlib.CliInband{Cmd: command}).ReceiveReply(reply)
	return reply.Reply, checkRetval(command, reply.Retval, err)
}

func (v *realVPP) IPv4(sw uint32) ([]netip.Addr, error) {
	addrs, err := dumpAll(v.ch, &ip.IPAddressDump{SwIfIndex: interface_types.InterfaceIndex(sw)}, func() (*ip.IPAddressDetails, api.Message) {
		d := &ip.IPAddressDetails{}
		return d, d
	})
	if err != nil {
		return nil, fmt.Errorf("读取接口地址：%w", err)
	}
	var out []netip.Addr
	for _, a := range addrs {
		if p, ok := prefixOf(a.Prefix); ok && p.Addr().Is4() {
			out = append(out, p.Addr())
		}
	}
	return out, nil
}

func (v *realVPP) Registered() ([]uint32, error) {
	ds, err := dumpAll(v.ch, &nat44_ei.Nat44EiInterfaceAddrDump{}, func() (*nat44_ei.Nat44EiInterfaceAddrDetails, api.Message) {
		d := &nat44_ei.Nat44EiInterfaceAddrDetails{}
		return d, d
	})
	if err != nil {
		return nil, fmt.Errorf("读取 NAT 接口地址：%w", err)
	}
	var out []uint32
	for _, d := range ds {
		out = append(out, uint32(d.SwIfIndex))
	}
	return out, nil
}

func (v *realVPP) Pool() ([]poolAddr, error) {
	ds, err := dumpAll(v.ch, &nat44_ei.Nat44EiAddressDump{}, func() (*nat44_ei.Nat44EiAddressDetails, api.Message) {
		d := &nat44_ei.Nat44EiAddressDetails{}
		return d, d
	})
	if err != nil {
		return nil, fmt.Errorf("读取 NAT 地址池：%w", err)
	}
	var out []poolAddr
	for _, d := range ds {
		out = append(out, poolAddr{Addr: netip.AddrFrom4(d.IPAddress), VRF: d.VrfID})
	}
	return out, nil
}

func (v *realVPP) Tables() ([]uint32, error) {
	ds, err := dumpAll(v.ch, &ip.IPTableDump{}, func() (*ip.IPTableDetails, api.Message) {
		d := &ip.IPTableDetails{}
		return d, d
	})
	if err != nil {
		return nil, fmt.Errorf("读取路由表：%w", err)
	}
	var out []uint32
	for _, d := range ds {
		if !d.Table.IsIP6 {
			out = append(out, d.Table.TableID)
		}
	}
	return out, nil
}

func (v *realVPP) NATMaps() ([]natMap, error) {
	statics, err := dumpAll(v.ch, &nat44_ei.Nat44EiStaticMappingDump{}, func() (*nat44_ei.Nat44EiStaticMappingDetails, api.Message) {
		d := &nat44_ei.Nat44EiStaticMappingDetails{}
		return d, d
	})
	if err != nil {
		return nil, fmt.Errorf("读取 NAT 静态映射：%w", err)
	}
	var out []natMap
	for _, d := range statics {
		m := natMap{Flags: d.Flags, Proto: d.Protocol, LocalIP: netip.AddrFrom4(d.LocalIPAddress), LocalPort: d.LocalPort,
			ExternalPort: d.ExternalPort, ExternalIf: uint32(d.ExternalSwIfIndex), VRF: d.VrfID, Tag: strings.TrimRight(d.Tag, "\x00")}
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
		m := natMap{Identity: true, Flags: d.Flags, Proto: d.Protocol, ExternalPort: d.Port, ExternalIf: uint32(d.SwIfIndex),
			VRF: d.VrfID, Tag: strings.TrimRight(d.Tag, "\x00")}
		if m.ExternalIf == noIndex {
			m.ExternalIP = netip.AddrFrom4(d.IPAddress)
		}
		out = append(out, m)
	}
	return out, nil
}

func (v *realVPP) Register(sw uint32, add bool) error {
	reply := &nat44_ei.Nat44EiAddDelInterfaceAddrReply{}
	err := v.ch.SendRequest(&nat44_ei.Nat44EiAddDelInterfaceAddr{IsAdd: add, SwIfIndex: interface_types.InterfaceIndex(sw)}).ReceiveReply(reply)
	return checkRetval("NAT 接口地址", reply.Retval, err)
}

func (v *realVPP) SetPool(addr netip.Addr, vrf uint32, add bool) error {
	reply := &nat44_ei.Nat44EiAddDelAddressRangeReply{}
	err := v.ch.SendRequest(&nat44_ei.Nat44EiAddDelAddressRange{FirstIPAddress: ip4(addr), LastIPAddress: ip4(addr), VrfID: vrf, IsAdd: add}).ReceiveReply(reply)
	return checkRetval(fmt.Sprintf("NAT 地址池 %s 表 %d", addr, vrf), reply.Retval, err)
}

func (v *realVPP) SetTable(id uint32, add bool) error {
	reply := &ip.IPTableAddDelReply{}
	err := v.ch.SendRequest(&ip.IPTableAddDel{IsAdd: add, Table: ip.IPTable{TableID: id}}).ReceiveReply(reply)
	return checkRetval(fmt.Sprintf("路由表 %d", id), reply.Retval, err)
}

func (v *realVPP) CreateLoopback(instance uint32) (uint32, error) {
	reply := &vppif.CreateLoopbackInstanceReply{}
	err := v.ch.SendRequest(&vppif.CreateLoopbackInstance{IsSpecified: true, UserInstance: instance}).ReceiveReply(reply)
	return uint32(reply.SwIfIndex), checkRetval(fmt.Sprintf("loop%d", instance), reply.Retval, err)
}

func (v *realVPP) DeleteLoopback(sw uint32) error {
	reply := &vppif.DeleteLoopbackReply{}
	err := v.ch.SendRequest(&vppif.DeleteLoopback{SwIfIndex: interface_types.InterfaceIndex(sw)}).ReceiveReply(reply)
	return checkRetval("删除 loopback", reply.Retval, err)
}

func (v *realVPP) BindTable(sw, table uint32) error {
	reply := &vppif.SwInterfaceSetTableReply{}
	err := v.ch.SendRequest(&vppif.SwInterfaceSetTable{SwIfIndex: interface_types.InterfaceIndex(sw), VrfID: table}).ReceiveReply(reply)
	return checkRetval("接口路由表", reply.Retval, err)
}

func (v *realVPP) SetUp(sw uint32) error {
	reply := &vppif.SwInterfaceSetFlagsReply{}
	err := v.ch.SendRequest(&vppif.SwInterfaceSetFlags{SwIfIndex: interface_types.InterfaceIndex(sw), Flags: interface_types.IF_STATUS_API_FLAG_ADMIN_UP}).ReceiveReply(reply)
	return checkRetval("接口 up", reply.Retval, err)
}

// LookupDefault is "ip route add 0.0.0.0/0 table N via ip4-lookup-in-table 0": a path with no
// interface and no next hop looks the destination up again in its table.
func (v *realVPP) LookupDefault(table uint32, add bool) error {
	reply := &ip.IPRouteAddDelReply{}
	err := v.ch.SendRequest(&ip.IPRouteAddDel{IsAdd: add, Route: ip.IPRoute{TableID: table, Prefix: anyPrefix(false), NPaths: 1,
		Paths: []fib_types.FibPath{{SwIfIndex: noIndex, TableID: 0, Weight: 1, Type: fib_types.FIB_API_PATH_TYPE_NORMAL,
			Proto: fib_types.FIB_API_PATH_NH_PROTO_IP4}}}}).ReceiveReply(reply)
	return checkRetval(fmt.Sprintf("表 %d 的默认路由", table), reply.Retval, err)
}

func (v *realVPP) SetNATMap(m natMap, add bool) error {
	if m.Identity {
		reply := &nat44_ei.Nat44EiAddDelIdentityMappingReply{}
		err := v.ch.SendRequest(&nat44_ei.Nat44EiAddDelIdentityMapping{IsAdd: add, Flags: m.Flags, IPAddress: ip4(m.ExternalIP),
			Protocol: m.Proto, Port: m.ExternalPort, SwIfIndex: interface_types.InterfaceIndex(m.ExternalIf), VrfID: m.VRF, Tag: m.Tag}).ReceiveReply(reply)
		return checkRetval(fmt.Sprintf("NAT identity mapping %s %d", protoName(m.Proto), m.ExternalPort), reply.Retval, err)
	}
	reply := &nat44_ei.Nat44EiAddDelStaticMappingReply{}
	err := v.ch.SendRequest(&nat44_ei.Nat44EiAddDelStaticMapping{IsAdd: add, Flags: m.Flags, LocalIPAddress: ip4(m.LocalIP),
		ExternalIPAddress: ip4(m.ExternalIP), Protocol: m.Proto, LocalPort: m.LocalPort, ExternalPort: m.ExternalPort,
		ExternalSwIfIndex: interface_types.InterfaceIndex(m.ExternalIf), VrfID: m.VRF, Tag: m.Tag}).ReceiveReply(reply)
	return checkRetval(fmt.Sprintf("NAT 静态映射 %s %d", protoName(m.Proto), m.ExternalPort), reply.Retval, err)
}

func (v *realVPP) DropSession(addr netip.Addr, proto uint8, port uint16) error {
	reply := &nat44_ei.Nat44EiDelSessionReply{}
	err := v.ch.SendRequest(&nat44_ei.Nat44EiDelSession{Address: ip4(addr), Protocol: proto, Port: port}).ReceiveReply(reply)
	return checkRetval("删除 NAT 会话", reply.Retval, err)
}
