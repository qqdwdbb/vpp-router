package main

import (
	"fmt"
	"net/netip"
	"time"

	"go.fd.io/govpp/api"
	"go.fd.io/govpp/binapi/nat44_ei"
	"go.fd.io/govpp/binapi/nat_types"
	codec "go.fd.io/govpp/codec"
)

// Paged session reads: patches/vpp/0061 adds nat44_ei_session_page_get and
// nat44_ed_session_page_get. One reply carries up to max_sessions sessions in
// session pool order and says where the next page starts, so every session can
// be read while each call holds the workers only briefly. Stock govpp has no
// bindings for them; they are written out here.

const (
	natPageSize = 1024                 // sessions per call, the most VPP sends
	natPageGap  = 2 * time.Millisecond // lets the workers catch up between calls
	natPageMax  = 100000               // sessions per reading
	natPageDone = ^uint32(0)
)

type natPageGet struct {
	ThreadIndex uint32
	Cursor      uint32
	MaxSessions uint32
}

func (*natPageGet) GetCrcString() string            { return "93345204" }
func (*natPageGet) GetMessageType() api.MessageType { return api.RequestMessage }
func (*natPageGet) Size() int                       { return 12 }
func (m *natPageGet) Marshal(b []byte) ([]byte, error) {
	if b == nil {
		b = make([]byte, m.Size())
	}
	buf := codec.NewBuffer(b)
	buf.EncodeUint32(m.ThreadIndex)
	buf.EncodeUint32(m.Cursor)
	buf.EncodeUint32(m.MaxSessions)
	return buf.Bytes(), nil
}
func (m *natPageGet) Unmarshal(b []byte) error {
	buf := codec.NewBuffer(b)
	m.ThreadIndex = buf.DecodeUint32()
	m.Cursor = buf.DecodeUint32()
	m.MaxSessions = buf.DecodeUint32()
	return nil
}

// One Go type per message name: govpp keys its tables by type.
type natEIPageGet struct{ natPageGet }
type natEDPageGet struct{ natPageGet }

func newEIPageGet() *natEIPageGet            { return &natEIPageGet{} }
func newEDPageGet() *natEDPageGet            { return &natEDPageGet{} }
func (*natEIPageGet) GetMessageName() string { return "nat44_ei_session_page_get" }
func (*natEDPageGet) GetMessageName() string { return "nat44_ed_session_page_get" }
func (m *natEIPageGet) Reset()               { *m = natEIPageGet{} }
func (m *natEDPageGet) Reset()               { *m = natEDPageGet{} }

// natPageEntry is one session of a page: the typedefs nat44_ei_session_page_entry
// and nat44_ed_session_page_entry have the same layout.
type natPageEntry struct {
	InsideIP, OutsideIP, ExtHostIP       [4]byte
	InsidePort, OutsidePort, ExtHostPort uint16
	Protocol                             uint16
	Flags                                uint8
	TimeSinceLastHeard, TotalBytes       uint64
	TotalPkts                            uint32
}

// The page entries mark a static session with this bit in either mode.
var _ = [1]struct{}{}[uint8(nat44_ei.NAT44_EI_STATIC_MAPPING)^uint8(nat_types.NAT_IS_STATIC)]

const natPageEntrySize = 41

type natPageGetReply struct {
	Retval      int32
	ThreadIndex uint32
	Cursor      uint32
	Sessions    []natPageEntry
}

func (*natPageGetReply) GetMessageType() api.MessageType { return api.ReplyMessage }
func (m *natPageGetReply) Size() int                     { return 16 + natPageEntrySize*len(m.Sessions) }
func (m *natPageGetReply) Marshal(b []byte) ([]byte, error) {
	if b == nil {
		b = make([]byte, m.Size())
	}
	buf := codec.NewBuffer(b)
	buf.EncodeInt32(m.Retval)
	buf.EncodeUint32(m.ThreadIndex)
	buf.EncodeUint32(m.Cursor)
	buf.EncodeUint32(uint32(len(m.Sessions)))
	for _, e := range m.Sessions {
		buf.EncodeBytes(e.InsideIP[:], 4)
		buf.EncodeUint16(e.InsidePort)
		buf.EncodeBytes(e.OutsideIP[:], 4)
		buf.EncodeUint16(e.OutsidePort)
		buf.EncodeBytes(e.ExtHostIP[:], 4)
		buf.EncodeUint16(e.ExtHostPort)
		buf.EncodeUint16(e.Protocol)
		buf.EncodeUint8(e.Flags)
		buf.EncodeUint64(e.TimeSinceLastHeard)
		buf.EncodeUint64(e.TotalBytes)
		buf.EncodeUint32(e.TotalPkts)
	}
	return buf.Bytes(), nil
}
func (m *natPageGetReply) Unmarshal(b []byte) error {
	if len(b) < 16 {
		return fmt.Errorf("session page reply of %d bytes", len(b))
	}
	buf := codec.NewBuffer(b)
	m.Retval = buf.DecodeInt32()
	m.ThreadIndex = buf.DecodeUint32()
	m.Cursor = buf.DecodeUint32()
	n := buf.DecodeUint32()
	if int64(n)*natPageEntrySize > int64(len(b)-16) {
		return fmt.Errorf("session page reply of %d bytes for %d sessions", len(b), n)
	}
	m.Sessions = make([]natPageEntry, n)
	for i := range m.Sessions {
		e := &m.Sessions[i]
		copy(e.InsideIP[:], buf.DecodeBytes(4))
		e.InsidePort = buf.DecodeUint16()
		copy(e.OutsideIP[:], buf.DecodeBytes(4))
		e.OutsidePort = buf.DecodeUint16()
		copy(e.ExtHostIP[:], buf.DecodeBytes(4))
		e.ExtHostPort = buf.DecodeUint16()
		e.Protocol = buf.DecodeUint16()
		e.Flags = buf.DecodeUint8()
		e.TimeSinceLastHeard = buf.DecodeUint64()
		e.TotalBytes = buf.DecodeUint64()
		e.TotalPkts = buf.DecodeUint32()
	}
	return nil
}

type natEIPageGetReply struct{ natPageGetReply }
type natEDPageGetReply struct{ natPageGetReply }

func (*natEIPageGetReply) GetMessageName() string { return "nat44_ei_session_page_get_reply" }
func (*natEDPageGetReply) GetMessageName() string { return "nat44_ed_session_page_get_reply" }
func (*natEIPageGetReply) GetCrcString() string   { return "996e4420" }
func (*natEDPageGetReply) GetCrcString() string   { return "2b5037fd" }
func (m *natEIPageGetReply) Reset()               { *m = natEIPageGetReply{} }
func (m *natEDPageGetReply) Reset()               { *m = natEDPageGetReply{} }

func init() {
	for _, m := range []api.Message{newEIPageGet(), &natEIPageGetReply{}, newEDPageGet(), &natEDPageGetReply{}} {
		api.RegisterMessage(m, m.GetMessageName()+"_"+m.GetCrcString())
	}
}

func (v *vppNAT) paged() bool { return v.page }

// pagedSupported tells whether this VPP has the paged reads for its NAT mode.
func (v *vppNAT) pagedSupported() bool {
	if v.ed {
		return v.ch.CheckCompatiblity(newEDPageGet(), &natEDPageGetReply{}) == nil
	}
	return v.ch.CheckCompatiblity(newEIPageGet(), &natEIPageGetReply{}) == nil
}

// session turns a page entry into a session. ED's flags are nat_config_flags,
// EI's nat44_ei_config_flags; both mark a static session with the same bit.
func (e *natPageEntry) session() natSession {
	static := e.Flags&uint8(nat44_ei.NAT44_EI_STATIC_MAPPING) != 0
	inside, outside := netip.AddrFrom4(e.InsideIP), netip.AddrFrom4(e.OutsideIP)
	return natSession{
		Protocol: e.Protocol,
		Inside:   fmt.Sprintf("%s:%d", inside, e.InsidePort),
		Outside:  fmt.Sprintf("%s:%d", outside, e.OutsidePort),
		External: externalAddress(e.Protocol, netip.AddrFrom4(e.ExtHostIP).String(), e.ExtHostPort),
		Static:   static,
		Idle:     float64(e.TimeSinceLastHeard),
		Bytes:    e.TotalBytes,
		Packets:  uint64(e.TotalPkts),
	}
}

// allSessions reads every session a page at a time, up to limit. It returns
// whether it reached the end. VPP leaves out ED sessions that have timed out.
func (v *vppNAT) allSessions(limit int) ([]natSession, bool, error) {
	var sessions []natSession
	thread, cursor := uint32(0), uint32(0)
	for {
		if len(sessions) >= limit {
			return sessions, false, nil
		}
		size := uint32(min(natPageSize, limit-len(sessions)))
		var reply *natPageGetReply
		if v.ed {
			r, out := newEDPageGet(), &natEDPageGetReply{}
			r.ThreadIndex, r.Cursor, r.MaxSessions = thread, cursor, size
			if err := v.ch.SendRequest(r).ReceiveReply(out); err != nil {
				return nil, false, err
			}
			reply = &out.natPageGetReply
		} else {
			r, out := newEIPageGet(), &natEIPageGetReply{}
			r.ThreadIndex, r.Cursor, r.MaxSessions = thread, cursor, size
			if err := v.ch.SendRequest(r).ReceiveReply(out); err != nil {
				return nil, false, err
			}
			reply = &out.natPageGetReply
		}
		if reply.Retval != 0 {
			return nil, false, fmt.Errorf("session page: VPP error %d", reply.Retval)
		}
		for i := range reply.Sessions {
			sessions = append(sessions, reply.Sessions[i].session())
		}
		if reply.ThreadIndex == natPageDone {
			return sessions, true, nil
		}
		thread, cursor = reply.ThreadIndex, reply.Cursor
		time.Sleep(natPageGap)
	}
}
