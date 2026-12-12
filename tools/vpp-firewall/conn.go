package main

import (
	"sync"

	"go.fd.io/govpp/binapi/memclnt"
)

// keptConn is a connection to VPP that can tell whether it still works.
type keptConn interface {
	vppAPI
	exitsVPP
	Ping() error
}

// Ping makes a round trip to VPP. control_ping is mp-safe: it does not stop the workers.
func (v *realVPP) Ping() error {
	return v.ch.SendRequest(&memclnt.ControlPing{}).ReceiveReply(&memclnt.ControlPingReply{})
}

// connKeeper keeps one connection to VPP open. On every new connection VPP sends its whole
// message table with the workers held at a barrier, 0.5-2 ms on RK3588 and RK3568, and the
// two-second check used to make two of them each time.
type connKeeper struct {
	socket  string
	stamp   func(string) (fileStamp, error)
	connect func() (keptConn, error)

	mu   sync.Mutex
	conn keptConn
	run  fileStamp
}

// borrowed is the kept connection as its users see it: closing it leaves it open.
type borrowed struct{ keptConn }

func (borrowed) Close() {}

// dial returns the kept connection, or a new one when VPP restarted or it no longer answers.
// The service uses one at a time, under its lock.
func (k *connKeeper) dial() (vppAPI, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	run, err := k.stamp(k.socket)
	if k.conn != nil {
		if err == nil && run == k.run && k.conn.Ping() == nil {
			return borrowed{k.conn}, nil
		}
		k.conn.Close()
		k.conn = nil
	}
	if err != nil {
		return nil, err
	}
	conn, err := k.connect()
	if err != nil {
		return nil, err
	}
	k.conn, k.run = conn, run
	return borrowed{conn}, nil
}
