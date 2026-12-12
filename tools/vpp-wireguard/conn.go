package main

import (
	"errors"
	"fmt"
	"sync"
	"time"

	"go.fd.io/govpp"
	"go.fd.io/govpp/api"
	"go.fd.io/govpp/binapi/memclnt"
	"go.fd.io/govpp/binapi/vlib"
	"go.fd.io/govpp/core"
)

// vppConn is one connection to VPP's binary API.
type vppConn interface {
	cli(command string) (string, error)
	ping() error
	close()
}

// connKeeper keeps one connection to VPP open and runs one command at a time on it. On every
// new connection VPP sends its whole message table with the workers held at a barrier, and
// following the source interface reads VPP every two seconds.
type connKeeper struct {
	socket  string
	stamp   func(string) (fileStamp, error)
	connect func(socket string) (vppConn, error)

	mu   sync.Mutex
	conn vppConn
	run  fileStamp
}

// cli runs one command, connecting first when VPP restarted or the connection no longer
// answers. A command that fails is not sent again: VPP may have carried it out.
func (k *connKeeper) cli(command string) (string, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	run, err := k.stamp(k.socket)
	if k.conn != nil && (err != nil || run != k.run || k.conn.ping() != nil) {
		k.drop()
	}
	if err != nil {
		return "", err
	}
	if k.conn == nil {
		conn, err := k.connect(k.socket)
		if err != nil {
			return "", err
		}
		k.conn, k.run = conn, run
	}
	out, err := k.conn.cli(command)
	var refused api.VPPApiError
	if err != nil && !errors.As(err, &refused) {
		k.drop() // no answer, so the connection's state is unknown
	}
	return out, err
}

func (k *connKeeper) drop() {
	k.conn.close()
	k.conn = nil
}

type realConn struct {
	conn *core.Connection
	ch   api.Channel
}

func connectVPP(socket string) (vppConn, error) {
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
	return &realConn{conn: conn, ch: ch}, nil
}

func (c *realConn) cli(command string) (string, error) {
	reply := &vlib.CliInbandReply{}
	if err := c.ch.SendRequest(&vlib.CliInband{Cmd: command}).ReceiveReply(reply); err != nil {
		return "", err
	}
	if reply.Retval != 0 {
		return "", fmt.Errorf("VPP CLI rejected command (code %d): %w", reply.Retval, api.VPPApiError(reply.Retval))
	}
	return reply.Reply, nil
}

// ping makes a round trip to VPP. control_ping is mp-safe: it does not stop the workers.
func (c *realConn) ping() error {
	return c.ch.SendRequest(&memclnt.ControlPing{}).ReceiveReply(&memclnt.ControlPingReply{})
}

func (c *realConn) close() {
	c.ch.Close()
	c.conn.Disconnect()
}
