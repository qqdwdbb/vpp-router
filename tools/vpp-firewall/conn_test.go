package main

import (
	"errors"
	"testing"
)

type fakeConn struct {
	keptConn
	pingErr error
	closed  int
}

func (c *fakeConn) Ping() error { return c.pingErr }
func (c *fakeConn) Close()      { c.closed++ }

func TestConnectionIsKeptUntilVPPRestartsOrStopsAnswering(t *testing.T) {
	run, stampErr := fileStamp{Ino: 1}, error(nil)
	var conns []*fakeConn
	var connectErr error
	k := &connKeeper{stamp: func(string) (fileStamp, error) { return run, stampErr },
		connect: func() (keptConn, error) {
			if connectErr != nil {
				return nil, connectErr
			}
			conns = append(conns, &fakeConn{})
			return conns[len(conns)-1], nil
		}}
	use := func(want int) {
		t.Helper()
		v, err := k.dial()
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := v.(exitsVPP); !ok {
			t.Fatal("the exits need exitsVPP")
		}
		v.Close()
		if len(conns) != want || conns[want-1].closed != 0 {
			t.Fatalf("%d connections, want %d; the last closed %d times", len(conns), want, conns[len(conns)-1].closed)
		}
		for _, old := range conns[:want-1] {
			if old.closed != 1 {
				t.Fatalf("an old connection was closed %d times", old.closed)
			}
		}
	}
	use(1)
	use(1)
	run = fileStamp{Ino: 2} // VPP restarted
	use(2)
	conns[1].pingErr = errors.New("broken pipe")
	use(3)
	use(3)
	// VPP is down: an error, the old connection closed once, and a new one when it is back.
	stampErr = errors.New("no such file")
	for range 2 {
		if _, err := k.dial(); err == nil {
			t.Fatal("no error without a socket")
		}
	}
	stampErr, connectErr = nil, errors.New("refused")
	if _, err := k.dial(); err == nil {
		t.Fatal("no error while VPP refuses")
	}
	connectErr = nil
	use(4)
}
