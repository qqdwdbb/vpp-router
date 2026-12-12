package main

import (
	"errors"
	"testing"

	"go.fd.io/govpp/api"
)

type fakeConn struct {
	pingErr, cliErr error
	commands        []string
	closed          int
}

func (c *fakeConn) ping() error { return c.pingErr }
func (c *fakeConn) close()      { c.closed++ }
func (c *fakeConn) cli(command string) (string, error) {
	c.commands = append(c.commands, command)
	return "", c.cliErr
}

func TestConnectionIsKeptAndCommandsAreNotRepeated(t *testing.T) {
	run, stampErr := fileStamp{Ino: 1}, error(nil)
	var conns []*fakeConn
	k := &connKeeper{stamp: func(string) (fileStamp, error) { return run, stampErr },
		connect: func(string) (vppConn, error) { conns = append(conns, &fakeConn{}); return conns[len(conns)-1], nil }}
	total := func() (n int) {
		for _, c := range conns {
			n += len(c.commands)
		}
		return n
	}
	sent := 0
	use := func(want int, fails bool) {
		t.Helper()
		sent++
		if _, err := k.cli("x"); (err != nil) != fails {
			t.Fatalf("error %v, want one: %v", err, fails)
		}
		if len(conns) != want || total() != sent {
			t.Fatalf("%d connections, want %d; command sent %d times, want %d", len(conns), want, total(), sent)
		}
	}
	use(1, false)
	use(1, false)
	conns[0].cliErr = api.VPPApiError(-1) // VPP refuses the command: the connection is fine
	use(1, true)
	conns[0].cliErr = nil
	use(1, false)
	run = fileStamp{Ino: 2} // VPP restarted
	use(2, false)
	conns[1].pingErr = errors.New("broken pipe")
	use(3, false)
	conns[2].cliErr = errors.New("no reply within the timeout period")
	use(3, true)
	use(4, false)
	stampErr = errors.New("no such file")
	for range 2 {
		if _, err := k.cli("x"); err == nil {
			t.Fatal("no error without a socket")
		}
	}
	for i, c := range conns {
		if c.closed != 1 {
			t.Fatalf("connection %d closed %d times", i, c.closed)
		}
	}
}
