package gate

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type passResolver struct{ reconciles atomic.Int32 }

func (*passResolver) DNSUpstreamRoute(Question) (*Upstream, uint32) { return nil, 0 }
func (*passResolver) AnswerTTL(Question) *uint32                    { return nil }
func (*passResolver) SuppressAAAA(Question) bool                    { return false }
func (p *passResolver) Reconcile(context.Context, []Record, *Question, bool) error {
	p.reconciles.Add(1)
	return nil
}

func fastUDPRetry(t *testing.T) {
	lo, hi, max := udpRTOMin, udpRTOMax, udpRetryMax
	udpRTOMin, udpRTOMax, udpRetryMax = 5*time.Millisecond, 50*time.Millisecond, 100*time.Millisecond
	t.Cleanup(func() { udpRTOMin, udpRTOMax, udpRetryMax = lo, hi, max })
}

// lossyUpstream answers over UDP with reply(query, n), n counting datagrams
// received from 1; a nil reply drops the datagram.
func lossyUpstream(t *testing.T, reply func(query []byte, n int) [][]byte) (Upstream, *atomic.Int32) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	var count atomic.Int32
	go func() {
		buf := make([]byte, 4096)
		for {
			n, peer, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			for _, out := range reply(append([]byte{}, buf[:n]...), int(count.Add(1))) {
				_, _ = pc.WriteTo(out, peer)
			}
		}
	}()
	host, portStr, _ := net.SplitHostPort(pc.LocalAddr().String())
	var port int
	fmt.Sscanf(portStr, "%d", &port)
	return Upstream{host, port}, &count
}

// answerFor answers query (a plain single-question A query) with one address.
func answerFor(query []byte) []byte {
	out := append([]byte{}, query...)
	binary.BigEndian.PutUint16(out[2:], 0x8180)
	binary.BigEndian.PutUint16(out[6:], 1)
	return append(out, 0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 198, 51, 100, 77)
}

func TestUDPUpstreamRetransmitsLostQuery(t *testing.T) {
	fastUDPRetry(t)
	up, count := lossyUpstream(t, func(q []byte, n int) [][]byte {
		if n < 3 {
			return nil
		}
		return [][]byte{answerFor(q)}
	})
	g := NewGate(&passResolver{}, up)
	g.Timeout = 2 * time.Second
	got, err := Decode(g.Exchange(queryPacket(), false))
	if err != nil || got.Flags&15 != 0 || len(got.Records) != 1 {
		t.Fatalf("got %+v, %v", got, err)
	}
	if count.Load() != 3 {
		t.Fatalf("upstream saw %d datagrams, want 3", count.Load())
	}
}

func TestUDPUpstreamSkipsStrayAnswer(t *testing.T) {
	fastUDPRetry(t)
	up, _ := lossyUpstream(t, func(q []byte, n int) [][]byte {
		stray := answerFor(q)
		binary.BigEndian.PutUint16(stray, binary.BigEndian.Uint16(q)+1)
		return [][]byte{stray, []byte{1, 2, 3}, answerFor(q)}
	})
	g := NewGate(&passResolver{}, up)
	got, err := Decode(g.Exchange(queryPacket(), false))
	if err != nil || got.Flags&15 != 0 || len(got.Records) != 1 {
		t.Fatalf("got %+v, %v", got, err)
	}
}

func TestUDPUpstreamGivesUpAtTimeout(t *testing.T) {
	fastUDPRetry(t)
	up, count := lossyUpstream(t, func([]byte, int) [][]byte { return nil })
	g := NewGate(&passResolver{}, up)
	g.Timeout = 400 * time.Millisecond
	start := time.Now()
	got, err := Decode(g.Exchange(queryPacket(), false))
	if err != nil || got.Flags&15 != 2 {
		t.Fatalf("got %+v, %v", got, err)
	}
	if took := time.Since(start); took < g.Timeout || took > g.Timeout+300*time.Millisecond {
		t.Fatalf("gave up after %s, want about %s", took, g.Timeout)
	}
	if n := count.Load(); n < 4 {
		t.Fatalf("only %d datagrams sent before giving up", n)
	}
}

func TestDuplicateQueriesShareOneExchange(t *testing.T) {
	release := make(chan struct{})
	up, count := lossyUpstream(t, func(q []byte, _ int) [][]byte {
		<-release
		return [][]byte{answerFor(q)}
	})
	res := &passResolver{}
	g := NewGate(res, up)
	var wg sync.WaitGroup
	answers := make([][]byte, 5)
	for i := range answers {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			q := queryPacket()
			binary.BigEndian.PutUint16(q, uint16(1000+i))
			answers[i] = g.Exchange(q, i%2 == 1)
		}(i)
	}
	time.Sleep(200 * time.Millisecond)
	close(release)
	wg.Wait()
	for i, a := range answers {
		got, err := Decode(a)
		if err != nil || got.ID != uint16(1000+i) || got.Flags&15 != 0 {
			t.Fatalf("answer %d: %+v, %v", i, got, err)
		}
	}
	if count.Load() != 1 || res.reconciles.Load() != 1 {
		t.Fatalf("upstream queries %d, reconciles %d, want 1 and 1", count.Load(), res.reconciles.Load())
	}
}

func TestUDPRetransmitTimeoutFollowsMeasuredRTT(t *testing.T) {
	up, count := lossyUpstream(t, func(q []byte, n int) [][]byte {
		if n == 4 {
			return nil // lose the first copy of the fourth query
		}
		return [][]byte{answerFor(q)}
	})
	g := NewGate(&passResolver{}, up)
	key := rttKey(fmt.Sprintf("%s:%d", up.Host, up.Port), 0)
	if got := g.rto(key); got != udpRTOMax {
		t.Fatalf("unmeasured RTO %s, want %s", got, udpRTOMax)
	}
	for i := 0; i < 3; i++ {
		q := queryPacket()
		q[13] = byte('a' + i) // distinct names: no coalescing
		if got, err := Decode(g.Exchange(q, false)); err != nil || got.Flags&15 != 0 || got.ID != 123 {
			t.Fatalf("query %d: %+v, %v", i, got, err)
		}
	}
	if got := g.rto(key); got != udpRTOMin {
		t.Fatalf("RTO after loopback answers %s, want floor %s", got, udpRTOMin)
	}
	start := time.Now()
	got, err := Decode(g.Exchange(queryPacket(), false))
	if err != nil || got.Flags&15 != 0 || got.ID != 123 {
		t.Fatalf("got %+v, %v", got, err)
	}
	if took := time.Since(start); took > 150*time.Millisecond {
		t.Fatalf("lost datagram cost %s with a %s RTO", took, udpRTOMin)
	}
	if count.Load() != 5 {
		t.Fatalf("upstream saw %d datagrams, want 5", count.Load())
	}
}

func TestUDPAnswerToEarlierCopyIsAccepted(t *testing.T) {
	fastUDPRetry(t)
	var first []byte
	up, _ := lossyUpstream(t, func(q []byte, n int) [][]byte {
		if n == 1 {
			first = q
			return nil
		}
		return [][]byte{answerFor(first)} // late answer to the first copy
	})
	g := NewGate(&passResolver{}, up)
	got, err := Decode(g.Exchange(queryPacket(), false))
	if err != nil || got.Flags&15 != 0 || got.ID != 123 || len(got.Records) != 1 {
		t.Fatalf("got %+v, %v", got, err)
	}
}

func TestEagerOnlyForRemoteRuleUpstreams(t *testing.T) {
	for _, c := range []struct {
		up   *Upstream
		want bool
	}{
		{nil, false},
		{&Upstream{"127.0.0.1", 5354}, false},
		{&Upstream{"::1", 53}, false},
		{&Upstream{"::ffff:127.0.0.1", 53}, false},
		{&Upstream{"192.0.2.8", 53}, true},
		{&Upstream{"2001:db8::8", 53}, true},
	} {
		if got := eagerUpstream(c.up); got != c.want {
			t.Errorf("eagerUpstream(%v) = %v, want %v", c.up, got, c.want)
		}
	}
}

func eagerQuery(t *testing.T, g *Gate, up Upstream) ([]byte, error) {
	t.Helper()
	q := queryPacket()
	msg, err := Decode(q)
	if err != nil {
		t.Fatal(err)
	}
	answer, _, err := g.queryUpstream(q, msg, up, 0, false, true)
	return answer, err
}

func TestEagerSendsTwoCopiesAtOnce(t *testing.T) {
	up, count := lossyUpstream(t, func(q []byte, n int) [][]byte {
		if n == 1 {
			return nil
		}
		return [][]byte{answerFor(q)}
	})
	g := NewGate(&passResolver{}, up) // nothing measured: the next resend would wait udpRTOMax
	start := time.Now()
	answer, err := eagerQuery(t, g, up)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := Decode(answer); err != nil || got.ID != 123 {
		t.Fatalf("got %+v, %v", got, err)
	}
	if took := time.Since(start); took > udpRTOMax/2 {
		t.Fatalf("one lost copy cost %s", took)
	}
	if count.Load() != 2 {
		t.Fatalf("upstream saw %d datagrams, want 2", count.Load())
	}
}

func TestEagerStopsAfterMaxCopies(t *testing.T) {
	fastUDPRetry(t)
	up, count := lossyUpstream(t, func([]byte, int) [][]byte { return nil })
	g := NewGate(&passResolver{}, up)
	g.Timeout = time.Second
	start := time.Now()
	if _, err := eagerQuery(t, g, up); err == nil {
		t.Fatal("dead upstream answered")
	}
	if took := time.Since(start); took < g.Timeout {
		t.Fatalf("gave up after %s, before the %s timeout", took, g.Timeout)
	}
	if n := count.Load(); n != int32(udpEagerSends) {
		t.Fatalf("sent %d copies, want %d", n, udpEagerSends)
	}
}

func TestEagerRTOIsTighter(t *testing.T) {
	g := NewGate(&passResolver{}, Upstream{})
	for i := 0; i < 20; i++ {
		g.sampleRTT("k", 160*time.Millisecond)
	}
	plain, eager := g.rto("k"), g.eagerRTO("k")
	if eager <= 160*time.Millisecond || eager > 210*time.Millisecond || plain < eager-50*time.Millisecond {
		t.Fatalf("plain %s eager %s for a steady 160 ms upstream", plain, eager)
	}
}

// Each upstream UDP query used to allocate a fresh 64 KiB read buffer.
func TestUDPUpstreamReusesReadBuffer(t *testing.T) {
	up, _ := lossyUpstream(t, func(q []byte, n int) [][]byte { return [][]byte{answerFor(q)} })
	g := NewGate(&passResolver{}, up)
	g.Timeout = 2 * time.Second
	query := queryPacket()
	msg, err := Decode(query)
	if err != nil {
		t.Fatal(err)
	}
	ask := func() {
		if _, _, err := g.queryUpstream(query, msg, up, 0, false, false); err != nil {
			t.Fatal(err)
		}
	}
	ask()
	const n = 200
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	for range n {
		ask()
	}
	runtime.ReadMemStats(&after)
	if per := (after.TotalAlloc - before.TotalAlloc) / n; per > 32<<10 {
		t.Fatalf("%d bytes allocated per upstream query, want under 32 KiB", per)
	}
}
