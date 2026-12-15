package gate

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// Resolver is the DNS-path surface used by Gate.
type Resolver interface {
	DNSUpstreamRoute(Question) (*Upstream, uint32)
	AnswerTTL(Question) *uint32
	Reconcile(context.Context, []Record, *Question, bool) error
	SuppressAAAA(Question) bool
}

// Gate forwards a query, installs selected routes, then releases the answer.
type Gate struct {
	reloadLock sync.RWMutex
	Controller Resolver
	Upstream   Upstream
	Timeout    time.Duration
	slots      chan struct{}
	flightMu   sync.Mutex
	flights    map[string]*flight
	rttMu      sync.Mutex
	rtts       map[string]*rttEstimate
	ctx        context.Context
	cancel     context.CancelFunc
}

func NewGate(controller Resolver, upstream Upstream) *Gate {
	ctx, cancel := context.WithCancel(context.Background())
	return &Gate{
		Controller: controller,
		Upstream:   upstream,
		Timeout:    5 * time.Second,
		slots:      make(chan struct{}, 64),
		flights:    map[string]*flight{},
		ctx:        ctx,
		cancel:     cancel,
	}
}

func (g *Gate) context() context.Context {
	if g == nil || g.ctx == nil {
		return context.Background()
	}
	return g.ctx
}

// Shutdown cancels in-flight Exchange/Reconcile work. ServeTCP/UDP call it
// after the graceful drain so remaining route writers observe ctx.Done()
// before the process flushes state.
func (g *Gate) Shutdown() {
	if g != nil && g.cancel != nil {
		g.cancel()
	}
}

// flight is one upstream exchange shared by identical queries: a client that
// retransmits while the first copy is still waiting on a lossy upstream joins it
// instead of taking another slot and sending another upstream query.
type flight struct {
	done   chan struct{}
	answer []byte
}

// slotWait bounds how long a query waits for a free exchange slot before SERVFAIL.
var slotWait = time.Second

func (g *Gate) Exchange(query []byte, tcp bool) []byte {
	if len(query) < 12 {
		return g.exchange(query, tcp)
	}
	// Everything but the ID: same question, flags and EDNS options get the same answer.
	key := string(query[2:])
	g.flightMu.Lock()
	if g.flights == nil {
		g.flights = map[string]*flight{}
	}
	if f, ok := g.flights[key]; ok {
		g.flightMu.Unlock()
		select {
		case <-f.done:
		case <-g.context().Done():
			return Servfail(query)
		}
		return withID(f.answer, query)
	}
	f := &flight{done: make(chan struct{})}
	g.flights[key] = f
	g.flightMu.Unlock()
	defer func() {
		g.flightMu.Lock()
		delete(g.flights, key)
		g.flightMu.Unlock()
		close(f.done)
	}()
	f.answer = g.exchange(query, tcp)
	return f.answer
}

// withID returns answer carrying the ID of query.
func withID(answer, query []byte) []byte {
	if len(answer) < 2 || len(query) < 2 {
		return answer
	}
	out := append([]byte{}, answer...)
	copy(out, query[:2])
	return out
}

func (g *Gate) exchange(query []byte, tcp bool) []byte {
	g.reloadLock.RLock()
	defer g.reloadLock.RUnlock()
	if err := g.context().Err(); err != nil {
		return Servfail(query)
	}
	select {
	case g.slots <- struct{}{}:
	default:
		timer := time.NewTimer(slotWait)
		select {
		case g.slots <- struct{}{}:
			timer.Stop()
		case <-timer.C:
			return Servfail(query)
		case <-g.context().Done():
			timer.Stop()
			return Servfail(query)
		}
	}
	defer func() { <-g.slots }()
	var question Question
	decoded := false
	fail := func(err error) []byte {
		name := "undecoded"
		if decoded {
			name = question.Name
		}
		log.Printf("DNS answer withheld: %s (%s)", err, name)
		return Servfail(query)
	}
	msg, err := Decode(query)
	if err != nil {
		return fail(err)
	}
	question = msg.Question
	decoded = true
	if msg.Flags&0x8000 != 0 {
		return fail(errors.New("expected query"))
	}
	if g.Controller.SuppressAAAA(question) {
		return NoData(query)
	}
	upstream := g.Upstream
	selected, mark := g.Controller.DNSUpstreamRoute(question)
	if selected != nil {
		upstream = *selected
	}
	answer, reply, err := g.resolveUpstream(query, msg, upstream, mark, eagerUpstream(selected))
	if err != nil {
		return fail(err)
	}
	var ttl *uint32
	if reply.Flags&15 == 0 {
		if err := g.Controller.Reconcile(g.context(), reply.Records, &question, false); err != nil {
			return fail(err)
		}
		ttl = g.Controller.AnswerTTL(question)
	}
	answer = StripHTTPSH3(answer, ttl)
	if answer == nil {
		return fail(errors.New("cannot safely rewrite DNS response"))
	}
	return answer
}

func (g *Gate) resolveUpstream(query []byte, msg Message, upstream Upstream, mark uint32, eager bool) ([]byte, Message, error) {
	// UDP first whichever way the client asked: some resolvers answer only over UDP, and a
	// client's TCP says nothing about the upstream. TCP only for an answer that did not fit.
	// A rule's own DNS usually sits behind a proxy or VPN, where loss is common
	// and a lost datagram costs a long round trip: query it eagerly. The default
	// upstream and loopback services (a local Fake-IP DNS) keep the plain schedule.
	answer, reply, err := g.queryUpstream(query, msg, upstream, mark, false, eager)
	if err != nil {
		return nil, Message{}, err
	}
	if reply.Flags&0x0200 != 0 {
		answer, reply, err = g.queryUpstream(query, msg, upstream, mark, true, false)
		if err != nil {
			return nil, Message{}, err
		}
		if reply.Flags&0x0200 != 0 {
			return nil, Message{}, errors.New("invalid TCP retry answer")
		}
	}
	return answer, reply, nil
}

// Replaced by tests, which cannot set socket marks without Linux and privileges.
var socketMarker = setSocketMark

// markedDialControl fails the dial if the mark cannot be set, because an
// unmarked query would leave through the main table instead of the exit.
func markedDialControl(mark uint32) func(string, string, syscall.RawConn) error {
	return func(_, _ string, c syscall.RawConn) error {
		var markErr error
		if err := c.Control(func(fd uintptr) { markErr = socketMarker(fd, mark) }); err != nil {
			return err
		}
		if markErr != nil {
			return fmt.Errorf("mark DNS upstream socket: %w", markErr)
		}
		return nil
	}
}

// UDP retransmission. The first resend waits the upstream's measured retransmit
// timeout, SRTT + 4*RTTVAR as in TCP (RFC 6298), within [udpRTOMin, udpRTOMax];
// udpRTOMax is also the wait before anything was measured, as 0.3 s covers a round
// trip across half the globe. Each later gap doubles, capped at udpRetryMax, until
// Timeout. A slow recursive answer only draws a duplicate query.
var (
	udpRTOMin   = 20 * time.Millisecond
	udpRTOMax   = 300 * time.Millisecond
	udpRetryMax = time.Second
)

// Eager schedule, for a rule's own DNS: two copies udpEagerPair apart at once, so
// a single loss costs nothing, then one copy every eager RTO, SRTT*1.25 + 2*RTTVAR
// within [udpEagerRTOMin, udpRTOMax], at most udpEagerSends copies in all so a dead
// upstream is not flooded. Duplicate queries cost the upstream next to nothing.
var (
	udpEagerPair   = 10 * time.Millisecond
	udpEagerRTOMin = 10 * time.Millisecond
	udpEagerSends  = 8
)

// eagerUpstream reports whether a query to the rule-selected upstream (nil for
// the default upstream) uses the eager schedule.
func eagerUpstream(selected *Upstream) bool {
	if selected == nil {
		return false
	}
	ip, err := netip.ParseAddr(selected.Host)
	return !(err == nil && ip.Unmap().IsLoopback())
}

// udpSchedule says when the next copy of a query goes out.
type udpSchedule struct {
	eager bool
	gap   time.Duration
	sent  int
}

// next returns the wait before the copy after the one just sent, or false when
// no more copies go out.
func (s *udpSchedule) next() (time.Duration, bool) {
	s.sent++
	if !s.eager {
		wait := s.gap
		s.gap = min(2*s.gap, udpRetryMax)
		return wait, true
	}
	switch {
	case s.sent >= udpEagerSends:
		return 0, false
	case s.sent == 1:
		return udpEagerPair, true
	default:
		return s.gap, true
	}
}

func (g *Gate) eagerRTO(key string) time.Duration {
	g.rttMu.Lock()
	defer g.rttMu.Unlock()
	e := g.rtts[key]
	if e == nil {
		return udpRTOMax
	}
	return min(max(e.srtt*5/4+2*e.rttvar, udpEagerRTOMin), udpRTOMax)
}

// rttEstimate is the smoothed answer time of one upstream, as seen through one mark.
type rttEstimate struct {
	srtt, rttvar time.Duration
}

func rttKey(addr string, mark uint32) string { return fmt.Sprintf("%s/%d", addr, mark) }

func (g *Gate) rto(key string) time.Duration {
	g.rttMu.Lock()
	defer g.rttMu.Unlock()
	e := g.rtts[key]
	if e == nil {
		return udpRTOMax
	}
	return min(max(e.srtt+4*e.rttvar, udpRTOMin), udpRTOMax)
}

func (g *Gate) sampleRTT(key string, r time.Duration) {
	g.rttMu.Lock()
	defer g.rttMu.Unlock()
	if g.rtts == nil {
		g.rtts = map[string]*rttEstimate{}
	}
	e := g.rtts[key]
	if e == nil {
		g.rtts[key] = &rttEstimate{srtt: r, rttvar: r / 2}
		return
	}
	d := e.srtt - r
	if d < 0 {
		d = -d
	}
	e.rttvar = (3*e.rttvar + d) / 4
	e.srtt = (7*e.srtt + r) / 8
}

// matches reports whether reply answers msg.
func matches(reply, msg Message) bool {
	return reply.ID == msg.ID && reply.Question == msg.Question && reply.Flags&0x8000 != 0
}

// udpReadBufs holds the read buffers of upstream UDP queries: one per query
// would be a fresh 64 KiB heap allocation every time. Answers are copied out.
var udpReadBufs = sync.Pool{New: func() any { return new([65535]byte) }}

func (g *Gate) queryUpstream(query []byte, msg Message, upstream Upstream, mark uint32, tcp, eager bool) ([]byte, Message, error) {
	network := "udp"
	if tcp {
		network = "tcp"
	}
	if ip := net.ParseIP(upstream.Host); ip != nil && ip.To4() == nil {
		network += "6"
	}
	addr := net.JoinHostPort(upstream.Host, fmt.Sprintf("%d", upstream.Port))
	deadline := time.Now().Add(g.Timeout)
	dialer := net.Dialer{Deadline: deadline}
	if mark != 0 {
		dialer.Control = markedDialControl(mark)
	}
	conn, err := dialer.DialContext(g.context(), network, addr)
	if err != nil {
		return nil, Message{}, err
	}
	defer conn.Close()
	stop := context.AfterFunc(g.context(), func() { _ = conn.SetDeadline(time.Now()) })
	defer stop()
	if tcp {
		_ = conn.SetDeadline(deadline)
		var hdr [2]byte
		binary.BigEndian.PutUint16(hdr[:], uint16(len(query)))
		if _, err := conn.Write(append(hdr[:], query...)); err != nil {
			return nil, Message{}, err
		}
		answer, err := readPrefixed(conn)
		if err != nil {
			return nil, Message{}, err
		}
		reply, err := Decode(answer)
		if err != nil {
			return nil, Message{}, err
		}
		if !matches(reply, msg) {
			return nil, Message{}, errors.New("upstream answer mismatch")
		}
		return answer, reply, nil
	}
	// Each copy carries its own random ID, so an answer tells which send it
	// answers: the RTT sample stays exact after a resend (no Karn ambiguity),
	// and the client's ID is put back before the answer leaves.
	key := rttKey(addr, mark)
	sent := map[uint16]time.Time{}
	copyQuery := append([]byte{}, query...)
	bp := udpReadBufs.Get().(*[65535]byte)
	defer udpReadBufs.Put(bp)
	buf := bp[:]
	sched := udpSchedule{eager: eager, gap: g.rto(key)}
	if eager {
		sched.gap = g.eagerRTO(key)
	}
	more := true
	var lastErr error
	for {
		id := uint16(rand.Uint32())
		for _, used := sent[id]; used; _, used = sent[id] {
			id++
		}
		binary.BigEndian.PutUint16(copyQuery, id)
		sent[id] = time.Now()
		if _, err := conn.Write(copyQuery); err != nil {
			return nil, Message{}, err
		}
		var wait time.Duration
		wait, more = sched.next()
		resend := time.Now().Add(wait)
		if !more || resend.After(deadline) {
			resend = deadline
		}
		_ = conn.SetReadDeadline(resend)
		for {
			n, err := conn.Read(buf)
			if err != nil {
				if ne, ok := err.(net.Error); ok && ne.Timeout() && g.context().Err() == nil {
					break
				}
				return nil, Message{}, err
			}
			// A stray or late datagram is skipped rather than failing the query.
			reply, err := Decode(buf[:n])
			if err != nil {
				lastErr = err
				continue
			}
			at, ok := sent[reply.ID]
			if !ok || reply.Question != msg.Question || reply.Flags&0x8000 == 0 {
				lastErr = errors.New("upstream answer mismatch")
				continue
			}
			g.sampleRTT(key, time.Since(at))
			answer := append([]byte{}, buf[:n]...)
			binary.BigEndian.PutUint16(answer, msg.ID)
			reply.ID = msg.ID
			return answer, reply, nil
		}
		if !more || !time.Now().Before(deadline) {
			if lastErr != nil {
				return nil, Message{}, fmt.Errorf("no valid answer from %s within %s: %w", addr, g.Timeout, lastErr)
			}
			return nil, Message{}, fmt.Errorf("no answer from %s within %s", addr, g.Timeout)
		}
	}
}

func ReadExact(r io.Reader, length int) ([]byte, error) {
	buf := make([]byte, length)
	if _, err := io.ReadFull(r, buf); err != nil {
		if err == io.EOF || err == io.ErrUnexpectedEOF {
			return nil, errors.New("DNS TCP connection closed")
		}
		return nil, err
	}
	return buf, nil
}

func readPrefixed(r io.Reader) ([]byte, error) {
	hdr, err := ReadExact(r, 2)
	if err != nil {
		return nil, err
	}
	return ReadExact(r, int(binary.BigEndian.Uint16(hdr)))
}

func handleUDP(gate *Gate, conn net.PacketConn, buf []byte, addr net.Addr) {
	query := append([]byte{}, buf...)
	answer := gate.Exchange(query, false)
	limit := UDPSizeLimit(query)
	if len(answer) > limit {
		answer = setTruncated(Servfail(query))
	}
	_, _ = conn.WriteTo(answer, addr)
}

var serveDrain = 6 * time.Second

func waitGroupTimeout(wg *sync.WaitGroup, d time.Duration) {
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	timer := time.NewTimer(d)
	select {
	case <-done:
		if !timer.Stop() {
			<-timer.C
		}
	case <-timer.C:
	}
}

func drainHandlers(wg *sync.WaitGroup, gate *Gate, closeBusy func()) {
	waitGroupTimeout(wg, serveDrain)
	if gate != nil {
		gate.Shutdown()
	}
	if closeBusy != nil {
		closeBusy()
	}
	wg.Wait()
}

func handleTCP(gate *Gate, conn net.Conn, stop <-chan struct{}, busy *atomic.Bool) {
	defer conn.Close()
	for i := 0; i < 100; i++ {
		select {
		case <-stop:
			return
		default:
		}
		busy.Store(false)
		_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
		query, err := readPrefixed(conn)
		if err != nil {
			return
		}
		busy.Store(true)
		_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
		answer := gate.Exchange(query, true)
		var hdr [2]byte
		binary.BigEndian.PutUint16(hdr[:], uint16(len(answer)))
		if _, err := conn.Write(append(hdr[:], answer...)); err != nil {
			return
		}
		busy.Store(false)
	}
}

type requestSlots struct {
	ch chan struct{}
}

func newRequestSlots(n int) *requestSlots {
	return &requestSlots{ch: make(chan struct{}, n)}
}

func (s *requestSlots) try() bool {
	select {
	case s.ch <- struct{}{}:
		return true
	default:
		return false
	}
}

func (s *requestSlots) release() { <-s.ch }

// ServeUDP answers datagram queries until stop is closed.
func ServeUDP(conn net.PacketConn, gate *Gate, stop <-chan struct{}) {
	slots := newRequestSlots(64)
	var wg sync.WaitGroup
	go func() {
		<-stop
		_ = conn.Close()
	}()
	buf := make([]byte, 65535)
	for {
		n, addr, err := conn.ReadFrom(buf)
		if err != nil {
			select {
			case <-stop:
				drainHandlers(&wg, gate, nil)
				return
			default:
				if ne, ok := err.(net.Error); ok && ne.Timeout() {
					continue
				}
				waitGroupTimeout(&wg, serveDrain)
				return
			}
		}
		if !slots.try() {
			continue
		}
		packet := append([]byte{}, buf[:n]...)
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer slots.release()
			handleUDP(gate, conn, packet, addr)
		}()
	}
}

type trackedConn struct {
	conn net.Conn
	busy atomic.Bool
}

// ServeTCP answers length-prefixed queries until stop is closed.
func ServeTCP(ln net.Listener, gate *Gate, stop <-chan struct{}) {
	slots := newRequestSlots(64)
	var wg sync.WaitGroup
	var mu sync.Mutex
	live := map[*trackedConn]struct{}{}
	closeLive := func(idleOnly bool) {
		mu.Lock()
		defer mu.Unlock()
		for tc := range live {
			if idleOnly && tc.busy.Load() {
				continue
			}
			_ = tc.conn.Close()
		}
	}
	go func() {
		<-stop
		_ = ln.Close()
	}()
	for {
		conn, err := ln.Accept()
		if err != nil {
			select {
			case <-stop:
				closeLive(true)
				drainHandlers(&wg, gate, func() { closeLive(false) })
				return
			default:
				if ne, ok := err.(net.Error); ok && ne.Timeout() {
					continue
				}
				waitGroupTimeout(&wg, serveDrain)
				return
			}
		}
		if !slots.try() {
			conn.Close()
			continue
		}
		tc := &trackedConn{conn: conn}
		mu.Lock()
		live[tc] = struct{}{}
		mu.Unlock()
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer slots.release()
			defer func() {
				mu.Lock()
				delete(live, tc)
				mu.Unlock()
			}()
			handleTCP(gate, conn, stop, &tc.busy)
		}()
	}
}

func listenPacket(host string, port int) (net.PacketConn, error) {
	network := "udp"
	if ip := net.ParseIP(host); ip != nil && ip.To4() == nil {
		network = "udp6"
	}
	cfg := net.ListenConfig{Control: ipv6OnlyControl}
	return cfg.ListenPacket(nil, network, net.JoinHostPort(host, fmt.Sprintf("%d", port)))
}

func listenStream(host string, port int) (net.Listener, error) {
	network := "tcp"
	if ip := net.ParseIP(host); ip != nil && ip.To4() == nil {
		network = "tcp6"
	}
	cfg := net.ListenConfig{Control: ipv6OnlyControl}
	return cfg.Listen(nil, network, net.JoinHostPort(host, fmt.Sprintf("%d", port)))
}

func ipv6OnlyControl(network, address string, c syscall.RawConn) error {
	if network != "tcp6" && network != "udp6" {
		return nil
	}
	var sockErr error
	if err := c.Control(func(fd uintptr) {
		sockErr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IPV6, syscall.IPV6_V6ONLY, 1)
	}); err != nil {
		return err
	}
	return sockErr
}

func exclusiveLock(path string) (*os.File, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return nil, fmt.Errorf("vpp-egress-gate already running: %w", err)
	}
	return f, nil
}

// StartStateServer answers with the route ledger, and with the default route's status when
// status is not nil.
func StartStateServer(cfg *Config, stop <-chan struct{}, status func() DefaultRouteStatus) error {
	path := cfg.StateSocket
	if path == "" {
		path = "/run/vpp-egress-gate/state.sock"
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	_ = os.Remove(path)
	ln, err := net.Listen("unix", path)
	if err != nil {
		return err
	}
	_ = os.Chmod(path, 0o600)
	go func() {
		<-stop
		_ = ln.Close()
		_ = os.Remove(path)
	}()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
				raw := ReadJSON(cfg.StateFile, map[string]any{})
				if fields, ok := raw.(map[string]any); ok && status != nil {
					fields["default_route"] = status()
				}
				data, err := jsonMarshal(raw)
				if err != nil {
					return
				}
				_, _ = conn.Write(data)
			}()
		}
	}()
	return nil
}

func jsonMarshal(v any) ([]byte, error) {
	return marshalJSON(v)
}

func waitSignals(stop chan struct{}) {
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, syscall.SIGTERM, syscall.SIGINT)
	go func() {
		<-ch
		select {
		case <-stop:
		default:
			close(stop)
		}
	}()
}
