package main

import (
	"context"
	"crypto/tls"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// nameServer answers A 127.0.0.1 with a TTL of 30 and counts the questions.
func nameServer(t *testing.T, asked *atomic.Int32) (host, port string) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		asked.Add(1)
		m := new(dns.Msg)
		m.SetReply(q)
		m.Answer = []dns.RR{&dns.A{Hdr: header(q.Question[0].Name, dns.TypeA, 30), A: net.IPv4(127, 0, 0, 1)}}
		_ = w.WriteMsg(m)
	})}
	ready := make(chan struct{})
	s.NotifyStartedFunc = func() { close(ready) }
	go func() { _ = s.ActivateAndServe() }()
	<-ready
	t.Cleanup(func() { _ = s.Shutdown() })
	host, port, _ = net.SplitHostPort(pc.LocalAddr().String())
	return host, port
}

// The resolver keeps an answer for exactly its TTL, asks again after it, and goes on to the next name server when one does
// not answer. Mutations caught: an answer kept past its TTL (a client would never fail over), one not kept at all (the test
// would measure no cache), a dead first name server that ends the resolution.
func TestResolverKeepsTheTTLAndTriesTheNextServer(t *testing.T) {
	var asked atomic.Int32
	host, port := nameServer(t, &asked)
	a, err := newAsker(plan{NS: []string{"127.0.0.9", host}, Streams: []stream{{Client: "c", Question: "q", Proto: "udp", Server: "x", Name: "n.", Type: "A"}}}, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	a.port = func(string) string { return port }
	now := time.Unix(1000, 0)
	a.resolver.now = func() time.Time { return now }
	for i, step := range []struct {
		after time.Duration
		want  int32
	}{{0, 1}, {29 * time.Second, 1}, {31 * time.Second, 2}, {31 * time.Second, 2}} {
		now = time.Unix(1000, 0).Add(step.after)
		addr, err := a.resolver.lookup(context.Background(), testSNI)
		if err != nil || addr != "127.0.0.1" {
			t.Fatalf("step %d: %q %v", i, addr, err)
		}
		if got := asked.Load(); got != step.want {
			t.Errorf("step %d, %v after the first: the server was asked %d times, want %d", i, step.after, got, step.want)
		}
	}
}

// drainServer is a DoT server that answers and then closes the connection when close is set, as a drain does between two
// queries, and that stops answering when mute is set, as a dead node does. Each connection it closed is told on closed.
func drainServer(t *testing.T, leaf tls.Certificate, closing, mute *atomic.Bool, closed chan<- struct{}) string {
	t.Helper()
	l, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{leaf}, NextProtos: []string{"dot"}})
	if err != nil {
		t.Fatal(err)
	}
	s := &dns.Server{Listener: l, Net: "tcp-tls", Handler: dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		if mute.Load() {
			return
		}
		_ = w.WriteMsg(answerTo(q))
		if closing.Load() {
			_ = w.Close()
			closed <- struct{}{}
		}
	})}
	ready := make(chan struct{})
	s.NotifyStartedFunc = func() { close(ready) }
	go func() { _ = s.ActivateAndServe() }()
	<-ready
	t.Cleanup(func() { _ = s.Shutdown() })
	return l.Addr().String()
}

// A held connection is kept, a connection the server closed between two queries costs no failed query, and a server that stops
// answering is given up after two timeouts. Mutations caught: a new connection for every question (the 80 s bound would be
// measured over nothing), a drain counted as a failed query, a dead connection kept for ever.
func TestHeldConnectionIsKeptAndReconnects(t *testing.T) {
	ca, leaf := testPKI(t)
	var asked atomic.Int32
	nsHost, nsPort := nameServer(t, &asked)
	var closing, mute atomic.Bool
	closed := make(chan struct{}, 8)
	at := drainServer(t, leaf, &closing, &mute, closed)
	_, dotPort, _ := net.SplitHostPort(at)
	s := stream{Client: "held", Question: "allowed", Proto: "dot", Name: "ok.example.", Type: "A", SNI: testSNI, Resolve: true, Held: true}
	a, err := newAsker(plan{CA: ca, NS: []string{nsHost}, Streams: []stream{s}}, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	a.held = 400 * time.Millisecond
	a.port = func(transport string) string {
		if transport == "udp" {
			return nsPort
		}
		return dotPort
	}
	h := a.asks(s)
	defer h.close()
	ask := func(what, outcome string, fresh bool) {
		t.Helper()
		r := h.ask(context.Background())
		if r.outcome != outcome || r.fresh != fresh {
			t.Fatalf("%s: %q new=%v, want %q new=%v", what, r.outcome, r.fresh, outcome, fresh)
		}
		if outcome == "NOERROR" && (r.server != "127.0.0.1" || r.answer != "11.78.0.1") {
			t.Fatalf("%s: from %q answer %q", what, r.server, r.answer)
		}
	}
	ask("the first", "NOERROR", true)
	ask("the second, on the same connection", "NOERROR", false)
	// The next question is asked once the server has closed, and the server decides to close after it wrote the answer, so
	// the switch is turned only after that too.
	serverClosed := func() {
		t.Helper()
		select {
		case <-closed:
		case <-time.After(5 * time.Second):
			t.Fatal("the server never closed the connection")
		}
	}
	closing.Store(true)
	ask("the answer before the close", "NOERROR", false)
	serverClosed()
	ask("after the server closed it", "NOERROR", true)
	serverClosed()
	closing.Store(false)
	ask("the next connection", "NOERROR", true)
	mute.Store(true)
	ask("the first timeout", outTimeout, false)
	ask("the second timeout", outTimeout, false)
	mute.Store(false)
	ask("after two timeouts", "NOERROR", true)
}

// The plan of the hostname clients: what a stream needs to be asked.
func TestPlanHoldsHostnameStreamsToTheirShape(t *testing.T) {
	ok := stream{Client: "new", Question: "q", Proto: "doh", Name: "n.", Type: "A", SNI: testSNI, Path: "/p", Resolve: true}
	for name, edit := range map[string]func(*plan){
		"no name server":     func(p *plan) { p.NS = nil },
		"a server too":       func(p *plan) { p.Streams[0].Server = "1.2.3.4" },
		"neither":            func(p *plan) { p.Streams[0].Resolve = false },
		"held over udp":      func(p *plan) { p.Streams[0].Proto, p.Streams[0].Held = "udp", true },
		"held, not resolved": func(p *plan) { p.Streams[0].Resolve, p.Streams[0].Server, p.Streams[0].Held = false, "1.2.3.4", true },
	} {
		p := plan{NS: []string{"127.0.0.1"}, Streams: []stream{ok}}
		if _, err := newAsker(p, time.Second); err != nil {
			t.Fatalf("the good plan: %v", err)
		}
		edit(&p)
		if _, err := newAsker(p, time.Second); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
