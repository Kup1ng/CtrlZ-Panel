package main

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"golang.org/x/net/quic"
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
		// Read before the answer goes out: the test turns the switch as soon as it has an answer, which must not reach back to
		// the question it just asked.
		shut := closing.Load()
		_ = w.WriteMsg(answerTo(q))
		if shut {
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

// What a cutting server does with the next question it gets; every one after it is answered.
const (
	answerIt int32 = iota
	// cutOpen closes the connection while the question has been open for a while.
	cutOpen
	// cutAtOnce closes it as the question arrives: the two crossed on the wire.
	cutAtOnce
	// refuseLate resets the one stream after a while and keeps the connection, DoQ only: a node that takes no new query.
	refuseLate
	// cutRaw closes the socket under TLS while the question is open, with no close_notify, DoH only: a process that died.
	cutRaw
	// closeServer and shutServer end the whole server under an open question, DoH only: http.Server.Close, and a Shutdown
	// whose wait runs out and then Close, which is what a node's drain does with a shard (listen/drain.go shutdownWithin).
	closeServer
	shutServer
)

// openWhile is how long a cutting server lets a question stand before it closes: past openFor and inside slowPause.
const openWhile = 400 * time.Millisecond

// cutter is a server of one held transport that can be told to close its connection on the next question. asked is how long
// the question it last answered took to arrive in full.
type cutter struct {
	mode  atomic.Int32
	asked atomic.Int64
	addr  string
}

func cutDoT(t *testing.T, leaf tls.Certificate) *cutter {
	t.Helper()
	l, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{leaf}, NextProtos: []string{"dot"}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	c := &cutter{addr: l.Addr().String()}
	go func() {
		for {
			raw, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer raw.Close()
				conn := &dns.Conn{Conn: raw}
				for {
					q, err := conn.ReadMsg()
					if err != nil {
						return
					}
					switch c.mode.Swap(answerIt) {
					case cutOpen:
						time.Sleep(openWhile)
						return
					case cutAtOnce:
						return
					}
					_ = conn.WriteMsg(answerTo(q))
				}
			}()
		}
	}()
	return c
}

// connKey carries the server's side of a connection to the handler, which closes it as a server does.
type connKey struct{}

// cutDoH is a real net/http server over TLS and HTTP/2, the stack a node serves DoH with. It ends a connection the way such a
// server does, with a close_notify before the FIN: the client's raw socket then never reads an error.
func cutDoH(t *testing.T, leaf tls.Certificate) *cutter {
	t.Helper()
	c := &cutter{}
	var s *httptest.Server
	s = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, ok := r.Context().Value(connKey{}).(*tls.Conn)
		if !ok {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		// HTTP/2 runs the handler once the headers are in, so a slow body is still on its way here.
		switch c.mode.Swap(answerIt) {
		case cutOpen:
			time.Sleep(openWhile)
			_ = conn.Close()
			return
		case cutAtOnce:
			_ = conn.Close()
			return
		case cutRaw:
			time.Sleep(openWhile)
			_ = conn.NetConn().Close()
			return
		case closeServer:
			time.Sleep(openWhile)
			_ = s.Config.Close()
			return
		case shutServer:
			go func() {
				ctx, cancel := context.WithTimeout(context.Background(), openWhile)
				defer cancel()
				if s.Config.Shutdown(ctx) != nil {
					_ = s.Config.Close()
				}
			}()
			<-r.Context().Done() // the request stays in flight until the server gives up on it
			return
		}
		began := time.Now()
		body, _ := io.ReadAll(r.Body)
		c.asked.Store(int64(time.Since(began)))
		q := new(dns.Msg)
		if r.ProtoMajor != 2 || q.Unpack(body) != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		wire, _ := answerTo(q).Pack()
		_, _ = w.Write(wire)
	}))
	s.Config.ConnContext = func(ctx context.Context, c net.Conn) context.Context { return context.WithValue(ctx, connKey{}, c) }
	s.EnableHTTP2 = true
	s.TLS = &tls.Config{Certificates: []tls.Certificate{leaf}}
	s.StartTLS()
	t.Cleanup(s.Close)
	c.addr = s.Listener.Addr().String()
	return c
}

func cutDoQ(t *testing.T, leaf tls.Certificate) *cutter {
	t.Helper()
	ep, err := quic.Listen("udp", "127.0.0.1:0", &quic.Config{TLSConfig: &tls.Config{
		Certificates: []tls.Certificate{leaf}, NextProtos: []string{"doq"}, MinVersion: tls.VersionTLS13}})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() {
		cancel()
		x, stop := context.WithTimeout(context.Background(), time.Second)
		defer stop()
		_ = ep.Close(x)
	})
	c := &cutter{addr: ep.LocalAddr().String()}
	serve := func(conn *quic.Conn, st *quic.Stream) {
		switch c.mode.Swap(answerIt) {
		case cutOpen:
			time.Sleep(openWhile)
			conn.Abort(&quic.ConnectionCloseError{})
			return
		case cutAtOnce:
			conn.Abort(&quic.ConnectionCloseError{})
			return
		case refuseLate:
			time.Sleep(openWhile)
			st.StopSending(5)
			st.Reset(5)
			return
		}
		began := time.Now()
		wire, err := readMessage(st)
		if err != nil {
			return
		}
		c.asked.Store(int64(time.Since(began)))
		q := new(dns.Msg)
		if q.Unpack(wire) != nil {
			return
		}
		out, _ := answerTo(q).Pack()
		_, _ = st.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(out))), out...))
		_ = st.Close()
	}
	go func() {
		for {
			conn, err := ep.Accept(ctx)
			if err != nil {
				return
			}
			go func() {
				for {
					st, err := conn.AcceptStream(ctx)
					if err != nil {
						return
					}
					go serve(conn, st)
				}
			}()
		}
	}()
	return c
}

// heldOn is a held client of the cutting server at addr, and a way to ask it and check the row.
func heldOn(t *testing.T, ca, nsHost, nsPort, addr, proto string, slow bool) func(what, outcome string, fresh bool) {
	t.Helper()
	_, port, _ := net.SplitHostPort(addr)
	s := stream{Client: "held", Question: "allowed", Proto: proto, Name: "ok.example.", Type: "A", SNI: testSNI,
		Path: "/tok", Resolve: true, Held: true, Slow: slow}
	a, err := newAsker(plan{CA: ca, NS: []string{nsHost}, Streams: []stream{s}}, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	a.port = func(transport string) string {
		if transport == "udp" {
			return nsPort
		}
		return port
	}
	h := a.asks(s)
	t.Cleanup(h.close)
	return func(what, outcome string, fresh bool) {
		t.Helper()
		r := h.ask(context.Background())
		if r.outcome != outcome || r.fresh != fresh {
			t.Fatalf("%s: %q new=%v, want %q new=%v", what, r.outcome, r.fresh, outcome, fresh)
		}
	}
}

// A connection closed while a question was open on it is a row of its own, and one that only crossed the question, or a
// stream the server refused, is asked again without a word. Mutations caught: the silent retry of every closed connection
// (a drain that cuts a query is invisible), an end of a connection that is timed from when the client got round to it (the
// pause of a slow question counted against the node), a refused DoQ stream counted as a cut, a slow question sent whole.
func TestHeldReportsAConnectionClosedUnderAnOpenQuestion(t *testing.T) {
	ca, leaf := testPKI(t)
	var queries atomic.Int32
	nsHost, nsPort := nameServer(t, &queries)
	for _, tc := range []struct {
		proto  string
		slow   bool
		server func(*testing.T, tls.Certificate) *cutter
	}{
		{"dot", false, cutDoT}, {"doh", false, cutDoH}, {"doh", true, cutDoH}, {"doq", false, cutDoQ}, {"doq", true, cutDoQ},
	} {
		name := tc.proto
		if tc.slow {
			name += " slow"
		}
		t.Run(name, func(t *testing.T) {
			srv := tc.server(t, leaf)
			ask := heldOn(t, ca, nsHost, nsPort, srv.addr, tc.proto, tc.slow)
			ask("the first", "NOERROR", true)
			ask("the second", "NOERROR", false)
			if tc.proto != "dot" && tc.slow != (time.Duration(srv.asked.Load()) >= openFor) {
				t.Errorf("the question took %v to arrive, slow is %v", time.Duration(srv.asked.Load()), tc.slow)
			}
			srv.mode.Store(cutAtOnce)
			ask("a close that crossed the question", "NOERROR", true)
			srv.mode.Store(cutOpen)
			ask("a close under the open question", outCut, false)
			ask("the next question", "NOERROR", true)
			switch tc.proto {
			case "doh":
				srv.mode.Store(cutRaw)
				ask("a socket closed with no close_notify", outCut, false)
				ask("the question after it", "NOERROR", true)
			case "doq":
				srv.mode.Store(refuseLate)
				ask("a stream the server refused", "NOERROR", true)
			}
		})
	}
}

// A node's own server ends a connection with a close_notify and, in a drain that stopped waiting, a GOAWAY before it. Catches:
// an end that is noted only when the raw connection fails to read, which under TLS it does not, so that a drain that cuts a
// held DoH question is asked again without a word.
func TestHeldReportsAServerThatEndedUnderAnOpenQuestion(t *testing.T) {
	ca, leaf := testPKI(t)
	var queries atomic.Int32
	nsHost, nsPort := nameServer(t, &queries)
	for _, tc := range []struct {
		name string
		mode int32
		slow bool
	}{
		{"Close", closeServer, false}, {"Close slow", closeServer, true},
		{"Shutdown then Close", shutServer, false}, {"Shutdown then Close slow", shutServer, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := cutDoH(t, leaf)
			ask := heldOn(t, ca, nsHost, nsPort, srv.addr, "doh", tc.slow)
			ask("the first", "NOERROR", true)
			srv.mode.Store(tc.mode)
			ask("the server ended under the open question", outCut, false)
		})
	}
}

// A slow question is for a held DoH or DoQ stream alone. Mutations caught: a slow DoT stream, which a node's drain answers
// with a close as it may, and a slow stream that opens a connection for every question.
func TestPlanHoldsSlowStreamsToTheirShape(t *testing.T) {
	ok := stream{Client: "slow", Question: "q", Proto: "doh", Name: "n.", Type: "A", SNI: testSNI, Path: "/p", Resolve: true, Held: true, Slow: true}
	for name, edit := range map[string]func(*stream){
		"slow DoT": func(s *stream) { s.Proto = "dot" },
		"not held": func(s *stream) { s.Held = false },
	} {
		p := plan{NS: []string{"127.0.0.1"}, Streams: []stream{ok}}
		if _, err := newAsker(p, time.Second); err != nil {
			t.Fatalf("the good plan: %v", err)
		}
		edit(&p.Streams[0])
		if _, err := newAsker(p, time.Second); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
