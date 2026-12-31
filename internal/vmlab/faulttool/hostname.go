package main

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"sync"
	"time"

	"github.com/miekg/dns"
	"golang.org/x/net/quic"
)

// The clients that are given a hostname (SC 8a.10): a test recursive resolver with default TTL handling, and the reference
// clients that hold one DoH, DoT or DoQ connection. They judge nothing: every answer is a row, with the address it came from.

const (
	outNoResolve = "NORESOLVE" // the resolver had no address for the server name
	// nsTimeout is how long one name server is waited for before the next is asked.
	nsTimeout = 2 * time.Second
	// heldTimeout is the query timeout of a held connection, and heldGiveUp the timeouts in a row after which it reconnects.
	heldTimeout = 2 * time.Second
	heldGiveUp  = 2
	// slowPause is the time between the two parts of a slow question. The held loop asks every second, so a question is open
	// for most of it, and the answer still comes well inside heldTimeout, a retry on a new connection included.
	slowPause = 700 * time.Millisecond
	// openFor is how long after a question left the end of its connection counts as one that came while it was open. Sooner
	// than that the two may have crossed: the server closed a connection it saw as quiet, the client asks again, and the drain
	// rule allows it (SC 8a.6).
	openFor = 200 * time.Millisecond
	// endSettle is how long the end of a DoH connection is waited for once a question on it failed: HTTP/2 may hand the
	// question its error first and close the connection a moment later.
	endSettle = time.Second
)

// resolver is one recursive resolver that every client of the machine shares. It asks the name servers of the zone, keeps an
// answer for exactly its TTL, tries the next server after nsTimeout, and has no other cache rule.
type resolver struct {
	a  *asker
	ns []string
	// now is the clock of the cache; the tests move it.
	now func() time.Time

	mu    sync.Mutex
	cache map[string]cached
	next  int // where the next miss starts, so that every name server is asked in turn
}

type cached struct {
	addr  string
	until time.Time
}

func newResolver(a *asker, ns []string) *resolver {
	return &resolver{a: a, ns: ns, now: time.Now, cache: map[string]cached{}}
}

var errNoAddress = errors.New("no name server gave an address")

// lookup is the address of name. The error says nothing of the name: it identifies an Endpoint.
func (r *resolver) lookup(ctx context.Context, name string) (string, error) {
	r.mu.Lock()
	c, ok := r.cache[name]
	first := r.next
	if !ok || !r.now().Before(c.until) {
		r.next++
	}
	r.mu.Unlock()
	if ok && r.now().Before(c.until) {
		return c.addr, nil
	}
	for i := range r.ns {
		server := r.ns[(first+i)%len(r.ns)]
		q := new(dns.Msg)
		q.SetQuestion(dns.Fqdn(name), dns.TypeA)
		q.SetEdns0(1232, false)
		one, cancel := context.WithTimeout(ctx, nsTimeout)
		// The TTL counts from when the question left, so that an answer is never kept longer than the server meant.
		asked := r.now()
		m, err := r.a.overUDP(one, stream{Server: server}, net.JoinHostPort(server, r.a.port("udp")), q)
		cancel()
		if err != nil || m.Rcode != dns.RcodeSuccess {
			continue
		}
		for _, rr := range m.Answer {
			if x, ok := rr.(*dns.A); ok {
				addr := x.A.String()
				r.mu.Lock()
				r.cache[name] = cached{addr: addr, until: asked.Add(time.Duration(x.Hdr.Ttl) * time.Second)}
				r.mu.Unlock()
				return addr, nil
			}
		}
	}
	return "", errNoAddress
}

// heldStream is one reference client: one connection, asked again and again. It reconnects after heldGiveUp timeouts in a
// row, and, when the server closed the connection (a drain does), asks the same question again on a new one, as a client that
// got a GOAWAY, a FIN or a CONNECTION_CLOSE between two queries does: the drain rule promises it no failed query. A
// connection closed while a question was open on it is reported as CUT and not asked again, because that the drain rule
// forbids: it closes only at a moment with no query in flight.
type heldStream struct {
	a *asker
	s stream

	timeouts int
	server   string // of the open connection

	dot  *dns.Conn
	quic *quic.Conn
	done func() // closes the QUIC connection and its socket
	doh  *http.Transport
	// on is the connection the last DoH question went over.
	on *watched
}

// watched notes when one DoH connection ended: its first failed read or its close, whichever comes first. HTTP/2 may hand the
// error to the question only once the body it is still sending is done, so the time is taken from the connection and not from
// the error. The close is needed as well as the read: a TLS server says goodbye with a close_notify, which the socket under
// TLS reads as ordinary bytes, and HTTP/2 then closes the connection without reading it again. HTTP/2 also closes on its own
// account (an idle connection, one the server sent a GOAWAY on), but not one with a question open on it.
type watched struct {
	net.Conn
	once sync.Once
	at   time.Time     // of the end; written before over is closed
	over chan struct{} // closed at the end
}

func (w *watched) end() {
	w.once.Do(func() {
		w.at = time.Now()
		close(w.over)
	})
}

func (w *watched) Read(p []byte) (int, error) {
	n, err := w.Conn.Read(p)
	if err != nil {
		w.end()
	}
	return n, err
}

func (w *watched) Close() error {
	w.end()
	return w.Conn.Close()
}

// endedWithin is when the connection ended, waiting at most d for the end; false when it is still up.
func (w *watched) endedWithin(d time.Duration) (time.Time, bool) {
	select {
	case <-w.over:
		return w.at, true
	case <-time.After(d):
		return time.Time{}, false
	}
}

// cut reports that err came of a connection that ended while the question sent at sent was open on it. DoT and DoQ read
// while they wait, so the error comes as the connection ends; a reset of one DoQ stream is not the end of a connection, and
// a node that takes no new query answers with one.
func (h *heldStream) cut(err error, sent time.Time) bool {
	if h.s.Proto == "doh" {
		if h.on == nil {
			return false
		}
		at, ended := h.on.endedWithin(endSettle)
		return ended && at.Sub(sent) >= h.a.open
	}
	var reset quic.StreamError
	return !errors.As(err, &reset) && time.Since(sent) >= h.a.open
}

func (h *heldStream) close() {
	switch {
	case h.dot != nil:
		_ = h.dot.Close()
	case h.quic != nil:
		h.done()
	case h.doh != nil:
		h.doh.CloseIdleConnections()
	}
	h.dot, h.quic, h.doh, h.done, h.on = nil, nil, nil, nil, nil
}

func (h *heldStream) ask(ctx context.Context) row {
	q := new(dns.Msg)
	q.SetQuestion(dns.Fqdn(h.s.Name), queryType(h.s.Type))
	q.SetEdns0(1232, false)
	sent := time.Now()
	r, fresh, err := h.once(ctx, q.Copy())
	cut := false
	// A closed connection that was already open is not a failed query, unless the question was open on it when it closed:
	// the same question goes on a new one.
	if err != nil && !fresh && classify(err) != outTimeout && ctx.Err() == nil {
		if cut = h.cut(err, sent); !cut {
			h.close()
			r, fresh, err = h.once(ctx, q.Copy())
		}
	}
	out := row{at: time.Now(), server: h.server, outcome: "", answer: "-", fresh: fresh}
	if out.server == "" {
		out.server = "-"
	}
	if err != nil {
		out.outcome = classify(err)
		if errors.Is(err, errNoAddress) {
			out.outcome = outNoResolve
		}
		if cut {
			out.outcome = outCut
		}
		if out.outcome == outTimeout {
			h.timeouts++
		}
		if out.outcome != outTimeout || h.timeouts >= heldGiveUp {
			h.close()
			h.timeouts, h.server = 0, ""
		}
		return out
	}
	h.timeouts = 0
	name, known := dns.RcodeToString[r.Rcode]
	if !known {
		name = outError
	}
	out.outcome, out.answer = name, first(r)
	return out
}

// once asks over the open connection, opening one when there is none. fresh says that this question opened it.
func (h *heldStream) once(ctx context.Context, q *dns.Msg) (*dns.Msg, bool, error) {
	ctx, cancel := context.WithTimeout(ctx, h.a.held)
	defer cancel()
	switch h.s.Proto {
	case "doh":
		return h.overDoH(ctx, q)
	case "doq":
		return h.overDoQ(ctx, q)
	}
	return h.overDoT(ctx, q)
}

// target resolves the server name for a new connection.
func (h *heldStream) target(ctx context.Context, transport string) (string, error) {
	addr, err := h.a.resolver.lookup(ctx, h.s.SNI)
	if err != nil {
		h.server = ""
		return "", err
	}
	h.server = addr
	return net.JoinHostPort(addr, h.a.port(transport)), nil
}

func (h *heldStream) overDoT(ctx context.Context, q *dns.Msg) (*dns.Msg, bool, error) {
	fresh := h.dot == nil
	if fresh {
		addr, err := h.target(ctx, "dot")
		if err != nil {
			return nil, true, err
		}
		d := tls.Dialer{NetDialer: dialer("tcp", h.s.Source), Config: h.a.tls(h.s.SNI, "dot")}
		c, err := d.DialContext(ctx, "tcp", addr)
		if err != nil {
			return nil, true, err
		}
		h.dot = &dns.Conn{Conn: c}
	}
	deadline, _ := ctx.Deadline()
	if err := h.dot.SetDeadline(deadline); err != nil {
		return nil, fresh, err
	}
	if err := h.dot.WriteMsg(q); err != nil {
		return nil, fresh, err
	}
	for {
		r, err := h.dot.ReadMsg()
		if err != nil {
			return nil, fresh, err
		}
		// An answer that came after its question was given up is read and dropped.
		if r.Id == q.Id {
			return r, fresh, nil
		}
	}
}

func (h *heldStream) overDoQ(ctx context.Context, q *dns.Msg) (*dns.Msg, bool, error) {
	fresh := h.quic == nil
	if fresh {
		addr, err := h.target(ctx, "doq")
		if err != nil {
			return nil, true, err
		}
		conn, done, err := h.a.dialQUIC(ctx, h.s, addr, "doq")
		if err != nil {
			return nil, true, err
		}
		h.quic, h.done = conn, done
	}
	q.Id = 0
	wire, err := q.Pack()
	if err != nil {
		return nil, fresh, err
	}
	st, err := h.quic.NewStream(ctx)
	if err != nil {
		return nil, fresh, err
	}
	st.SetReadContext(ctx)
	st.SetWriteContext(ctx)
	// The answer is read while the question is sent, so that an end of the connection between its two parts is seen then and
	// not after the pause. One goroutine reads and this one writes, which a quic.Stream allows.
	got := make(chan doqAnswer, 1)
	go func() {
		body, err := readMessage(st)
		got <- doqAnswer{body, err}
	}()
	msg := append(binary.BigEndian.AppendUint16(nil, uint16(len(wire))), wire...)
	if h.s.Slow {
		half := len(msg) / 2
		if _, err := st.Write(msg[:half]); err != nil {
			return nil, fresh, err
		}
		if err := st.Flush(); err != nil {
			return nil, fresh, err
		}
		select {
		case a := <-got: // the server ended the stream or the connection before the question was whole
			r, err := a.message()
			return r, fresh, err
		case <-time.After(h.a.pause):
		}
		msg = msg[half:]
	}
	if _, err := st.Write(msg); err != nil {
		// The reader has the reason: a refusal resets the stream, a close ends the connection.
		if a := <-got; a.err != nil {
			err = a.err
		}
		return nil, fresh, err
	}
	st.CloseWrite()
	a := <-got
	if a.err == nil {
		st.CloseRead()
	}
	r, err := a.message()
	return r, fresh, err
}

type doqAnswer struct {
	body []byte
	err  error
}

func (a doqAnswer) message() (*dns.Msg, error) {
	if a.err != nil {
		return nil, a.err
	}
	return unpack(a.body)
}

// readMessage reads one message behind its length.
func readMessage(r io.Reader) ([]byte, error) {
	var n [2]byte
	if _, err := io.ReadFull(r, n[:]); err != nil {
		return nil, err
	}
	body := make([]byte, binary.BigEndian.Uint16(n[:]))
	if _, err := io.ReadFull(r, body); err != nil {
		return nil, err
	}
	return body, nil
}

func (h *heldStream) overDoH(ctx context.Context, q *dns.Msg) (*dns.Msg, bool, error) {
	if h.doh == nil {
		h.doh = &http.Transport{
			TLSClientConfig: &tls.Config{ServerName: h.s.SNI, RootCAs: h.a.roots, MinVersion: tls.VersionTLS12},
			// The transport dials again by itself after a GOAWAY, and then asks the resolver again like any new connection.
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				addr, err := h.target(ctx, "doh")
				if err != nil {
					return nil, err
				}
				c, err := dialer("tcp", h.s.Source).DialContext(ctx, "tcp", addr)
				if err != nil {
					return nil, err
				}
				return &watched{Conn: c, over: make(chan struct{})}, nil
			},
			ForceAttemptHTTP2: true,
			MaxConnsPerHost:   1,
			Proxy:             nil,
		}
	}
	// The connection the request went over says whether it was new and where it went.
	fresh, server := false, ""
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{GotConn: func(i httptrace.GotConnInfo) {
		fresh = !i.Reused
		if t, ok := i.Conn.(*tls.Conn); ok {
			h.on, _ = t.NetConn().(*watched)
		}
		if host, _, err := net.SplitHostPort(i.Conn.RemoteAddr().String()); err == nil {
			server = host
		}
	}})
	pause := time.Duration(0)
	if h.s.Slow {
		pause = h.a.pause
	}
	r, err := h.a.doh(ctx, h.doh, h.s, q, pause)
	if server != "" {
		h.server = server
	} else {
		fresh = true // no connection was got: a new one was being made
	}
	return r, fresh, err
}
