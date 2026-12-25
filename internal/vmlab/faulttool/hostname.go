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
// got a GOAWAY, a FIN or a CONNECTION_CLOSE between two queries does: the drain rule promises it no failed query.
type heldStream struct {
	a *asker
	s stream

	timeouts int
	server   string // of the open connection

	dot  *dns.Conn
	quic *quic.Conn
	done func() // closes the QUIC connection and its socket
	doh  *http.Transport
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
	h.dot, h.quic, h.doh, h.done = nil, nil, nil, nil
}

func (h *heldStream) ask(ctx context.Context) row {
	q := new(dns.Msg)
	q.SetQuestion(dns.Fqdn(h.s.Name), queryType(h.s.Type))
	q.SetEdns0(1232, false)
	r, fresh, err := h.once(ctx, q.Copy())
	// A closed connection that was already open is not a failed query: the same question goes on a new one.
	if err != nil && !fresh && classify(err) != outTimeout && ctx.Err() == nil {
		h.close()
		r, fresh, err = h.once(ctx, q.Copy())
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
	if _, err := st.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(wire))), wire...)); err != nil {
		return nil, fresh, err
	}
	st.CloseWrite()
	var n [2]byte
	if _, err := io.ReadFull(st, n[:]); err != nil {
		return nil, fresh, err
	}
	body := make([]byte, binary.BigEndian.Uint16(n[:]))
	if _, err := io.ReadFull(st, body); err != nil {
		return nil, fresh, err
	}
	st.CloseRead()
	r, err := unpack(body)
	return r, fresh, err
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
				return dialer("tcp", h.s.Source).DialContext(ctx, "tcp", addr)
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
		if host, _, err := net.SplitHostPort(i.Conn.RemoteAddr().String()); err == nil {
			server = host
		}
	}})
	r, err := h.a.doh(ctx, h.doh, h.s, q)
	if server != "" {
		h.server = server
	} else {
		fresh = true // no connection was got: a new one was being made
	}
	return r, fresh, err
}
