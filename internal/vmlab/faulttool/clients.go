package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
	"golang.org/x/net/quic"
)

// The clients ask one question over one listener, again and again, each on a new connection, so that every row says whether
// that listener answers now. A row is the series of p6-ops 11.6.1; the judge reads it and nothing here decides anything.

type plan struct {
	CA string `json:"ca"` // the certificates of the zone's CA, PEM
	// Cookie is a client cookie of 16 hex digits that every question carries, over every transport: a canary of the scenario
	// secrecy. Empty leaves the cookies to the resolver behaviour of UDP.
	Cookie string `json:"cookie"`
	// NS are the addresses of the zone's name servers, which the test resolver of hostname.go asks.
	NS      []string `json:"ns"`
	Streams []stream `json:"streams"`
}

// stream is one client asking one question over one protocol. Client, Proto, Server and Question are the words of the row;
// the rest is how to ask. SNI and Path identify an Endpoint and are never written anywhere.
type stream struct {
	Client   string `json:"client"`
	Question string `json:"question"`
	Proto    string `json:"proto"`  // udp, tcp, dot, doh, doq, doh3, free-udp, free-tcp
	Server   string `json:"server"` // an address of the node
	Name     string `json:"name"`   // "{n}" is replaced by a new label every time
	Type     string `json:"type"`   // A or NS
	SNI      string `json:"sni"`
	Path     string `json:"path"`
	Source   string `json:"source"` // the address to send from, or empty
	// Resolve takes the server from the test resolver's answer for SNI, as a client that is given a hostname does; Server is
	// then empty. Held keeps one connection and reconnects only when it must (SC 8a.10, the reference clients).
	Resolve bool `json:"resolve"`
	Held    bool `json:"held"`
	// Slow sends each question of a held DoH or DoQ stream in two parts, a pause apart, so that for most of each second a
	// question is open on the connection. Without it a connection closed under an open question is almost never seen: the
	// answers come in a millisecond. There is no slow DoT: a node drops a frame that is still arriving when its drain takes
	// the connection, and then closes it, which the client answers by asking again (RFC 7766 6.2), so it would be counted
	// against a node that did what it promised.
	Slow bool `json:"slow"`
	// AnyName checks the chain of the node's certificate against the CA and not its name, and reports the HTTP status of a
	// refusal (HTTP421): an old client that asks a node by a name outside the zones. Plain TLS would end every such question
	// in the same TLSERR, whatever the node does with it.
	AnyName bool `json:"any_name"`
}

// The outcome words beside the rcode names of dns.RcodeToString.
const (
	outTimeout = "TIMEOUT"
	outClosed  = "CLOSED" // nothing listens, or the connection was reset
	outTLS     = "TLSERR"
	outTC      = "TC" // truncated over UDP even with the server's cookie
	outError   = "ERROR"
	outUnread  = "unread" // the question could not be asked at all, which proves nothing
	outCut     = "CUT"    // the server closed a held connection while a question was open on it
)

// wellKnownPort is the port of a transport of a stream, or empty for a word that is none.
func wellKnownPort(transport string) string {
	switch transport {
	case "udp", "tcp":
		return "53"
	case "dot", "doq":
		return "853"
	case "doh", "doh3":
		return "443"
	}
	return ""
}

// queryType is the record type a stream asks for, or 0 for a word that is none.
func queryType(name string) uint16 {
	switch name {
	case "A":
		return dns.TypeA
	case "NS":
		return dns.TypeNS
	}
	return 0
}

func (s stream) transport() string { return strings.TrimPrefix(s.Proto, "free-") }

type asker struct {
	roots   *x509.CertPool
	timeout time.Duration
	port    func(transport string) string // the tests serve on ports of their own

	// held is the query timeout of a held connection, pause the time between the two parts of a slow question, and open how
	// long after a question left the end of its connection counts as one under an open question.
	held, pause, open time.Duration
	resolver          *resolver

	mu      sync.Mutex
	cookies map[string]cookie // by source and server: what a resolver keeps

	client string          // the client cookie of the plan
	seen   map[string]bool // the server cookies that came back for it
	once   bool            // every stream asks one time
}

type cookie struct{ client, server string }

func newAsker(p plan, timeout time.Duration) (*asker, error) {
	a := &asker{timeout: timeout, held: heldTimeout, pause: slowPause, open: openFor, cookies: map[string]cookie{}, port: wellKnownPort}
	if len(p.Streams) == 0 {
		return nil, errors.New("the plan has no stream")
	}
	for i, s := range p.Streams {
		if wellKnownPort(s.transport()) == "" || queryType(s.Type) == 0 || s.Client == "" || s.Question == "" || (s.Server == "") != s.Resolve || s.Name == "" {
			return nil, fmt.Errorf("stream %d of the plan is incomplete", i)
		}
		if s.Resolve && (len(p.NS) == 0 || s.SNI == "") {
			return nil, fmt.Errorf("stream %d of the plan is resolved and has no name server or server name", i)
		}
		if s.Held && (!s.Resolve || (s.Proto != "dot" && s.Proto != "doh" && s.Proto != "doq")) {
			return nil, fmt.Errorf("stream %d of the plan is held, which only a resolved DoT, DoH or DoQ stream can be", i)
		}
		if s.Slow && (!s.Held || (s.Proto != "doh" && s.Proto != "doq")) {
			return nil, fmt.Errorf("stream %d of the plan is slow, which only a held DoH or DoQ stream can be", i)
		}
		switch s.transport() {
		case "dot", "doq":
			if s.SNI == "" {
				return nil, fmt.Errorf("stream %d of the plan has no server name", i)
			}
		case "doh", "doh3":
			if s.SNI == "" || !strings.HasPrefix(s.Path, "/") {
				return nil, fmt.Errorf("stream %d of the plan has no server name or path", i)
			}
		}
	}
	a.resolver = newResolver(a, p.NS)
	if p.Cookie != "" {
		if b, err := hex.DecodeString(p.Cookie); err != nil || len(b) != 8 {
			return nil, errors.New("the cookie of the plan is not 16 hex digits")
		}
		a.client, a.seen = strings.ToLower(p.Cookie), map[string]bool{}
	}
	if p.CA != "" {
		a.roots = x509.NewCertPool()
		if !a.roots.AppendCertsFromPEM([]byte(p.CA)) {
			return nil, errors.New("the CA of the plan holds no certificate")
		}
	}
	return a, nil
}

// loop asks every stream every interval until ctx ends. Each row is one write, so a kill leaves no half row.
func (a *asker) loop(ctx context.Context, streams []stream, interval time.Duration, out io.Writer) error {
	var (
		wg    sync.WaitGroup
		mu    sync.Mutex
		wrote error
	)
	for _, s := range streams {
		wg.Add(1)
		go func() {
			defer wg.Done()
			tick := time.NewTicker(interval)
			defer tick.Stop()
			next := a.asks(s)
			defer next.close()
			for ctx.Err() == nil {
				r := next.ask(ctx)
				if ctx.Err() != nil {
					return // cut short by the end of the run, not by the node
				}
				fresh := "0"
				if r.fresh {
					fresh = "1"
				}
				line := fmt.Sprintf("%.3f\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
					float64(r.at.UnixMilli())/1000, s.Client, s.Proto, r.server, s.Question, r.outcome, r.answer, fresh)
				mu.Lock()
				_, err := io.WriteString(out, line)
				if err != nil && wrote == nil {
					wrote = err
				}
				mu.Unlock()
				if a.once {
					return
				}
				select {
				case <-tick.C:
				case <-ctx.Done():
				}
			}
		}()
	}
	wg.Wait()
	// The server cookies are for the caller that searches for them; a line that starts with # is no row of the series.
	for server := range a.seen {
		if _, err := fmt.Fprintf(out, "#cookie\t%s\n", server); err != nil && wrote == nil {
			wrote = err
		}
	}
	if wrote != nil {
		return fmt.Errorf("writing the series: %w", wrote)
	}
	return nil
}

// row is what one question of a stream came to.
type row struct {
	at              time.Time
	server          string
	outcome, answer string
	fresh           bool // asked over a connection opened for this question
}

// asking is how one stream asks, with whatever it keeps between two questions.
type asking interface {
	ask(ctx context.Context) row
	close()
}

func (a *asker) asks(s stream) asking {
	if s.Held {
		return &heldStream{a: a, s: s}
	}
	return &newStream{a: a, s: s}
}

// newStream opens a connection for every question.
type newStream struct {
	a *asker
	s stream
}

func (*newStream) close() {}

func (n *newStream) ask(ctx context.Context) row {
	s, at := n.s, time.Now()
	if !s.Resolve {
		outcome, answer := n.a.ask(ctx, s)
		return row{at: at, server: s.Server, outcome: outcome, answer: answer, fresh: true}
	}
	addr, err := n.a.resolver.lookup(ctx, s.SNI)
	if err != nil {
		return row{at: time.Now(), server: "-", outcome: outNoResolve, answer: "-", fresh: true}
	}
	s.Server = addr
	outcome, answer := n.a.ask(ctx, s)
	// A hostname client is stamped when its answer came: the time from a kill to the first answer from the fallback is what
	// SC 8a.10 bounds.
	return row{at: time.Now(), server: addr, outcome: outcome, answer: answer, fresh: true}
}

func randomLabel() string {
	var b [6]byte
	_, _ = rand.Read(b[:])
	return "u" + hex.EncodeToString(b[:])
}

// ask asks once and says what came back in the two words of a row.
func (a *asker) ask(ctx context.Context, s stream) (outcome, answer string) {
	ctx, cancel := context.WithTimeout(ctx, a.timeout)
	defer cancel()
	q := new(dns.Msg)
	q.SetQuestion(dns.Fqdn(strings.ReplaceAll(s.Name, "{n}", randomLabel())), queryType(s.Type))
	q.SetEdns0(1232, false)
	addr := net.JoinHostPort(s.Server, a.port(s.transport()))
	var (
		r   *dns.Msg
		err error
	)
	// overUDP sets the cookie itself, as a resolver does; the other transports carry the canary cookie when the plan has one.
	key := s.Source + " " + s.Server
	if a.client != "" && s.transport() != "udp" {
		a.mu.Lock()
		server := a.cookies[key].server
		a.mu.Unlock()
		q.IsEdns0().Option = []dns.EDNS0{&dns.EDNS0_COOKIE{Code: dns.EDNS0COOKIE, Cookie: a.client + server}}
	}
	switch s.transport() {
	case "udp":
		r, err = a.overUDP(ctx, s, addr, q)
	case "tcp":
		c := &dns.Client{Net: "tcp", Dialer: dialer("tcp", s.Source), Timeout: a.timeout}
		r, _, err = c.ExchangeContext(ctx, q, addr)
	case "dot":
		c := &dns.Client{Net: "tcp-tls", Dialer: dialer("tcp", s.Source), Timeout: a.timeout, TLSConfig: a.tlsOf(s, "dot")}
		r, _, err = c.ExchangeContext(ctx, q, addr)
	case "doh":
		r, err = a.overHTTPS(ctx, s, addr, q)
	case "doq":
		r, err = a.overQUIC(ctx, s, addr, q)
	case "doh3":
		r, err = a.overHTTP3(ctx, s, addr, q)
	}
	if err != nil {
		var refused statusError
		if s.AnyName && errors.As(err, &refused) {
			return "HTTP" + strconv.Itoa(int(refused)), "-"
		}
		return classify(err), "-"
	}
	a.note(r)
	if r.Truncated {
		return outTC, "-"
	}
	name, known := dns.RcodeToString[r.Rcode]
	if !known {
		name = fmt.Sprintf("RCODE%d", r.Rcode)
	}
	return name, first(r)
}

// note keeps the server cookie of a reply to the canary cookie.
func (a *asker) note(r *dns.Msg) {
	if a.client == "" {
		return
	}
	if server := serverCookie(r, a.client); server != "" {
		a.mu.Lock()
		a.seen[server] = true
		a.mu.Unlock()
	}
}

// first is the first record of the answer that the question types of the plan can ask for.
func first(r *dns.Msg) string {
	for _, rr := range r.Answer {
		switch x := rr.(type) {
		case *dns.A:
			return x.A.String()
		case *dns.NS:
			return strings.ToLower(x.Ns)
		}
	}
	return "-"
}

// classify turns an error into a word. The text of the error is dropped: it can hold the server name.
func classify(err error) string {
	var (
		ne      net.Error
		unknown x509.UnknownAuthorityError
		host    x509.HostnameError
	)
	text := err.Error()
	switch {
	case strings.Contains(text, "assign requested address") || strings.Contains(text, "address already in use"):
		return outUnread
	case errors.As(err, &unknown) || errors.As(err, &host) || strings.Contains(text, "failed to verify certificate"):
		return outTLS
	case errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &ne) && ne.Timeout()):
		return outTimeout
	case strings.Contains(text, "connection refused") || strings.Contains(text, "connection reset") || errors.Is(err, io.EOF) ||
		errors.Is(err, io.ErrUnexpectedEOF) || strings.Contains(text, "actively refused") || strings.Contains(text, "forcibly closed"):
		return outClosed
	}
	return outError
}

func dialer(network, source string) *net.Dialer {
	d := &net.Dialer{}
	if ip := net.ParseIP(source); ip != nil {
		if network == "udp" {
			d.LocalAddr = &net.UDPAddr{IP: ip}
		} else {
			d.LocalAddr = &net.TCPAddr{IP: ip}
		}
	}
	return d
}

func (a *asker) tls(sni, proto string) *tls.Config {
	return &tls.Config{ServerName: sni, RootCAs: a.roots, NextProtos: []string{proto}, MinVersion: tls.VersionTLS13}
}

func (a *asker) tlsOf(s stream, proto string) *tls.Config { return a.named(s, a.tls(s.SNI, proto)) }

// named is c as the stream wants the certificate judged: by chain and name, or with any_name by chain alone.
func (a *asker) named(s stream, c *tls.Config) *tls.Config {
	if !s.AnyName {
		return c
	}
	roots := a.roots
	// The library's own check is by name and cannot be told to leave the name out, so the chain is checked here instead.
	c.InsecureSkipVerify = true
	c.VerifyConnection = func(cs tls.ConnectionState) error {
		if len(cs.PeerCertificates) == 0 {
			return errors.New("no certificate")
		}
		opts := x509.VerifyOptions{Roots: roots, Intermediates: x509.NewCertPool()}
		for _, ic := range cs.PeerCertificates[1:] {
			opts.Intermediates.AddCert(ic)
		}
		_, err := cs.PeerCertificates[0].Verify(opts)
		return err
	}
	return c
}

// statusError is a DoH answer that is not 200.
type statusError int

func (e statusError) Error() string { return "HTTP status " + strconv.Itoa(int(e)) }

// overUDP asks as a resolver that keeps DNS cookies does (RFC 7873): the node answers a UDP claim it has not validated with
// TC, and the same question with the server cookie from that answer is answered in full. It stays on UDP, so a row of the UDP
// listener is never the TCP listener's answer.
func (a *asker) overUDP(ctx context.Context, s stream, addr string, q *dns.Msg) (*dns.Msg, error) {
	key := s.Source + " " + s.Server
	a.mu.Lock()
	c, ok := a.cookies[key]
	if !ok {
		var b [8]byte
		_, _ = rand.Read(b[:])
		c = cookie{client: hex.EncodeToString(b[:])}
		if a.client != "" {
			c.client = a.client
		}
		a.cookies[key] = c
	}
	a.mu.Unlock()

	cl := &dns.Client{Net: "udp", Dialer: dialer("udp", s.Source), Timeout: a.timeout, UDPSize: 1232}
	once := func(server string) (*dns.Msg, string, error) {
		m := q.Copy()
		m.IsEdns0().Option = []dns.EDNS0{&dns.EDNS0_COOKIE{Code: dns.EDNS0COOKIE, Cookie: c.client + server}}
		r, _, err := cl.ExchangeContext(ctx, m, addr)
		if err != nil {
			return nil, "", err
		}
		got := ""
		if opt := r.IsEdns0(); opt != nil {
			for _, o := range opt.Option {
				if ck, ok := o.(*dns.EDNS0_COOKIE); ok && len(ck.Cookie) > 16 && strings.HasPrefix(ck.Cookie, c.client) {
					got = ck.Cookie[16:]
				}
			}
		}
		return r, got, nil
	}
	r, server, err := once(c.server)
	if err == nil && server != "" && server != c.server && (r.Truncated || r.Rcode == dns.RcodeBadCookie) {
		r, server, err = once(server)
	}
	if err == nil && server != "" {
		a.mu.Lock()
		a.cookies[key] = cookie{client: c.client, server: server}
		a.mu.Unlock()
	}
	return r, err
}

func (a *asker) overHTTPS(ctx context.Context, s stream, addr string, q *dns.Msg) (*dns.Msg, error) {
	tr := &http.Transport{
		TLSClientConfig: a.named(s, &tls.Config{ServerName: s.SNI, RootCAs: a.roots, MinVersion: tls.VersionTLS12}),
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return dialer("tcp", s.Source).DialContext(ctx, network, addr)
		},
		ForceAttemptHTTP2: true,
		DisableKeepAlives: true,
		Proxy:             nil,
	}
	defer tr.CloseIdleConnections()
	return a.doh(ctx, tr, s, q, 0)
}

// doh is one POST of RFC 8484 over tr. With a pause the body goes in two parts, that far apart.
func (a *asker) doh(ctx context.Context, tr *http.Transport, s stream, q *dns.Msg, pause time.Duration) (*dns.Msg, error) {
	q.Id = 0
	wire, err := q.Pack()
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+s.SNI+s.Path, bytes.NewReader(wire))
	if err != nil {
		return nil, errors.New("the request cannot be built")
	}
	if pause > 0 {
		// GetBody lets HTTP/2 send the question again on a new connection when a GOAWAY says it was never taken. Without it
		// that ordinary crossing would be an error, half a pause after the question left.
		body := func() (io.ReadCloser, error) {
			return io.NopCloser(&halves{rest: wire, pause: pause, done: ctx.Done()}), nil
		}
		req.Body, _ = body()
		req.GetBody = body
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")
	res, err := tr.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, statusError(res.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, 65536))
	if err != nil {
		return nil, err
	}
	return unpack(body)
}

// halves gives rest in two reads with a pause before the second.
type halves struct {
	rest  []byte
	pause time.Duration
	done  <-chan struct{}
	reads int
}

func (h *halves) Read(p []byte) (int, error) {
	if len(h.rest) == 0 {
		return 0, io.EOF
	}
	n := len(h.rest)
	switch h.reads {
	case 0:
		n = (n + 1) / 2
	case 1:
		select {
		case <-time.After(h.pause):
		case <-h.done:
			return 0, context.Canceled
		}
	}
	h.reads++
	n = copy(p, h.rest[:n])
	h.rest = h.rest[n:]
	return n, nil
}

func unpack(b []byte) (*dns.Msg, error) {
	r := new(dns.Msg)
	if err := r.Unpack(b); err != nil {
		return nil, errors.New("the answer is no DNS message")
	}
	return r, nil
}

// dialQUIC opens one QUIC connection from an endpoint of its own. done closes both.
func (a *asker) dialQUIC(ctx context.Context, s stream, addr, proto string) (*quic.Conn, func(), error) {
	local := ":0"
	if s.Source != "" {
		local = net.JoinHostPort(s.Source, "0")
	}
	cfg := &quic.Config{TLSConfig: a.tlsOf(s, proto), HandshakeTimeout: a.timeout}
	ep, err := quic.Listen("udp", local, cfg)
	if err != nil {
		return nil, nil, fmt.Errorf("opening a socket: %w", err)
	}
	closeEndpoint := func() {
		c, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		defer cancel()
		_ = ep.Close(c)
	}
	conn, err := ep.Dial(ctx, "udp", addr, cfg)
	if err != nil {
		closeEndpoint()
		return nil, nil, err
	}
	return conn, func() { conn.Abort(nil); closeEndpoint() }, nil
}

// overQUIC is DNS over QUIC (RFC 9250): one question on a stream of its own, each message behind its length.
func (a *asker) overQUIC(ctx context.Context, s stream, addr string, q *dns.Msg) (*dns.Msg, error) {
	q.Id = 0
	wire, err := q.Pack()
	if err != nil {
		return nil, err
	}
	conn, done, err := a.dialQUIC(ctx, s, addr, "doq")
	if err != nil {
		return nil, err
	}
	defer done()
	st, err := conn.NewStream(ctx)
	if err != nil {
		return nil, err
	}
	st.SetReadContext(ctx)
	st.SetWriteContext(ctx)
	if _, err := st.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(wire))), wire...)); err != nil {
		return nil, err
	}
	st.CloseWrite()
	var n [2]byte
	if _, err := io.ReadFull(st, n[:]); err != nil {
		return nil, err
	}
	body := make([]byte, binary.BigEndian.Uint16(n[:]))
	if _, err := io.ReadFull(st, body); err != nil {
		return nil, err
	}
	return unpack(body)
}
