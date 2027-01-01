// Command adoptdns is the client of the VM lab's scenario adopt (p7-panel-convert 11, scenario V): it asks every node of the
// plan, over plain DNS, DoT and DoH, a blocked and an allowed name of the customer's Endpoint, once a second each, for as long
// as a case runs, and writes what came back. It is a lab tool: it is in no release and judges nothing.
//
//	adoptdns --case NAME [--interval 1s] [--for 5h] [--once] < plan.json >> dns.tsv
//
// A plan may also ask for the kind cat, a name the loaded catalogue blocks, and give a node a free address, which adds the
// stream free/ok of the free DNS; the scenario nodesfirst does both, adopt neither. It may name further kinds too, names under
// KIND.SUFFIX whose answer changes with what the run does to the nodes: the scenario firstcat asks svc, gov and red.
//
// Each row is SECONDS<TAB>NODE<TAB>PROTO<TAB>KIND<TAB>NAME<TAB>RCODE<TAB>ANSWER. Every name is asked once, so that the
// analytics rows of the window can be matched to the questions one to one. A question is asked once too: a UDP answer with
// TC set is asked again over TCP, as a resolver does, and nothing else is retried, since a lost answer is what is looked for.
// A question with no answer has a row on standard error too, with the class of the failure and how long it took.
//
// The plan holds the Endpoint's server name and DoH path, which identify it, so it comes on standard input and never on the
// command line, and no row or error holds either.
package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
)

type plan struct {
	// CA is the zone CA of the panel, in PEM: the DoT and DoH certificates of a node are checked against it, as a client of the
	// service does.
	CA  string `json:"ca"`
	SNI string `json:"sni"`
	// Path is the path of the Endpoint's DoH URL, "/" and its token: the secret that identifies the Endpoint over DoH.
	Path   string `json:"path"`
	Suffix string `json:"suffix"`
	// Source is the claimed address plain DNS is sent from, which is what identifies the Endpoint there.
	Source string     `json:"source"`
	Nodes  []planNode `json:"nodes"`
	// Catalog adds the kind cat: names under cat.SUFFIX, which a filter of the loaded catalogue blocks.
	Catalog bool `json:"catalog,omitempty"`
	// Extra are further kinds, each asked like blk and ok: names under KIND.SUFFIX.
	Extra []string `json:"extra,omitempty"`
}

type planNode struct {
	Name string `json:"name"`
	Addr string `json:"addr"`
	// Free is the node's free DNS address, or empty. It is asked from any source, as a stranger asks it.
	Free string `json:"free,omitempty"`
}

const (
	kindBlocked = "blk"
	kindAllowed = "ok"
	kindCatalog = "cat"
	// protoFree is the stream of the free address: plain DNS with no identity, so its names have a label of their own and
	// are no rows of the customer's analytics.
	protoFree = "free"
)

// extraKind is what a further kind of a plan may be: one label of a name, so that it cannot split a row or a name.
var extraKind = regexp.MustCompile(`^[a-z]{1,12}$`)

// ports are where a node takes plain DNS, DoT and DoH.
type ports struct{ plain, dot, doh int }

type prober struct {
	plan  plan
	label string
	roots *x509.CertPool
	// ports are 53, 853 and 443; the tests listen elsewhere.
	ports   ports
	timeout time.Duration
	now     func() time.Time

	mu        sync.Mutex
	out, errs io.Writer
}

// The script ends it by killing it: every row is written whole and at once, and a question still in flight has no row.
func main() {
	os.Exit(run(context.Background(), os.Args[1:], os.Stdin, os.Stdout, os.Stderr, ports{plain: 53, dot: 853, doh: 443}))
}

func run(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer, at ports) int {
	fs := flag.NewFlagSet("adoptdns", flag.ContinueOnError)
	fs.SetOutput(stderr)
	label := fs.String("case", "", "the label of the names asked")
	interval := fs.Duration("interval", time.Second, "between two questions of one stream")
	length := fs.Duration("for", 5*time.Hour, "how long to ask")
	once := fs.Bool("once", false, "ask each stream once and end")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	p, err := newProber(stdin, *label, stdout, stderr, at)
	if err != nil {
		fmt.Fprintf(stderr, "adoptdns: %v\n", err)
		return 2
	}
	if *once {
		p.once(ctx)
		return 0
	}
	ctx, cancel := context.WithTimeout(ctx, *length)
	defer cancel()
	p.stream(ctx, *interval)
	return 0
}

func newProber(stdin io.Reader, label string, out, errs io.Writer, at ports) (*prober, error) {
	var pl plan
	if err := json.NewDecoder(stdin).Decode(&pl); err != nil {
		return nil, errors.New("the plan on standard input does not read")
	}
	if label == "" || pl.SNI == "" || !strings.HasPrefix(pl.Path, "/") || pl.Suffix == "" || len(pl.Nodes) == 0 || net.ParseIP(pl.Source) == nil {
		return nil, errors.New("the case, the server name, the DoH path, the suffix, the source address and the nodes are all needed")
	}
	// A kind asked twice would be two streams that no row could tell apart.
	taken := []string{kindBlocked, kindAllowed, kindCatalog, protoFree}
	for _, k := range pl.Extra {
		if !extraKind.MatchString(k) || slices.Contains(taken, k) {
			return nil, errors.New("a further kind of the plan is not one label of small letters of its own")
		}
		taken = append(taken, k)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM([]byte(pl.CA)) {
		return nil, errors.New("the plan holds no CA certificate")
	}
	return &prober{plan: pl, label: label, roots: roots, ports: at, timeout: 4 * time.Second, now: time.Now, out: out, errs: errs}, nil
}

// streams are the questions asked again and again: each node, each protocol, each kind, and the free path of a node that
// has a free address.
func (p *prober) streams(fn func(n planNode, proto, kind string)) {
	kinds := []string{kindBlocked, kindAllowed}
	if p.plan.Catalog {
		kinds = append(kinds, kindCatalog)
	}
	kinds = append(kinds, p.plan.Extra...)
	for _, n := range p.plan.Nodes {
		for _, proto := range []string{"plain", "dot", "doh"} {
			for _, kind := range kinds {
				fn(n, proto, kind)
			}
		}
		if n.Free != "" {
			fn(n, protoFree, kindAllowed)
		}
	}
}

func (p *prober) once(ctx context.Context) {
	var wg sync.WaitGroup
	p.streams(func(n planNode, proto, kind string) {
		spawn(&wg, func() { p.ask(ctx, 0, n, proto, kind) })
	})
	wg.Wait()
}

// stream asks every stream once an interval until ctx ends. A question in flight is not cut off by the end, since a cut one
// would read as a lost answer, and each has a timeout of its own.
func (p *prober) stream(ctx context.Context, interval time.Duration) {
	var wg sync.WaitGroup
	p.streams(func(n planNode, proto, kind string) {
		spawn(&wg, func() {
			tick := time.NewTicker(interval)
			defer tick.Stop()
			for seq := 1; ; seq++ {
				p.ask(context.WithoutCancel(ctx), seq, n, proto, kind)
				select {
				case <-ctx.Done():
					return
				case <-tick.C:
				}
			}
		})
	})
	wg.Wait()
}

// spawn starts fn on a goroutine that wg counts. It is not safego.Go: that keeps a panic and goes on, and a stream that ended
// without a word would leave the judge with rows that stop for no stated reason. Here a panic ends the tool.
func spawn(wg *sync.WaitGroup, fn func()) {
	wg.Add(1)
	go func() {
		defer wg.Done()
		fn()
	}()
}

func (p *prober) ask(ctx context.Context, seq int, n planNode, proto, kind string) {
	// One label before the kind, so that the Endpoint rule *.blk.SUFFIX and the look-up of a case rows in ClickHouse match it
	// by its end.
	under, server := kind, n.Addr
	if proto == protoFree {
		under, server = protoFree, n.Free
	}
	name := fmt.Sprintf("q%d-%s-%s-%s.%s.%s", seq, n.Name, proto, p.label, under, p.plan.Suffix)
	at := p.now()
	ctx, cancel := context.WithTimeout(ctx, 2*p.timeout)
	defer cancel()
	rcode, answer := "FAIL", "-"
	r, err := p.exchange(ctx, server, proto, name)
	took := p.now().Sub(at)
	if err == nil {
		rcode, answer = dns.RcodeToString[r.Rcode], firstA(r)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if err != nil {
		fmt.Fprintf(p.errs, "%.3f\t%s\t%s\t%s\t%s\t%s\t%d ms\n", float64(at.UnixMilli())/1000, n.Name, proto, kind, name, class(err), took.Milliseconds())
	}
	fmt.Fprintf(p.out, "%.3f\t%s\t%s\t%s\t%s\t%s\t%s\n", float64(at.UnixMilli())/1000, n.Name, proto, kind, name, rcode, answer)
}

// errStatus is a DoH answer that is not 200.
type errStatus int

func (e errStatus) Error() string { return "HTTP status " + strconv.Itoa(int(e)) }

// class says in one fixed word why a question got no answer. The error itself is never written: one of DoH holds the URL, whose
// path is the secret that identifies the Endpoint.
func class(err error) string {
	var (
		timeout net.Error
		alert   tls.AlertError
		record  tls.RecordHeaderError
		cert    *tls.CertificateVerificationError
		status  errStatus
		op      *net.OpError
	)
	switch {
	case errors.As(err, &status):
		return "status-" + strconv.Itoa(int(status))
	case errors.As(err, &cert):
		return "certificate"
	case errors.As(err, &alert):
		return "tls-alert-" + strconv.Itoa(int(alert))
	case errors.As(err, &record):
		return "not-tls"
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &timeout) && timeout.Timeout():
		return "timeout"
	// By its text, as the fault tool does: the errno would need the syscall package, which no tool of the lab is listed for.
	case strings.Contains(err.Error(), "connection refused"), strings.Contains(err.Error(), "actively refused"):
		return "refused"
	case strings.Contains(err.Error(), "connection reset"), strings.Contains(err.Error(), "broken pipe"), strings.Contains(err.Error(), "forcibly closed"):
		return "reset"
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		return "closed"
	case errors.As(err, &op):
		return "net-" + op.Op
	}
	return "other"
}

func (p *prober) exchange(ctx context.Context, server, proto, name string) (*dns.Msg, error) {
	q := new(dns.Msg)
	q.SetQuestion(dns.Fqdn(name), dns.TypeA)
	switch proto {
	case "dot":
		c := &dns.Client{Net: "tcp-tls", Timeout: p.timeout, TLSConfig: &tls.Config{ServerName: p.plan.SNI, RootCAs: p.roots,
			NextProtos: []string{"dot"}, MinVersion: tls.VersionTLS12}}
		r, _, err := c.ExchangeContext(ctx, q, net.JoinHostPort(server, strconv.Itoa(p.ports.dot)))
		return r, err
	case "doh":
		return p.doh(ctx, server, q)
	}
	addr := net.JoinHostPort(server, strconv.Itoa(p.ports.plain))
	source := net.ParseIP(p.plan.Source)
	if proto == protoFree {
		source = nil
	}
	udp := &dns.Client{Net: "udp", Timeout: p.timeout, Dialer: &net.Dialer{Timeout: p.timeout, LocalAddr: &net.UDPAddr{IP: source}}}
	r, _, err := udp.ExchangeContext(ctx, q, addr)
	if err != nil || !r.Truncated {
		return r, err
	}
	tcp := &dns.Client{Net: "tcp", Timeout: p.timeout, Dialer: &net.Dialer{Timeout: p.timeout, LocalAddr: &net.TCPAddr{IP: source}}}
	r, _, err = tcp.ExchangeContext(ctx, q, addr)
	return r, err
}

// doh posts q to the Endpoint's DoH URL (RFC 8484), dialled to the node's address. DoH identifies the Endpoint by the token in
// the path alone and has a listener of its own, so neither plain DNS nor DoT says anything about it. Each question takes a new
// connection, as DoT does here. An error of this call may hold the URL, so of an error only its class is ever written.
func (p *prober) doh(ctx context.Context, server string, q *dns.Msg) (*dns.Msg, error) {
	wire, err := q.Pack()
	if err != nil {
		return nil, fmt.Errorf("pack the question: %w", err)
	}
	tr := &http.Transport{Proxy: nil, DisableKeepAlives: true, ForceAttemptHTTP2: true,
		TLSClientConfig: &tls.Config{ServerName: p.plan.SNI, RootCAs: p.roots, MinVersion: tls.VersionTLS12},
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: p.timeout}).DialContext(ctx, network, net.JoinHostPort(server, strconv.Itoa(p.ports.doh)))
		}}
	defer tr.CloseIdleConnections()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+p.plan.SNI+p.plan.Path, bytes.NewReader(wire))
	if err != nil {
		return nil, errors.New("the DoH request cannot be made")
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")
	// A redirect is not an answer of the node, and following one would send the question elsewhere.
	client := &http.Client{Transport: tr, Timeout: p.timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, errStatus(resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, dns.MaxMsgSize))
	if err != nil {
		return nil, fmt.Errorf("read the answer: %w", err)
	}
	r := new(dns.Msg)
	if err := r.Unpack(body); err != nil {
		return nil, fmt.Errorf("unpack the answer: %w", err)
	}
	return r, nil
}

func firstA(r *dns.Msg) string {
	for _, rr := range r.Answer {
		if a, ok := rr.(*dns.A); ok {
			return a.A.String()
		}
	}
	return "-"
}
