package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/miekg/dns"
)

// throughNode is a stand-in of one node for `through`: plain TCP DNS that names the addresses it is told to, a proxy on 443
// that takes no connection the first `mute` times and then ends in the lab exit's certificate, and a page on 80.
type throughNode struct {
	ports  map[string]string
	asked  atomic.Int32
	mute   atomic.Int32
	answer func(round int32) []string
}

func newThroughNode(t *testing.T, answer func(int32) []string) *throughNode {
	t.Helper()
	n := &throughNode{ports: map[string]string{}, answer: answer}
	var lc net.ListenConfig
	listen := func(what string) net.Listener {
		l, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = l.Close() })
		_, n.ports[what], _ = net.SplitHostPort(l.Addr().String())
		return l
	}
	s := &dns.Server{Listener: listen("tcp"), Handler: dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(q)
		for _, a := range n.answer(n.asked.Add(1)) {
			m.Answer = append(m.Answer, &dns.A{Hdr: header(q.Question[0].Name, dns.TypeA, 30), A: net.ParseIP(a)})
		}
		_ = w.WriteMsg(m)
	})}
	ready := make(chan struct{})
	s.NotifyStartedFunc = func() { close(ready) }
	go func() { _ = s.ActivateAndServe() }()
	<-ready
	t.Cleanup(func() { _ = s.Shutdown() })

	cert, err := selfSigned(exitName)
	if err != nil {
		t.Fatal(err)
	}
	front := listen("tls")
	go func() {
		for {
			c, err := front.Accept()
			if err != nil {
				return
			}
			if n.mute.Add(-1) >= 0 {
				_ = c.Close()
				continue
			}
			_ = tls.Server(c, &tls.Config{Certificates: []tls.Certificate{cert}}).Handshake()
			_ = c.Close()
		}
	}()

	page := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host == "fresh.brand.test" { // a node in the first hour of its ctrlz-dns
			w.WriteHeader(http.StatusForbidden)
			_, _ = fmt.Fprint(w, "<title>This address is blocked</title>")
			return
		}
		if r.Host != "bp.brand.test" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.WriteHeader(http.StatusForbidden)
		_, _ = fmt.Fprint(w, "<title>vmlab-page</title>")
	}))
	_ = page.Listener.Close()
	page.Listener = listen("http")
	page.Start()
	t.Cleanup(page.Close)
	return n
}

func (n *throughNode) run(t *testing.T, p throughPlan) []string {
	t.Helper()
	var out bytes.Buffer
	if err := through(context.Background(), p, func(what string) string { return n.ports[what] }, &out); err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimSpace(out.String()), "\n")
}

// fields drops the last column, the time, and returns it beside the rest.
func fields(t *testing.T, row string) (string, int) {
	t.Helper()
	f := strings.Split(row, "\t")
	if len(f) != 7 {
		t.Fatalf("a row has %d fields: %q", len(f), row)
	}
	ms, err := strconv.Atoi(f[6])
	if err != nil || ms < 0 {
		t.Fatalf("a row holds no time: %q", row)
	}
	return strings.Join(f[:6], " "), ms
}

// Every address of the answer is a row in its place, each is tried on 443, a proxy that takes the connection only after a
// while is tried again and the time it took is written, and the second round asks again. Catches: the first address alone, an
// address tried only once (the grant of a peer arrives a moment late), a time that is not measured from the answer, and a
// second round that reuses the first answer.
func TestThroughTriesEveryAddressOfTheAnswer(t *testing.T) {
	n := newThroughNode(t, func(round int32) []string {
		if round == 1 {
			return []string{"127.0.0.1", "127.0.0.2"}
		}
		return []string{"127.0.0.1"}
	})
	n.mute.Store(2)
	rows := n.run(t, throughPlan{Proto: "tcp", Server: "127.0.0.1", Name: "p.loc.test", Listed: true, TLS: true, LimitMS: 3000, AgainMS: 1})
	want := []string{"1 NOERROR 127.0.0.1 1 443 served", "1 NOERROR 127.0.0.2 2 443 ", "2 NOERROR 127.0.0.1 1 443 served"}
	if len(rows) != len(want) {
		t.Fatalf("rows:\n%s", strings.Join(rows, "\n"))
	}
	for i, w := range want {
		got, ms := fields(t, rows[i])
		if !strings.HasPrefix(got, w) {
			t.Errorf("row %d is %q, want %q", i, got, w)
		}
		// Two tries were refused, so the third served: two pauses at least.
		if i == 0 && ms < 2*int(throughPause.Milliseconds()) {
			t.Errorf("the first address was served after %d ms, and two tries before it were refused", ms)
		}
	}
	if got, _ := fields(t, rows[1]); strings.HasSuffix(got, "served") {
		t.Errorf("an address where nothing listens reads %q", got)
	}
}

// An address asked to be tried that the answer does not name is tried too, with place 0; without Listed the answer is only
// recorded; and a connection with no question asks nothing. Catches: a cross-connect that is dropped, an answer that is not
// recorded when nothing is tried, and a cold connection that asks a question first.
func TestThroughRecordsAndConnects(t *testing.T) {
	n := newThroughNode(t, func(int32) []string { return []string{"127.0.0.2"} })
	rows := n.run(t, throughPlan{Proto: "tcp", Server: "127.0.0.1", Name: "p.loc.test", TLS: true})
	if got, _ := fields(t, rows[0]); len(rows) != 1 || got != "1 NOERROR 127.0.0.2 1 - -" {
		t.Errorf("recorded only: %q", rows)
	}
	rows = n.run(t, throughPlan{Proto: "tcp", Server: "127.0.0.1", Name: "p.loc.test", Connect: []string{"127.0.0.1"}, TLS: true})
	if len(rows) != 2 {
		t.Fatalf("a connect beside the answer: %q", rows)
	}
	if got, _ := fields(t, rows[1]); got != "1 NOERROR 127.0.0.1 0 443 served" {
		t.Errorf("the address beside the answer reads %q", got)
	}
	before := n.asked.Load()
	rows = n.run(t, throughPlan{Name: "cold.ok.test", Connect: []string{"127.0.0.1"}, TLS: true, HTTP: true, Title: "vmlab-page"})
	if len(rows) != 2 || n.asked.Load() != before {
		t.Fatalf("cold: %q, %d questions", rows, n.asked.Load()-before)
	}
	for i, want := range []string{"1 - 127.0.0.1 0 443 served", "1 - 127.0.0.1 0 80 HTTP404"} {
		if got, _ := fields(t, rows[i]); got != want {
			t.Errorf("cold row %d is %q, want %q", i, got, want)
		}
	}
}

// Port 80 says page only for a 403 that holds the title, and a question with no answer is FAIL with no address. Catches: any
// 403 taken as the block page, and a failed question that writes no row.
func TestThroughReadsTheBlockPage(t *testing.T) {
	n := newThroughNode(t, func(int32) []string { return []string{"127.0.0.1"} })
	p := throughPlan{Proto: "tcp", Server: "127.0.0.1", Name: "bp.brand.test", Listed: true, HTTP: true, Title: "vmlab-page"}
	if got, _ := fields(t, n.run(t, p)[0]); got != "1 NOERROR 127.0.0.1 1 80 page" {
		t.Errorf("the page reads %q", got)
	}
	p.Title = "another"
	if got, _ := fields(t, n.run(t, p)[0]); got != "1 NOERROR 127.0.0.1 1 80 HTTP403" {
		t.Errorf("a 403 without the title reads %q", got)
	}
	// Ctrl Z's own default page is told apart from any other 403, and is not waited on as a failure would be.
	p.Name, p.LimitMS = "fresh.brand.test", 60_000
	if got, ms := fields(t, n.run(t, p)[0]); got != "1 NOERROR 127.0.0.1 1 80 default" || ms >= 30_000 {
		t.Errorf("the default page reads %q after %d ms", got, ms)
	}
	p.Name, p.LimitMS = "bp.brand.test", 0
	p.Server = "127.0.0.3"
	if got, _ := fields(t, n.run(t, p)[0]); got != "1 FAIL - 0 - -" {
		t.Errorf("a question with no answer reads %q", got)
	}
}

// A plan that says too little, or a protocol the tool does not speak, is refused before anything is sent.
func TestThroughRefusesAHalfPlan(t *testing.T) {
	for _, pl := range []throughPlan{
		{Proto: "udp", Server: "127.0.0.1", Name: "a.test"},
		{Proto: "tcp", Name: "a.test"},
		{Proto: "dot", Server: "127.0.0.1", Name: "a.test"},
		{Name: "a.test"},
		{Connect: []string{"127.0.0.1"}},
	} {
		b, err := json.Marshal(pl)
		if err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		if err := cmdThrough(context.Background(), nil, bytes.NewReader(b), &out); err == nil || out.Len() != 0 {
			t.Errorf("%s: %v, %q", b, err, out.String())
		}
	}
}

// A stream with any_name asks a node by a name its certificate does not hold: the chain is still checked against the CA, and
// a refusal is its status. Catches: a name check left on (every such question TLSERR), a chain that is not checked, and a
// 421 that reads ERROR like every other failure.
func TestAnyNameChecksTheChainAndSaysTheStatus(t *testing.T) {
	ca, leaf := testPKI(t)
	otherCA, _ := testPKI(t)
	doh := dohServer(t, leaf)
	ask := func(caPEM, path string, anyName bool) string {
		t.Helper()
		a, s := testAsker(t, caPEM, "doh", doh)
		s.SNI, s.Path, s.AnyName = "lab-node.lab.test", path, anyName
		outcome, _ := a.ask(context.Background(), s)
		return outcome
	}
	if got := ask(ca, "/tok", false); got != outTLS {
		t.Errorf("by another name, names checked: %q, want %q", got, outTLS)
	}
	// The test server answers 404 to any other authority, so a status says the certificate was taken.
	if got := ask(ca, "/tok", true); got != "HTTP404" {
		t.Errorf("by another name with any_name: %q, want HTTP404", got)
	}
	if got := ask(otherCA, "/tok", true); got != outTLS {
		t.Errorf("another CA with any_name: %q, want %q", got, outTLS)
	}
}
