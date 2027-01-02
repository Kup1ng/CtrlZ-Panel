package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// lockedBuffer is a writer the served goroutines and the test share.
type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// TestTheDeadZoneIsReferredAndCounted: the root refers a name under the dead zone to every one of its servers with glue,
// answers the DS of the zone itself, and the servers refuse and count only the questions for the zone's names. Catches: the
// zone answered by the suffix case (no referral, so max-sent-count is never reached), a referral without glue, and a count
// that includes the lookups of the servers' own names.
func TestTheDeadZoneIsReferredAndCounted(t *testing.T) {
	hints := ". 3600 IN NS a.root-servers.net.\na.root-servers.net. 3600 IN A 198.41.0.4\n"
	roots, err := readHints(strings.NewReader(hints))
	if err != nil {
		t.Fatal(err)
	}
	a, err := newAuthority(roots, "vmlab-faults.com", "11.78.0.1")
	if err != nil {
		t.Fatal(err)
	}
	count := &lockedBuffer{}
	if a.dead, err = newDeadZone("dead.vmlab-faults.com", "11.78.1.1", 40, count); err != nil {
		t.Fatal(err)
	}
	ask := func(name string, qtype uint16) *dns.Msg {
		q := new(dns.Msg)
		q.SetQuestion(name, qtype)
		return a.reply(q)
	}
	r := ask("vcd0011.dead.vmlab-faults.com.", dns.TypeA)
	if len(r.Answer) != 0 || r.Authoritative || len(r.Ns) != 40 || len(r.Extra) != 40 {
		t.Fatalf("a name under the dead zone got %d answers, %d NS and %d glue records", len(r.Answer), len(r.Ns), len(r.Extra))
	}
	if r = ask("dead.vmlab-faults.com.", dns.TypeDS); len(r.Answer) != 0 || !r.Authoritative || len(r.Ns) != 1 {
		t.Fatalf("the DS of the zone was not answered by the parent: %v", r)
	}
	if r = ask("ok.vmlab-faults.com.", dns.TypeA); len(r.Answer) != 1 {
		t.Fatalf("a name beside the dead zone lost its answer: %v", r)
	}
	for _, name := range []string{"vcd0011.dead.vmlab-faults.com.", "ns7.dead.vmlab-faults.com.", "dead.vmlab-faults.com.", "elsewhere.test."} {
		q := new(dns.Msg)
		q.SetQuestion(name, dns.TypeA)
		if got := a.dead.refuse(q); got.Rcode != dns.RcodeRefused {
			t.Fatalf("%s was not refused: %s", name, dns.RcodeToString[got.Rcode])
		}
	}
	if got := count.String(); got != "q\n" {
		t.Fatalf("counted %q, want one line for the one name of the zone", got)
	}
}

// TestTheExitProbesAndReach: the exit answers the node's probe on port 80 with 204, ends any other port in TLS with its own
// certificate, and reach says `served` only for it. Catches: an exit that grants no CONNECT, a probe answered in TLS, and a
// reach that calls any TLS server the exit.
func TestTheExitProbesAndReach(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var lc net.ListenConfig
	l, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	count := &lockedBuffer{}
	done := make(chan error, 1)
	go func() { done <- serveExit(ctx, l, count) }()

	connect := func(port int) net.Conn {
		t.Helper()
		c, err := net.DialTimeout("tcp", l.Addr().String(), 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		name := "probe.test"
		req := append([]byte{5, 1, 0, 5, 1, 0, 3, byte(len(name))}, name...)
		req = append(req, byte(port>>8), byte(port))
		if _, err := c.Write(req); err != nil {
			t.Fatal(err)
		}
		var rep [12]byte
		if _, err := io.ReadFull(c, rep[:]); err != nil || rep[1] != 0 || rep[3] != 0 {
			t.Fatalf("the CONNECT to port %d was not granted: %v %v", port, rep, err)
		}
		return c
	}
	c := connect(80)
	defer c.Close()
	if _, err := c.Write([]byte("GET /generate_204 HTTP/1.1\r\nHost: probe.test\r\n\r\n")); err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 12)
	if _, err := io.ReadFull(c, b); err != nil || string(b) != "HTTP/1.1 204" {
		t.Fatalf("the probe was answered %q (%v)", b, err)
	}

	// A connection through the exit to 443, as a proxy makes it: reach cannot speak SOCKS, so it is relayed.
	front, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer front.Close()
	go func() {
		in, err := front.Accept()
		if err != nil {
			return
		}
		out := connect(443)
		go func() { _, _ = out.(*net.TCPConn).ReadFrom(in) }()
		_, _ = in.(*net.TCPConn).ReadFrom(out)
		_ = in.Close()
		_ = out.Close()
	}()
	if got := reach(ctx, reachPlan{Address: front.Addr().String(), SNI: "a.test"}, 5*time.Second); got != reachServed {
		t.Errorf("through the exit reach says %q", got)
	}
	// Another TLS server is not the exit, and a port that closes is not TLS.
	other, err := selfSigned("other.test")
	if err != nil {
		t.Fatal(err)
	}
	if got := reach(ctx, reachPlan{Address: dotServer(t, other), SNI: "other.test"}, 5*time.Second); got != reachTLS {
		t.Errorf("another server reads %q, want %q", got, reachTLS)
	}
	mute, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer mute.Close()
	go func() {
		in, err := mute.Accept()
		if err == nil {
			_ = in.Close()
		}
	}()
	if got := reach(ctx, reachPlan{Address: mute.Addr().String(), SNI: "a.test"}, 5*time.Second); got != reachClosed {
		t.Errorf("a closed connection reads %q, want %q", got, reachClosed)
	}
	if got := strings.Fields(count.String()); len(got) < 2 || got[0] != "80" || got[1] != "443" {
		t.Errorf("the exit counted %v", got)
	}
}

// TestBurstCountsByRcodeAndKeepsItsCookie: every query of a burst has its own name under the prefix, carries the client
// cookie with the server half the first answer gave, and the summary counts the rcodes. Catches: a burst that repeats a
// name (the cache answers it and no limit is reached) and one without the server cookie (the node truncates it).
func TestBurstCountsByRcodeAndKeepsItsCookie(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	names := map[string]bool{}
	repeated, bare := 0, 0
	s := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(q)
		m.SetEdns0(1232, false)
		ck := ""
		if opt := q.IsEdns0(); opt != nil {
			for _, o := range opt.Option {
				if c, ok := o.(*dns.EDNS0_COOKIE); ok {
					ck = c.Cookie
				}
			}
		}
		if len(ck) >= 16 {
			m.IsEdns0().Option = []dns.EDNS0{&dns.EDNS0_COOKIE{Code: dns.EDNS0COOKIE, Cookie: ck[:16] + "00112233445566778899aabbccddeeff"}}
		}
		name := q.Question[0].Name
		mu.Lock()
		if names[name] || !strings.HasPrefix(name, "vcuabc-") {
			repeated++
		}
		names[name] = true
		if !strings.HasPrefix(name, "vcuabc-c") {
			if len(ck) <= 16 {
				bare++
			}
			m.Rcode = dns.RcodeServerFailure
		}
		mu.Unlock()
		_ = w.WriteMsg(m)
	})}
	ready := make(chan struct{})
	s.NotifyStartedFunc = func() { close(ready) }
	go func() { _ = s.ActivateAndServe() }()
	t.Cleanup(func() { _ = s.Shutdown() })
	<-ready
	_, port, _ := net.SplitHostPort(pc.LocalAddr().String())

	var out bytes.Buffer
	p := burstPlan{Server: "127.0.0.1", Sources: []string{""}, Prefix: "vcuabc", Suffix: "vmlab-faults.com", Rate: 50, Seconds: 1, port: port}
	if err := burst(context.Background(), p, &out); err != nil {
		t.Fatal(err)
	}
	counts := map[string]int{}
	for _, l := range strings.Split(strings.TrimSpace(out.String()), "\n") {
		k, v, _ := strings.Cut(l, " ")
		counts[k], _ = strconv.Atoi(v)
	}
	mu.Lock()
	defer mu.Unlock()
	if counts["sent"] < 10 || counts["SERVFAIL"] < 10 || counts["NOERROR"] != 0 || repeated != 0 || bare != 0 {
		t.Fatalf("summary %v, %d repeated names, %d queries without the server cookie", counts, repeated, bare)
	}
}

// TestOnceAsksEachStreamOnceWithTheCanaryCookie: --once writes one row for each stream, every transport carries the plan's
// client cookie, and the server cookies that came back are written as lines that no row reader takes. Catches: a cookie
// that only UDP carries, and a canary cookie replaced by a random one.
func TestOnceAsksEachStreamOnceWithTheCanaryCookie(t *testing.T) {
	const client = "0123456789abcdef"
	var mu sync.Mutex
	cookies := map[string]string{}
	handler := dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(q)
		m.SetEdns0(1232, false)
		if opt := q.IsEdns0(); opt != nil {
			for _, o := range opt.Option {
				if c, ok := o.(*dns.EDNS0_COOKIE); ok {
					mu.Lock()
					cookies[w.LocalAddr().Network()] = c.Cookie[:16]
					mu.Unlock()
					m.IsEdns0().Option = []dns.EDNS0{&dns.EDNS0_COOKIE{Code: dns.EDNS0COOKIE, Cookie: c.Cookie[:16] + "ffeeddccbbaa99887766554433221100"}}
				}
			}
		}
		_ = w.WriteMsg(m)
	})
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0") // a port of its own: the number UDP got may be taken for TCP
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []*dns.Server{{PacketConn: pc, Handler: handler}, {Listener: l, Handler: handler}} {
		ready := make(chan struct{})
		s.NotifyStartedFunc = func() { close(ready) }
		go func() { _ = s.ActivateAndServe() }()
		t.Cleanup(func() { _ = s.Shutdown() })
		<-ready
	}
	host, udpPort, _ := net.SplitHostPort(pc.LocalAddr().String())
	_, tcpPort, _ := net.SplitHostPort(l.Addr().String())
	p := plan{Cookie: client, Streams: []stream{
		{Client: "e1", Question: "answered", Proto: "udp", Server: host, Name: "a.test", Type: "A"},
		{Client: "e1", Question: "answered", Proto: "tcp", Server: host, Name: "a.test", Type: "A"},
	}}
	raw, _ := json.Marshal(p)
	var decoded plan
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	a, err := newAsker(decoded, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	a.port, a.once = func(transport string) string { return map[string]string{"udp": udpPort, "tcp": tcpPort}[transport] }, true
	out := &lockedBuffer{}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if err := a.loop(ctx, decoded.Streams, time.Millisecond, out); err != nil || ctx.Err() != nil {
		t.Fatal("the loop did not stop by itself", err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 3 || !strings.HasPrefix(lines[2], "#cookie\tffeeddccbbaa") {
		t.Fatalf("got %d lines: %q", len(lines), lines)
	}
	mu.Lock()
	defer mu.Unlock()
	if cookies["udp"] != client || cookies["tcp"] != client {
		t.Fatalf("the cookies carried were %v", cookies)
	}
}
