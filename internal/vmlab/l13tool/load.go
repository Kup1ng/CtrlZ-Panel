package main

import (
	"context"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
)

// ordinaryNames is the pool of ordinary names the real sources ask and the spoofed queries ask too ("the same names"). The
// TLD is .invalid, which the node's resolver answers NXDOMAIN from its own built-in zone: the lab has no route out, so any
// name that needed an upstream would be SERVFAIL and would prove nothing about the limiter.
const ordinaryNames = 50

func ordinaryName(i int) string { return fmt.Sprintf("q%d.l13.invalid.", i%ordinaryNames) }

// namedEvery is the pause between two queries of the names L13 exempts.
const namedEvery = 500 * time.Millisecond

type loadConfig struct {
	server     netip.AddrPort
	zone       string
	run        string
	sources    []netip.Addr // the first one is the test resolver: it also asks the named queries
	udpRate    int          // ordinary UDP queries a second from each source
	duration   time.Duration
	endpoint   string // the hostname of the test Endpoint
	unknown    string // a HostResolver name of an rid that no Endpoint has
	direct     netip.Addr
	directRate int
	udpWait    time.Duration
	tcpWait    time.Duration
	holdWait   time.Duration // how long an answered connection is kept waiting for the node to close it
}

// rows collects the result lines. One line per query: run, class, source, UDP result, records, TCP result.
type rows struct {
	mu sync.Mutex
	w  io.Writer
	n  map[string]int
}

func (r *rows) add(run, class string, src netip.Addr, udp string, records int, tcp string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.n[class]++
	fmt.Fprintf(r.w, "%s\t%s\t%s\t%s\t%d\t%s\n", run, class, src, udp, records, tcp)
}

func cmdLoad(args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("load", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	server := fs.String("server", "", "")
	port := fs.Uint("port", 53, "")
	sources := fs.String("sources", "", "")
	direct := fs.String("direct", "", "")
	c := loadConfig{}
	fs.StringVar(&c.zone, "zone", "", "")
	fs.StringVar(&c.run, "run", "", "")
	fs.IntVar(&c.udpRate, "udp-rate", 0, "")
	fs.IntVar(&c.directRate, "direct-rate", 0, "")
	fs.DurationVar(&c.duration, "duration", 0, "")
	fs.StringVar(&c.endpoint, "endpoint", "", "")
	fs.StringVar(&c.unknown, "unknown", "", "")
	fs.DurationVar(&c.udpWait, "udp-wait", 3*time.Second, "")
	fs.DurationVar(&c.tcpWait, "tcp-wait", 5*time.Second, "")
	fs.DurationVar(&c.holdWait, "hold-wait", 30*time.Second, "")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 || c.zone == "" || c.run == "" || c.udpRate < 1 || c.duration <= 0 ||
		c.endpoint == "" || c.unknown == "" || (*direct == "") != (c.directRate == 0) {
		return errUsage
	}
	var err error
	if c.endpoint, err = fromStdin(c.endpoint, stdin); err != nil || c.endpoint == "" {
		return errUsage
	}
	addr, err := netip.ParseAddr(*server)
	if err != nil || *port == 0 || *port > 65535 {
		return errUsage
	}
	c.server = netip.AddrPortFrom(addr, uint16(*port))
	if c.sources, err = addrList(*sources); err != nil {
		return err
	}
	if *direct != "" {
		if c.direct, err = netip.ParseAddr(*direct); err != nil {
			return errUsage
		}
	}
	out := &rows{w: stdout, n: map[string]int{}}
	if err := load(context.Background(), c, out); err != nil {
		return err
	}
	fmt.Fprintf(stderr, "run=%s ordinary=%d direct=%d named=%d\n", c.run, out.n["ordinary"], out.n["direct"],
		out.n["endpoint"]+out.n["unknown-rid"]+out.n["apex-ns"]+out.n["ns1"])
	return nil
}

// load runs the sources for the duration and returns when every query has its row and every held connection is closed.
func load(ctx context.Context, c loadConfig, out *rows) error {
	clients := make([]*udpClient, 0, len(c.sources))
	for _, s := range c.sources {
		u, err := newUDPClient(s, c.server)
		if err != nil {
			return fmt.Errorf("a source cannot open its socket: %w", err)
		}
		defer u.close()
		clients = append(clients, u)
	}
	var wg sync.WaitGroup
	for i, u := range clients {
		src := c.sources[i]
		spawn(&wg, func() {
			pace(ctx, c.udpRate, c.duration, func(n int) {
				spawn(&wg, func() { ordinaryOverUDP(c, u, src, n, out) })
			})
		})
	}
	named := []struct {
		class, name string
		qtype       uint16
	}{
		{"endpoint", c.endpoint, dns.TypeA}, {"unknown-rid", c.unknown, dns.TypeA},
		{"apex-ns", c.zone, dns.TypeNS}, {"ns1", "ns1." + strings.TrimSuffix(c.zone, "."), dns.TypeA},
	}
	spawn(&wg, func() {
		pace(ctx, int(time.Second/namedEvery), c.duration, func(n int) {
			q := named[n%len(named)]
			spawn(&wg, func() {
				res, records := clients[0].ask(q.name, q.qtype, c.udpWait)
				out.add(c.run, q.class, c.sources[0], res, records, "-")
			})
		})
	})
	if c.directRate > 0 {
		spawn(&wg, func() {
			pace(ctx, c.directRate, c.duration, func(n int) {
				spawn(&wg, func() {
					overTCP(c, c.direct, ordinaryName(n), func(res string) { out.add(c.run, "direct", c.direct, "-", 0, res) })
				})
			})
		})
	}
	wg.Wait()
	return nil
}

// spawn starts fn on a goroutine that wg counts. It is not safego.Go: that keeps a panic and goes on, and a lab tool that lost
// rows without a word would leave the step's judge to guess why. Here a panic ends the tool and fails the step.
func spawn(wg *sync.WaitGroup, fn func()) {
	wg.Add(1)
	go func() {
		defer wg.Done()
		fn()
	}()
}

// pace calls send rate times a second for d, catching up after a late wake so that the count does not depend on the timer.
func pace(ctx context.Context, rate int, d time.Duration, send func(n int)) {
	start := time.Now()
	total := int(float64(rate) * d.Seconds())
	for n := 0; n < total && ctx.Err() == nil; {
		due := int(time.Since(start).Seconds()*float64(rate)) + 1
		for ; n < min(due, total); n++ {
			send(n)
		}
		time.Sleep(time.Millisecond)
	}
}

// ordinaryOverUDP is one query of an ordinary name: its UDP answer, and after a TC=1 the retry on a new TCP connection.
func ordinaryOverUDP(c loadConfig, u *udpClient, src netip.Addr, n int, out *rows) {
	name := ordinaryName(n)
	res, records := u.ask(name, dns.TypeA, c.udpWait)
	if res != "TC" {
		out.add(c.run, "ordinary", src, res, records, "-")
		return
	}
	overTCP(c, src, name, func(tcp string) { out.add(c.run, "ordinary", src, res, records, tcp) })
}

// overTCP asks on a connection of its own, reports the answer as soon as it is there, and then keeps the connection open until
// the node closes it: the run holds as many connections at once as a client that never hangs up.
func overTCP(c loadConfig, src netip.Addr, name string, report func(string)) {
	d := net.Dialer{Timeout: c.tcpWait, LocalAddr: &net.TCPAddr{IP: src.AsSlice()}}
	conn, err := d.Dial("tcp", c.server.String())
	if err != nil {
		report("FAIL")
		return
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(c.tcpWait))
	res, ok := streamAsk(conn, name)
	report(res)
	if !ok {
		return
	}
	_ = conn.SetDeadline(time.Now().Add(c.holdWait))
	_, _ = io.Copy(io.Discard, conn)
}

// streamAsk sends one query over a DNS stream and reads its answer.
func streamAsk(conn net.Conn, name string) (string, bool) {
	q := new(dns.Msg).SetQuestion(dns.Fqdn(name), dns.TypeA)
	b, err := q.Pack()
	if err != nil {
		return "FAIL", false
	}
	if _, err := conn.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(b))), b...)); err != nil {
		return "FAIL", false
	}
	var size [2]byte
	if _, err := io.ReadFull(conn, size[:]); err != nil {
		return "FAIL", false
	}
	body := make([]byte, binary.BigEndian.Uint16(size[:]))
	if _, err := io.ReadFull(conn, body); err != nil {
		return "FAIL", false
	}
	var r dns.Msg
	if err := r.Unpack(body); err != nil || r.Id != q.Id || r.Truncated {
		return "FAIL", false
	}
	return rcodeWord(r.Rcode), true
}

func rcodeWord(rc int) string {
	if s, ok := dns.RcodeToString[rc]; ok {
		return s
	}
	return fmt.Sprintf("RCODE%d", rc)
}

// udpClient is one source address's socket. Answers are matched by ID and name, so a late answer of an earlier query with the
// same ID is not taken for this one.
type udpClient struct {
	conn    *net.UDPConn
	mu      sync.Mutex
	waiting map[uint16]pending
	next    uint16
}

type pending struct {
	name string
	ch   chan *dns.Msg
}

func newUDPClient(src netip.Addr, server netip.AddrPort) (*udpClient, error) {
	conn, err := net.DialUDP("udp", &net.UDPAddr{IP: src.AsSlice()}, net.UDPAddrFromAddrPort(server))
	if err != nil {
		return nil, err
	}
	_ = conn.SetReadBuffer(4 << 20)
	u := &udpClient{conn: conn, waiting: map[uint16]pending{}, next: 1}
	go u.read()
	return u, nil
}

func (u *udpClient) close() { _ = u.conn.Close() }

func (u *udpClient) read() {
	b := make([]byte, 65535)
	for {
		n, err := u.conn.Read(b)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			// An ICMP error of an earlier datagram shows on a connected socket; the query it belongs to times out on its own.
			continue
		}
		m := new(dns.Msg)
		if m.Unpack(b[:n]) != nil || !m.Response || len(m.Question) != 1 {
			continue
		}
		u.mu.Lock()
		p, ok := u.waiting[m.Id]
		ok = ok && strings.EqualFold(p.name, m.Question[0].Name)
		if ok {
			delete(u.waiting, m.Id)
		}
		u.mu.Unlock()
		if ok {
			p.ch <- m // one place in the channel, and the entry is gone, so this send is the only one and does not wait
		}
	}
}

// ask sends one query and returns "TIMEOUT", "TC" or the rcode, and the number of answer records.
func (u *udpClient) ask(name string, qtype uint16, wait time.Duration) (string, int) {
	q := new(dns.Msg).SetQuestion(dns.Fqdn(name), qtype)
	ch := make(chan *dns.Msg, 1)
	u.mu.Lock()
	for {
		u.next++
		if _, busy := u.waiting[u.next]; !busy {
			break
		}
	}
	q.Id = u.next
	u.waiting[q.Id] = pending{name: q.Question[0].Name, ch: ch}
	u.mu.Unlock()
	defer func() {
		u.mu.Lock()
		if p, ok := u.waiting[q.Id]; ok && p.ch == ch {
			delete(u.waiting, q.Id)
		}
		u.mu.Unlock()
	}()
	b, err := q.Pack()
	if err != nil {
		return "FAIL", 0
	}
	if _, err := u.conn.Write(b); err != nil {
		return "FAIL", 0
	}
	select {
	case r := <-ch:
		if r.Truncated {
			return "TC", len(r.Answer)
		}
		return rcodeWord(r.Rcode), len(r.Answer)
	case <-time.After(wait):
		return "TIMEOUT", 0
	}
}
