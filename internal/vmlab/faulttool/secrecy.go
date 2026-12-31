package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/big"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
)

// What the scenario `secrecy` of p6-ops 11.6.1 needs beside the clients: a burst of new names past a rate limit, the exit
// server a redirected connection ends at, and one connection that says what answered it. Like the rest of the tool, what
// identifies an Endpoint or is a canary comes on standard input, and no error or output line holds a name.

// ---- burst ----------------------------------------------------------------------------------------------------------------

type burstPlan struct {
	Server  string   `json:"server"`
	Sources []string `json:"sources"`
	Prefix  string   `json:"prefix"` // every name starts with it, so one search finds them all
	Suffix  string   `json:"suffix"`
	Rate    int      `json:"rate"` // queries a second from each source
	Seconds int      `json:"seconds"`
	port    string   // the tests serve on a port of their own
}

func cmdBurst(ctx context.Context, args []string, stdin io.Reader, stdout io.Writer) error {
	if err := parse(flag.NewFlagSet("burst", flag.ContinueOnError), args); err != nil {
		return err
	}
	var p burstPlan
	if err := json.NewDecoder(io.LimitReader(stdin, maxPlan)).Decode(&p); err != nil {
		return errors.New("the plan is not the JSON it should be")
	}
	return burst(ctx, p, stdout)
}

// burst sends new names from every source and counts what came back, by rcode. It keeps a DNS cookie for each source, as
// the clients do: a node truncates a claim over UDP that it has not validated, and a truncated answer never reaches the
// resolver whose limit is to be reached.
func burst(ctx context.Context, p burstPlan, stdout io.Writer) error {
	if p.Server == "" || len(p.Sources) == 0 || p.Prefix == "" || p.Suffix == "" || p.Rate < 1 || p.Rate > 1000 || p.Seconds < 1 {
		return errors.New("the plan of the burst is incomplete")
	}
	if p.port == "" {
		p.port = "53"
	}
	var (
		mu     sync.Mutex
		wg     sync.WaitGroup
		sent   int
		counts = map[string]int{}
		failed error
	)
	to := net.JoinHostPort(p.Server, p.port)
	for i, source := range p.Sources {
		wg.Add(1)
		go func() {
			defer wg.Done()
			n, got, err := burstFrom(ctx, p, to, source, i)
			mu.Lock()
			defer mu.Unlock()
			sent += n
			for k, v := range got {
				counts[k] += v
			}
			if err != nil {
				failed = err
			}
		}()
	}
	wg.Wait()
	if failed != nil {
		return failed
	}
	fmt.Fprintf(stdout, "sent %d\n", sent)
	for _, k := range []string{"NOERROR", "SERVFAIL", "REFUSED", "TC", "other"} {
		fmt.Fprintf(stdout, "%s %d\n", k, counts[k])
	}
	return nil
}

func burstFrom(ctx context.Context, p burstPlan, to, source string, index int) (int, map[string]int, error) {
	conn, err := dialer("udp", source).DialContext(ctx, "udp", to)
	if err != nil {
		return 0, nil, errors.New("a source of the burst cannot send")
	}
	defer conn.Close()
	var b [8]byte
	_, _ = rand.Read(b[:])
	client := hex.EncodeToString(b[:])
	query := func(name, server string) []byte {
		q := new(dns.Msg)
		q.SetQuestion(dns.Fqdn(name), dns.TypeA)
		q.SetEdns0(1232, false)
		q.IsEdns0().Option = []dns.EDNS0{&dns.EDNS0_COOKIE{Code: dns.EDNS0COOKIE, Cookie: client + server}}
		w, err := q.Pack()
		if err != nil {
			return nil
		}
		return w
	}

	// One question first, for the server cookie.
	server := ""
	buf := make([]byte, 4096)
	for try := 0; try < 3 && server == ""; try++ {
		_, _ = conn.Write(query(fmt.Sprintf("%s-c%d-%d.%s", p.Prefix, index, try, p.Suffix), ""))
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, err := conn.Read(buf)
		if err != nil {
			continue
		}
		var r dns.Msg
		if r.Unpack(buf[:n]) == nil {
			server = serverCookie(&r, client)
		}
	}
	_ = conn.SetReadDeadline(time.Time{})

	got := map[string]int{}
	done := make(chan struct{})
	go func() {
		defer close(done)
		in := make([]byte, 4096)
		for {
			n, err := conn.Read(in)
			if err != nil {
				if ne, ok := err.(net.Error); ok && ne.Timeout() {
					return
				}
				if errors.Is(err, net.ErrClosed) {
					return
				}
				continue // an ICMP error of one datagram
			}
			var r dns.Msg
			if r.Unpack(in[:n]) != nil {
				got["other"]++
				continue
			}
			switch {
			case r.Truncated:
				got["TC"]++
			case r.Rcode == dns.RcodeSuccess || r.Rcode == dns.RcodeServerFailure || r.Rcode == dns.RcodeRefused:
				got[dns.RcodeToString[r.Rcode]]++
			default:
				got["other"]++
			}
		}
	}()

	sent := 0
	tick := time.NewTicker(time.Second / time.Duration(p.Rate))
	defer tick.Stop()
	end := time.After(time.Duration(p.Seconds) * time.Second)
sending:
	for {
		select {
		case <-ctx.Done():
			break sending
		case <-end:
			break sending
		case <-tick.C:
			w := query(fmt.Sprintf("%s-%d-%d.%s", p.Prefix, index, sent, p.Suffix), server)
			if _, err := conn.Write(w); err == nil {
				sent++
			}
		}
	}
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second)) // the answers still on their way
	<-done
	return sent, got, nil
}

// serverCookie is the server half of the cookie of a reply that echoes the client half, or nothing.
func serverCookie(r *dns.Msg, client string) string {
	if opt := r.IsEdns0(); opt != nil {
		for _, o := range opt.Option {
			if ck, ok := o.(*dns.EDNS0_COOKIE); ok && len(ck.Cookie) > 16 && strings.HasPrefix(ck.Cookie, client) {
				return ck.Cookie[16:]
			}
		}
	}
	return ""
}

// ---- exit -----------------------------------------------------------------------------------------------------------------

// exitName is the common name of the exit's certificate, by which `reach` knows that a connection ended here.
const exitName = "vmlab-exit"

func cmdExit(ctx context.Context, args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("exit", flag.ContinueOnError)
	listen := fs.String("listen", "", "the address of the SOCKS server")
	if err := parse(fs, args); err != nil || *listen == "" {
		return errUsage
	}
	var lc net.ListenConfig
	l, err := lc.Listen(ctx, "tcp", *listen)
	if err != nil {
		return fmt.Errorf("listening on %s: %w", *listen, err)
	}
	return serveExit(ctx, l, stdout) // the destination port of each connection, one a line
}

// serveExit is a SOCKS5 server with no authentication that goes nowhere: it answers the node's health probe on port 80 with
// 204, and ends a connection to any other port in TLS with its own certificate. The name asked for is read and dropped.
func serveExit(ctx context.Context, l net.Listener, count io.Writer) error {
	cert, err := selfSigned(exitName)
	if err != nil {
		return err
	}
	var mu sync.Mutex
	go func() {
		<-ctx.Done()
		_ = l.Close()
	}()
	for {
		c, err := l.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return fmt.Errorf("accepting: %w", err)
		}
		go func() {
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(20 * time.Second))
			port, err := socksAccept(c)
			if err != nil {
				return
			}
			mu.Lock()
			fmt.Fprintln(count, port)
			mu.Unlock()
			if port == 80 {
				answerProbe(c)
				return
			}
			t := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
			if t.HandshakeContext(ctx) == nil {
				_, _ = t.Write([]byte("ok\n"))
				_ = t.Close()
			}
		}()
	}
}

// socksAccept takes the greeting and the CONNECT request of RFC 1928 and grants it, and returns the port asked for.
func socksAccept(c net.Conn) (int, error) {
	var h [2]byte
	if _, err := io.ReadFull(c, h[:]); err != nil || h[0] != 5 {
		return 0, errors.New("not SOCKS5")
	}
	if _, err := io.CopyN(io.Discard, c, int64(h[1])); err != nil {
		return 0, err
	}
	if _, err := c.Write([]byte{5, 0}); err != nil {
		return 0, err
	}
	var r [4]byte
	if _, err := io.ReadFull(c, r[:]); err != nil || r[0] != 5 || r[1] != 1 {
		return 0, errors.New("not a CONNECT")
	}
	skip := 0
	switch r[3] {
	case 1:
		skip = 4
	case 4:
		skip = 16
	case 3:
		var n [1]byte
		if _, err := io.ReadFull(c, n[:]); err != nil {
			return 0, err
		}
		skip = int(n[0])
	default:
		return 0, errors.New("an unknown address type")
	}
	if _, err := io.CopyN(io.Discard, c, int64(skip)); err != nil {
		return 0, err
	}
	var p [2]byte
	if _, err := io.ReadFull(c, p[:]); err != nil {
		return 0, err
	}
	if _, err := c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
		return 0, err
	}
	return int(binary.BigEndian.Uint16(p[:])), nil
}

// answerProbe reads one HTTP request to its empty line and answers 204, which is what a probe URL answers.
func answerProbe(c net.Conn) {
	var seen []byte
	b := make([]byte, 1)
	for len(seen) < 8192 {
		if _, err := c.Read(b); err != nil {
			return
		}
		seen = append(seen, b[0])
		if strings.HasSuffix(string(seen), "\r\n\r\n") {
			_, _ = c.Write([]byte("HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"))
			return
		}
	}
}

// selfSigned is a certificate of its own for one common name.
func selfSigned(name string) (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(72 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}

// ---- reach ----------------------------------------------------------------------------------------------------------------

type reachPlan struct {
	Address string `json:"address"`
	Source  string `json:"source"`
	SNI     string `json:"sni"`
}

// The words of reach.
const (
	reachServed  = "served"  // the connection ended at the lab's exit
	reachTLS     = "tls"     // something else answered with TLS
	reachClosed  = "closed"  // refused, reset or closed without TLS
	reachTimeout = "timeout" // nothing came back
)

func cmdReach(ctx context.Context, args []string, stdin io.Reader, stdout io.Writer) error {
	if err := parse(flag.NewFlagSet("reach", flag.ContinueOnError), args); err != nil {
		return err
	}
	var p reachPlan
	if err := json.NewDecoder(io.LimitReader(stdin, maxPlan)).Decode(&p); err != nil || p.Address == "" || p.SNI == "" {
		return errors.New("the plan is not the JSON it should be")
	}
	_, err := fmt.Fprintln(stdout, reach(ctx, p, 8*time.Second))
	return err
}

func reach(ctx context.Context, p reachPlan, timeout time.Duration) string {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	timedOut := func(err error) bool {
		var ne net.Error
		return errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &ne) && ne.Timeout())
	}
	c, err := dialer("tcp", p.Source).DialContext(ctx, "tcp", p.Address)
	if err != nil {
		if timedOut(err) {
			return reachTimeout
		}
		return reachClosed
	}
	defer c.Close()
	// The certificate is judged by its name below and not by a chain: the exit's is its own, and what answers here decides
	// the word, whoever signed it.
	t := tls.Client(c, &tls.Config{ServerName: p.SNI, InsecureSkipVerify: true, MinVersion: tls.VersionTLS12})
	if err := t.HandshakeContext(ctx); err != nil {
		switch {
		// An alert the other end sent: crypto/tls gives it no exported type over TCP, only these words.
		case strings.Contains(err.Error(), "remote error"):
			return reachTLS
		case timedOut(err):
			return reachTimeout
		}
		return reachClosed
	}
	if certs := t.ConnectionState().PeerCertificates; len(certs) > 0 && certs[0].Subject.CommonName == exitName {
		return reachServed
	}
	return reachTLS
}

// ---- the zone whose servers refuse --------------------------------------------------------------------------------------

// deadZone is a delegation with more name servers than a resolver's max-sent-count, each of which refuses, so a question
// under it ends by that limit and not by running out of servers. Each question under the zone that reaches one of them is
// counted, but for the questions about the servers' own names.
type deadZone struct {
	zone  string // lower case, with the final dot
	addrs []string
	mu    sync.Mutex
	count io.Writer
}

func newDeadZone(zone, base string, n int, count io.Writer) (*deadZone, error) {
	ip := net.ParseIP(base).To4()
	if ip == nil || n < 1 || n > 250 || int(ip[3])+n > 255 {
		return nil, errors.New("--dead-base and --dead-count do not name addresses of one network")
	}
	d := &deadZone{zone: strings.ToLower(dns.Fqdn(zone)), count: count}
	for i := range n {
		d.addrs = append(d.addrs, net.IPv4(ip[0], ip[1], ip[2], ip[3]+byte(i)).String())
	}
	return d, nil
}

func (d *deadZone) server(i int) string { return "ns" + strconv.Itoa(i+1) + "." + d.zone }

// refer makes m the referral to the zone, with the glue of every server.
func (d *deadZone) refer(m *dns.Msg) {
	m.Authoritative = false
	for i, a := range d.addrs {
		m.Ns = append(m.Ns, &dns.NS{Hdr: header(d.zone, dns.TypeNS, authorityTTL), Ns: d.server(i)})
		m.Extra = append(m.Extra, &dns.A{Hdr: header(d.server(i), dns.TypeA, authorityTTL), A: net.ParseIP(a).To4()})
	}
}

// refuse is what every server of the zone answers.
func (d *deadZone) refuse(req *dns.Msg) *dns.Msg {
	m := new(dns.Msg)
	m.SetRcode(req, dns.RcodeRefused)
	if len(req.Question) == 1 {
		name := strings.ToLower(req.Question[0].Name)
		if name != d.zone && dns.IsSubDomain(d.zone, name) && !strings.HasPrefix(name, "ns") {
			d.mu.Lock()
			fmt.Fprintln(d.count, "q")
			d.mu.Unlock()
		}
	}
	return m
}
