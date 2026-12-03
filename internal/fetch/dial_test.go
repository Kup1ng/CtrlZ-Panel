package fetch

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
)

func TestAddressRule(t *testing.T) {
	g := newGuard(nil, rules{})
	allowed := []string{"93.184.216.34:443", "8.8.8.8:443", "[2606:2800:220:1:248:1893:25c8:1946]:443", "1.1.1.1:443"}
	for _, a := range allowed {
		if err := g.checkAddr(a); err != nil {
			t.Errorf("%s refused: %v", a, err)
		}
	}
	refused := []string{
		"127.0.0.1:443", "[::1]:443", "10.1.2.3:443", "172.16.0.1:443", "192.168.1.1:443", "169.254.169.254:443",
		"100.64.0.1:443", "0.0.0.0:443", "224.0.0.1:443", "198.18.0.1:443", "10.10.34.5:443", "[fe80::1]:443",
		"[fc00::1]:443", "[::ffff:10.0.0.1]:443", "[64:ff9b::a00:1]:443", "[2002:a00:1::]:443",
		// a public address on any other port, and what is no address at all
		"93.184.216.34:80", "93.184.216.34:8443", "93.184.216.34:0", "93.184.216.34", "example.com:443", "",
	}
	for _, a := range refused {
		if err := g.checkAddr(a); !errors.Is(err, errRefused) {
			t.Errorf("%s: %v", a, err)
		}
	}
}

// A real dial, with the production dialer, to a listener on the loopback: the Control hook must
// refuse it, so a name that resolves to a local address reaches nothing.
func TestProductionDialRefusesLoopback(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	accepted := make(chan struct{}, 1)
	go func() {
		if c, err := ln.Accept(); err == nil {
			accepted <- struct{}{}
			c.Close()
		}
	}()
	c, err := New(Config{Class: ClassRoot})
	if err != nil {
		t.Fatal(err)
	}
	dial := c.hc.Transport.(*http.Transport).DialContext
	conn, err := dial(context.Background(), "tcp", ln.Addr().String())
	if err == nil {
		conn.Close()
		t.Fatal("the production dialer connected to the loopback")
	}
	if !errors.Is(err, errRefused) {
		t.Fatalf("refused for another reason: %v", err)
	}
	select {
	case <-accepted:
		t.Fatal("a connection reached the listener")
	default:
	}
}

func TestParseProxy(t *testing.T) {
	good := map[string]string{
		"http://10.0.0.5:3128":             "10.0.0.5:3128",
		"http://user:pw@10.0.0.5:3128":     "10.0.0.5:3128",
		"socks5://192.0.2.1:1080":          "192.0.2.1:1080",
		"socks5://u:p@[2001:db8::1]:1080":  "[2001:db8::1]:1080",
		"http://10.0.0.5:3128/":            "10.0.0.5:3128",
		"http://[2001:db8:0:0:0:0:0:1]:80": "[2001:db8:0:0:0:0:0:1]:80",
	}
	for in, want := range good {
		p, err := parseProxy(in)
		if err != nil || p.addr != want || p.u.Host != want {
			t.Errorf("%q: %+v %v", in, p, err)
		}
	}
	if p, err := parseProxy(""); p != nil || err != nil {
		t.Error("an empty line is no proxy")
	}
	for _, in := range []string{
		"https://10.0.0.5:3128", "socks4://10.0.0.5:1080", "socks5h://10.0.0.5:1080", "ftp://10.0.0.5:21",
		"http://proxy.example:3128", "http://localhost:3128", "http://10.0.0.5", "http://10.0.0.5:0", "http://10.0.0.5:99999",
		"http://10.0.0.5:3128/path", "http://10.0.0.5:3128?x=1", "http://10.0.0.5:3128#f", "http://[fe80::1%25eth0]:3128",
		"10.0.0.5:3128", "://", "http://", " http://10.0.0.5:3128",
	} {
		_, err := parseProxy(in)
		if err == nil {
			t.Errorf("%q accepted", in)
			continue
		}
		if !errors.Is(err, errConfig) || strings.Contains(err.Error(), "10.0.0.5") {
			t.Errorf("%q: error %q repeats the line", in, err)
		}
	}
	// A password is not in an error either.
	if _, err := parseProxy("http://admin:hunter2@proxy.example:3128"); err == nil || strings.Contains(err.Error(), "hunter2") {
		t.Errorf("secret leaked or accepted: %v", err)
	}
}

// connectProxy is a minimal HTTP CONNECT proxy that records what it was asked for and tunnels to
// target.
func connectProxy(t *testing.T, target string) (addr string, asked chan string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	asked = make(chan string, 4)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				br := bufio.NewReader(c)
				req, err := http.ReadRequest(br)
				if err != nil || req.Method != http.MethodConnect {
					return
				}
				asked <- req.Host + "|" + req.Header.Get("Proxy-Authorization")
				up, err := net.Dial("tcp", target)
				if err != nil {
					return
				}
				defer up.Close()
				_, _ = io.WriteString(c, "HTTP/1.1 200 Connection established\r\n\r\n")
				done := make(chan struct{}, 2)
				go func() { _, _ = io.Copy(up, br); done <- struct{}{} }()
				go func() { _, _ = io.Copy(c, up); done <- struct{}{} }()
				<-done
			}()
		}
	}()
	return ln.Addr().String(), asked
}

func TestProxyTunnelsAndTheProxyResolvesTheName(t *testing.T) {
	ts := newTestServer(t, ok("via proxy"), "feeds.example")
	paddr, asked := connectProxy(t, ts.srv.Listener.Addr().String())
	// Proxy on the loopback: the address rule does not apply to it (6.5).
	c, err := newClient(Config{Class: ClassCatalog, Hosts: []string{"feeds.example"}, Now: fixedNow, Proxy: "http://u:p@" + paddr}, hooks{roots: ts.roots})
	if err != nil {
		t.Fatal(err)
	}
	body, _, err := get(t, c, "https://feeds.example/x", 100)
	if err != nil || body != "via proxy" {
		t.Fatalf("%q %v", body, err)
	}
	got := <-asked
	// The name, not an address, went to the proxy, with the credentials of the line.
	if !strings.HasPrefix(got, "feeds.example:443|Basic ") {
		t.Fatalf("the proxy was asked for %q", got)
	}
}

func TestProxyClientDialsOnlyTheProxy(t *testing.T) {
	c, err := New(Config{Class: ClassRoot, Proxy: "http://127.0.0.1:3128"})
	if err != nil {
		t.Fatal(err)
	}
	dial := c.hc.Transport.(*http.Transport).DialContext
	for _, a := range []string{"93.184.216.34:443", "127.0.0.1:3129", "www.internic.net:443", "127.0.0.1:80"} {
		if conn, err := dial(context.Background(), "tcp", a); err == nil {
			conn.Close()
			t.Errorf("a proxied client dialled %s", a)
		} else if !errors.Is(err, errRefused) {
			t.Errorf("%s: %v", a, err)
		}
	}
	// A listener on the proxy's own port is reached (this test cannot bind 3128 reliably, so the
	// accepted case is covered by TestProxyTunnelsAndTheProxyResolvesTheName).
}
