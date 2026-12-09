package hubprobe

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
)

// The proxy part is a bare TCP connect to port 443 of PROXY_IP: the dial names that address and port, nothing is written, and the
// connection is closed.
func TestProxyConnectDialsOnlyPort443AndCloses(t *testing.T) {
	var got string
	var closed atomic.Bool
	srv, cli := net.Pipe()
	defer srv.Close()
	go func() { // the peer sees the close and nothing before it
		b := make([]byte, 1)
		if n, _ := srv.Read(b); n != 0 {
			t.Errorf("the probe wrote %d bytes", n)
		}
		closed.Store(true)
	}()
	p := New(Config{Dial: func(_ context.Context, network, addr string) (net.Conn, error) {
		got = network + " " + addr
		return cli, nil
	}})
	if err := p.ProxyConnect(context.Background(), netip.MustParseAddr("203.0.113.9")); err != nil {
		t.Fatal(err)
	}
	if got != "tcp 203.0.113.9:443" {
		t.Fatalf("dialled %q", got)
	}
	deadline := time.Now().Add(2 * time.Second)
	for !closed.Load() && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if !closed.Load() {
		t.Fatal("the connection was not closed")
	}
}

func TestProxyConnectFailureIsAnError(t *testing.T) {
	p := New(Config{Dial: func(context.Context, string, string) (net.Conn, error) { return nil, errors.New("refused") }})
	if err := p.ProxyConnect(context.Background(), netip.MustParseAddr("2001:db8::1")); err == nil {
		t.Fatal("a refused connect passed")
	}
}

// A round reports a proxy result only for a target that has a PROXY_IP, and the DNS Result is the same either way.
func TestRoundReportsProxyOnlyForTargetsWithOne(t *testing.T) {
	with, without := uuid.New(), uuid.New()
	var mu sync.Mutex
	var proxy []ProxyResult
	var dnsRes []Result
	p := New(Config{
		Targets: func() []Target {
			return []Target{{ID: with, Addr: netip.MustParseAddr("192.0.2.1"), ProxyAddr: netip.MustParseAddr("192.0.2.2")}, {ID: without, Addr: netip.MustParseAddr("192.0.2.3")}}
		},
		Zone:   func() string { return "dns.example.test" },
		Report: func(r Result) { mu.Lock(); dnsRes = append(dnsRes, r); mu.Unlock() },
		ReportProxy: func(r ProxyResult) {
			mu.Lock()
			proxy = append(proxy, r)
			mu.Unlock()
		},
		Dial: func(_ context.Context, _, addr string) (net.Conn, error) {
			if addr == "192.0.2.2:443" {
				a, b := net.Pipe()
				go func() { _, _ = b.Read(make([]byte, 1)) }()
				return a, nil
			}
			return nil, errors.New("down")
		},
	})
	p.Round(context.Background())
	mu.Lock()
	defer mu.Unlock()
	if len(dnsRes) != 2 {
		t.Fatalf("%d DNS results, want 2", len(dnsRes))
	}
	if len(proxy) != 1 || proxy[0].Node != with || !proxy[0].OK {
		t.Fatalf("proxy results %+v", proxy)
	}
}
