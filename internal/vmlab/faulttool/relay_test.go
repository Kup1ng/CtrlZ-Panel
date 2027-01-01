package main

import (
	"context"
	"io"
	"net"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/testwait"
)

// The relay passes, delays by a growing amount and holds one direction, and keeps the order. Mutations caught: a hold that
// still passes bytes (L9 would test nothing), a delay that does not grow (L8), bytes out of order, a hold of one direction
// that stops the other.
func TestRelayDelaysAndHoldsOneDirection(t *testing.T) {
	echo, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = echo.Close() })
	go func() {
		for {
			c, err := echo.Accept()
			if err != nil {
				return
			}
			go func() { _, _ = io.Copy(c, c); _ = c.Close() }()
		}
	}()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	r := newRelay(echo.Addr().String())
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- r.serve(ctx, l) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	})
	c, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	set := func(text string, since time.Time) {
		m, err := parseRelayMode(text, since)
		if err != nil {
			t.Fatal(err)
		}
		r.mode.Store(m)
	}
	// ask sends a byte and reads it back within d.
	ask := func(b byte, d time.Duration) (time.Duration, bool) {
		start := time.Now()
		if _, err := c.Write([]byte{b}); err != nil {
			t.Fatal(err)
		}
		return time.Since(start), read(t, c, b, d)
	}
	if _, ok := ask('a', 5*time.Second); !ok {
		t.Fatal("nothing passes")
	}
	// Two seconds of delay already owed at rate 1: a byte read now is due as long after as `since` is ago.
	set("down=delay:1", time.Now().Add(-700*time.Millisecond))
	start := time.Now()
	if _, ok := ask('b', 5*time.Second); !ok || time.Since(start) < 600*time.Millisecond {
		t.Fatalf("a delayed byte came after %v", time.Since(start))
	}
	set("down=hold", time.Now())
	if _, ok := ask('c', 500*time.Millisecond); ok {
		t.Fatal("a held byte came through")
	}
	set("down=pass up=pass", time.Now())
	if !read(t, c, 'c', 5*time.Second) {
		t.Fatal("the held byte was lost")
	}
	// A read that was already waiting may still take the byte; it is then held before it is written, so no pause is needed.
	set("up=hold", time.Now())
	if _, ok := ask('d', 500*time.Millisecond); ok {
		t.Fatal("a byte of a held direction went up and came back")
	}
	set("up=pass", time.Now())
	if !read(t, c, 'd', 5*time.Second) {
		t.Fatal("the byte held on the way up was lost")
	}
	// A byte is counted after it was written on, so the client can hold the last one a moment before its counter moves.
	testwait.Until(t, 5*time.Second, "the count of the last byte", func() bool { return r.down.Load() == 4 && r.up.Load() == 4 })
	// The held byte is counted when a read took it, and is left unread when the hold came between two reads: 1 or 0.
	if r.conns.Load() != 1 || r.down.Load() != 4 || r.up.Load() != 4 || r.maxDelayMS.Load() < 600 || r.heldDown.Load() > 1 {
		t.Errorf("the counters: %s", r.stats())
	}
}

func read(t *testing.T, c net.Conn, want byte, d time.Duration) bool {
	t.Helper()
	if err := c.SetReadDeadline(time.Now().Add(d)); err != nil {
		t.Fatal(err)
	}
	var b [1]byte
	if _, err := io.ReadFull(c, b[:]); err != nil {
		return false
	}
	if b[0] != want {
		t.Fatalf("read %q, want %q: out of order", b[0], want)
	}
	return true
}

func TestRelayModeIsHeldToItsShape(t *testing.T) {
	for _, bad := range []string{"down=delay:0", "down=delay:x", "up=delay:1", "sideways=hold", "down=stop"} {
		if _, err := parseRelayMode(bad, time.Now()); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}
