package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// The relay of SC 8a.11 L8 and L9: a TCP relay on a node, between the agent and the panel, that can delay or hold one
// direction of every connection through it. It ends TCP and never TLS, so it sees only ciphertext: what it does is what a
// device on the path can do.

// relayMode is what is done to the bytes now. It is written in the control file as `down=pass up=pass`, `down=delay:0.5`
// (the delay grows by that many seconds each second), `down=hold` or `up=hold`.
type relayMode struct {
	holdDown, holdUp bool
	rate             float64   // seconds of delay added per second, hub to node
	since            time.Time // when this text was first read: a growing delay counts from there
	text             string
}

func parseRelayMode(text string, now time.Time) (*relayMode, error) {
	m := &relayMode{since: now, text: text}
	for _, f := range strings.Fields(text) {
		dir, how, _ := strings.Cut(f, "=")
		switch {
		case (dir == "down" || dir == "up") && how == "pass":
		case dir == "down" && how == "hold":
			m.holdDown = true
		case dir == "up" && how == "hold":
			m.holdUp = true
		case dir == "down" && strings.HasPrefix(how, "delay:"):
			r, err := strconv.ParseFloat(strings.TrimPrefix(how, "delay:"), 64)
			if err != nil || r <= 0 || r > 10 {
				return nil, errors.New("a delay rate is a number above 0 and at most 10")
			}
			m.rate = r
		default:
			return nil, errors.New("a mode is down=pass|hold|delay:R or up=pass|hold")
		}
	}
	return m, nil
}

// relay is the state all connections share.
type relay struct {
	target string
	mode   atomic.Pointer[relayMode]

	conns, down, up atomic.Int64 // connections accepted and bytes passed on
	maxDelayMS      atomic.Int64 // the longest any byte was held by a delay
	heldDown        atomic.Int64 // bytes from the panel that were already read when a hold kept them back; what the hold leaves unread is in no counter, so 0 does not say that nothing was held
	heldUp          atomic.Int64
}

// relayQueue bounds what one direction holds: the sender is then stopped by TCP, as by a slow path.
const relayQueue = 256

type relayChunk struct {
	b    []byte
	read time.Time
}

// pipe copies one direction. While held it neither reads nor writes, so the sender's window closes: a path that takes
// nothing. Delayed bytes keep their order.
func (r *relay) pipe(ctx context.Context, dst, src net.Conn, down bool) {
	ch := make(chan relayChunk, relayQueue)
	passed, held := &r.up, &r.heldUp
	if down {
		passed, held = &r.down, &r.heldDown
	}
	holding := func(m *relayMode) bool { return down && m.holdDown || !down && m.holdUp }
	wait := func() bool {
		select {
		case <-ctx.Done():
			return false
		case <-time.After(20 * time.Millisecond):
			return true
		}
	}
	go func() {
		defer close(ch)
		buf := make([]byte, 32*1024)
		for {
			for holding(r.mode.Load()) {
				if !wait() {
					return
				}
			}
			// A read that waits must not take bytes a hold that began meanwhile is to leave unread for long.
			_ = src.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
			n, err := src.Read(buf)
			if n > 0 {
				select {
				case ch <- relayChunk{b: append([]byte(nil), buf[:n]...), read: time.Now()}:
				case <-ctx.Done():
					return
				}
			}
			var ne net.Error
			if err != nil && !(errors.As(err, &ne) && ne.Timeout()) {
				return
			}
		}
	}()
	for c := range ch {
		var counted bool
		for {
			m := r.mode.Load()
			if holding(m) {
				if !counted {
					held.Add(int64(len(c.b)))
					counted = true
				}
				if !wait() {
					return
				}
				continue
			}
			if down && m.rate > 0 && c.read.After(m.since) {
				due := c.read.Add(time.Duration(m.rate * float64(c.read.Sub(m.since))))
				if time.Now().Before(due) {
					if !wait() {
						return
					}
					continue
				}
				if d := time.Since(c.read).Milliseconds(); d > r.maxDelayMS.Load() {
					r.maxDelayMS.Store(d)
				}
			}
			break
		}
		if _, err := dst.Write(c.b); err != nil {
			break
		}
		passed.Add(int64(len(c.b)))
	}
	if t, ok := dst.(*net.TCPConn); ok {
		_ = t.CloseWrite()
	}
}

// serve relays every connection of l to the target until ctx ends.
func (r *relay) serve(ctx context.Context, l net.Listener) error {
	ctx, cancel := context.WithCancel(ctx)
	var wg sync.WaitGroup
	defer func() {
		cancel()
		wg.Wait()
	}()
	go func() {
		<-ctx.Done()
		_ = l.Close()
	}()
	for {
		in, err := l.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return fmt.Errorf("accepting: %w", err)
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer in.Close()
			d := net.Dialer{Timeout: 10 * time.Second}
			out, err := d.DialContext(ctx, "tcp", r.target)
			if err != nil {
				return
			}
			defer out.Close()
			r.conns.Add(1)
			one, done := context.WithCancel(ctx)
			defer done()
			var both sync.WaitGroup
			for _, p := range []struct {
				dst, src net.Conn
				down     bool
			}{{in, out, true}, {out, in, false}} {
				both.Add(1)
				go func() {
					defer both.Done()
					r.pipe(one, p.dst, p.src, p.down)
					done() // one side gone ends the connection, as the reset of a relay does
				}()
			}
			<-one.Done()
			_ = in.Close()
			_ = out.Close()
			both.Wait()
		}()
	}
}

// stats is one line of what the relay did: the positive evidence that a delay or a hold really held bytes.
func (r *relay) stats() string {
	return fmt.Sprintf("conns=%d down=%d up=%d max_delay_ms=%d held_down=%d held_up=%d mode=%s\n",
		r.conns.Load(), r.down.Load(), r.up.Load(), r.maxDelayMS.Load(), r.heldDown.Load(), r.heldUp.Load(),
		strings.ReplaceAll(r.mode.Load().text, " ", ","))
}

// control reads the mode file until ctx ends, and writes the statistics to stats at each change: the last line is what the
// relay did. A file it cannot read or a mode it cannot parse leaves the last mode in force.
func (r *relay) control(ctx context.Context, control string, stats io.Writer) {
	last := ""
	for {
		if b, err := os.ReadFile(control); err == nil {
			if text := strings.TrimSpace(string(b)); text != r.mode.Load().text {
				if m, err := parseRelayMode(text, time.Now()); err == nil {
					r.mode.Store(m)
				}
			}
		}
		if s := r.stats(); s != last {
			if _, err := io.WriteString(stats, s); err == nil {
				last = s
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(200 * time.Millisecond):
		}
	}
}

func newRelay(target string) *relay {
	r := &relay{target: target}
	r.mode.Store(&relayMode{})
	return r
}

func cmdRelay(ctx context.Context, args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("relay", flag.ContinueOnError)
	listen := fs.String("listen", "", "the address to accept the agent's connections on")
	target := fs.String("target", "", "the panel's address and port")
	control := fs.String("control", "", "the file that names the mode")
	if err := parse(fs, args); err != nil || *listen == "" || *target == "" || *control == "" {
		return errUsage
	}
	l, err := net.Listen("tcp", *listen)
	if err != nil {
		return fmt.Errorf("listening: %w", err)
	}
	r := newRelay(*target)
	go r.control(ctx, *control, stdout)
	return r.serve(ctx, l)
}
