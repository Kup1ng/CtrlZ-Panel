package hubfault_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
	"google.golang.org/protobuf/proto"

	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"
	policyv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/policy/v1"

	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
	"github.com/Kup1ng/CtrlZ-Panel/internal/testwait"
)

// mutePeer is a Control stream whose node takes none of the hub's bytes: it speaks HTTP/2 itself, announces a window of zero for each
// stream and never opens it. It reads every frame and answers SETTINGS and PING, so the connection is a live one that only the stream's
// flow control holds, and it goes on sending Heartbeats.
type mutePeer struct {
	n    int
	conn *tls.Conn
	wmu  sync.Mutex // the framer takes one writer at a time
	fr   *http2.Framer
	over atomic.Pointer[string] // why the stream ended, nil while it is open
}

func (p *mutePeer) end(why string) { p.over.CompareAndSwap(nil, &why) }

func (p *mutePeer) write(f func(*http2.Framer) error) {
	p.wmu.Lock()
	defer p.wmu.Unlock()
	if err := f(p.fr); err != nil {
		p.end("write: " + err.Error())
	}
}

// beat sends a Heartbeat as one gRPC message and returns its mark.
func (p *mutePeer) beat(r *running) string {
	hb, mark := r.f.heartbeat(r.now)
	b, err := proto.Marshal(&hubv1.NodeMessage{Body: &hubv1.NodeMessage_Heartbeat{Heartbeat: hb}})
	if err != nil {
		p.end("marshal: " + err.Error())
		return mark
	}
	frame := append(binary.BigEndian.AppendUint32([]byte{0}, uint32(len(b))), b...)
	p.write(func(fr *http2.Framer) error { return fr.WriteData(1, false, frame) })
	return mark
}

// mute opens the Control stream of node n and keeps it, beating every 5 s, until the test ends.
func (r *running) mute(t *testing.T, n int) *mutePeer {
	t.Helper()
	cfg := r.tlsConfig(n)
	cfg.NextProtos = []string{http2.NextProtoTLS}
	conn, err := tls.Dial("tcp", r.addr, cfg)
	if err != nil {
		t.Fatal(err)
	}
	p := &mutePeer{n: n, conn: conn, fr: http2.NewFramer(conn, conn)}
	if _, err := conn.Write([]byte(http2.ClientPreface)); err != nil {
		t.Fatal(err)
	}
	p.write(func(fr *http2.Framer) error {
		return fr.WriteSettings(http2.Setting{ID: http2.SettingInitialWindowSize, Val: 0})
	})
	var block bytes.Buffer
	enc := hpack.NewEncoder(&block)
	for _, h := range [][2]string{
		{":method", "POST"}, {":scheme", "https"}, {":authority", "localhost"}, {":path", "/" + hubv1.NodeHub_ServiceDesc.ServiceName + "/Control"},
		{"content-type", "application/grpc"}, {"te", "trailers"},
	} {
		if err := enc.WriteField(hpack.HeaderField{Name: h[0], Value: h[1]}); err != nil {
			t.Fatal(err)
		}
	}
	p.write(func(fr *http2.Framer) error {
		return fr.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, BlockFragment: block.Bytes(), EndHeaders: true})
	})

	stop, done := make(chan struct{}), make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() { // the reader: it takes the frames off the socket, so only the stream's window holds the hub back
		defer wg.Done()
		for {
			f, err := p.fr.ReadFrame()
			if err != nil {
				p.end("read: " + err.Error())
				return
			}
			switch f := f.(type) {
			case *http2.SettingsFrame:
				if !f.IsAck() {
					p.write(func(fr *http2.Framer) error { return fr.WriteSettingsAck() })
				}
			case *http2.PingFrame:
				if !f.IsAck() {
					data := f.Data
					p.write(func(fr *http2.Framer) error { return fr.WritePing(true, data) })
				}
			case *http2.HeadersFrame:
				if f.StreamEnded() {
					p.end("the hub ended the stream")
				}
			case *http2.RSTStreamFrame:
				p.end("the hub reset the stream")
			case *http2.GoAwayFrame:
				p.end("the hub closed the connection")
			case *http2.DataFrame:
				if f.Length > 0 {
					p.end("the hub sent data past a window of zero")
				}
			}
		}
	}()
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			for range 50 {
				select {
				case <-stop:
					return
				default:
				}
				time.Sleep(100 * time.Millisecond)
			}
			p.beat(r)
		}
	}()
	go func() { wg.Wait(); close(done) }()
	t.Cleanup(func() {
		close(stop)
		_ = conn.Close()
		<-done
	})
	return p
}

// writers records what the writer of each Control stream is about to send, and which goroutine that is.
type writers struct {
	mu          sync.Mutex
	nodes       map[string]map[uuid.UUID]bool // by writer goroutine
	count       map[uuid.UUID]int
	serverTimes []time.Time     // written to the watched node
	tables      map[uint64]bool // the versions of the PairTables written to the watched node
	watched     uuid.UUID
}

// goroutine names the calling goroutine, which is what tells one writer from another.
func goroutine() string {
	var b [64]byte
	f := bytes.Fields(b[:runtime.Stack(b[:], false)])
	return string(f[1])
}

func (w *writers) hook(node uuid.UUID, m *hubv1.HubMessage) {
	me := goroutine()
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.nodes[me] == nil {
		w.nodes[me] = map[uuid.UUID]bool{}
	}
	w.nodes[me][node] = true
	w.count[node]++
	if node != w.watched {
		return
	}
	switch {
	case m.GetServerTime() != nil:
		w.serverTimes = append(w.serverTimes, time.Now())
	case m.GetPairTable() != nil:
		var pt policyv1.PairTable
		if proto.Unmarshal(m.GetPairTable().GetPayload(), &pt) == nil {
			w.tables[pt.Version] = true
		}
	}
}

func (w *writers) wrote(node uuid.UUID) int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.count[node]
}

// tickLog is the evaluation loop's pool with when each tick began and what each committed. At the start of a tick it checks that the
// table of every event committed before has been written to the watched node's stream.
type tickLog struct {
	*store.Store
	w *writers

	mu       sync.Mutex
	reads    []time.Time
	unsent   []uint64 // versions committed and not yet seen written
	missed   []uint64 // versions not written before the tick after their event
	versions int
}

func (l *tickLog) HubFailRead(ctx context.Context) (store.HubFailState, error) {
	l.mu.Lock()
	l.reads = append(l.reads, time.Now())
	l.w.mu.Lock()
	for _, v := range l.unsent {
		if !l.w.tables[v] {
			l.missed = append(l.missed, v)
		}
	}
	l.w.mu.Unlock()
	l.unsent = nil
	l.mu.Unlock()
	return l.Store.HubFailRead(ctx)
}

func (l *tickLog) HubFailCommit(ctx context.Context, ev store.HubFailEvent) (uint64, error) {
	v, err := l.Store.HubFailCommit(ctx, ev)
	if err == nil {
		l.mu.Lock()
		l.unsent = append(l.unsent, v)
		l.versions++
		l.mu.Unlock()
	}
	return v, err
}

func (l *tickLog) ticks() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.reads)
}

func (l *tickLog) signed() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.versions
}

// gap is the longest time between two moments of at, and from the last of them to end.
func gap(at []time.Time, end time.Time) (longest time.Duration) {
	for i := range at {
		next := end
		if i+1 < len(at) {
			next = at[i+1]
		}
		longest = max(longest, next.Sub(at[i]))
	}
	return longest
}

// SC 8a.11 L9: each Control stream has a writer of its own that waits on nothing of another stream. With the windows of three nodes'
// streams held closed for 30 ticks, the hub ends every tick, writes ServerTime to the fourth every 10 s and each table it signs to the
// fourth before the next tick, and no writer writes to more than one stream.
//
// Mutations it catches: the streams written through a shared pool of senders of any size; a tick that waits on a writer, as on an
// unbuffered channel to it; a broadcast that stops at a stream that does not take its bytes.
func TestL9ThreeStreamsThatTakeNothingHoldBackNoOther(t *testing.T) {
	f := newFleet(t, false)
	full := f.membership([2]int{1, 2}, [2]int{3, 4})
	half := f.membership([2]int{1, 2}) // c3 and c4 out of a pair: an F0 event each way
	f.write(t, full)
	f.settled(t, full)
	pools := f.pools(t)
	stores := pools.Stores()
	evalPool, ok := stores.Eval.(*store.Store)
	if !ok {
		t.Fatalf("the loop's store is a %T", stores.Eval)
	}
	w := &writers{nodes: map[string]map[uuid.UUID]bool{}, count: map[uuid.UUID]int{}, tables: map[uint64]bool{}, watched: nodeID(4)}
	ticks := &tickLog{Store: evalPool, w: w}
	stores.Eval = ticks
	h := f.start(t, stores, time.Now, w.hook)

	fourth := h.agent(t, 4).control(t)
	fourth.keepBeating(t)
	mutes := []*mutePeer{h.mute(t, 1), h.mute(t, 2), h.mute(t, 3)}
	for _, p := range mutes {
		mark := p.beat(h)
		testwait.Until(t, 15*time.Second, "the hub to take the stream that reads nothing", func() bool {
			if why := p.over.Load(); why != nil {
				t.Fatalf("node %d: %s", p.n, *why)
			}
			hb, _, ok := h.hub.Trackers().Latest(nodeID(p.n))
			return ok && hb.GetNodeVersion() == mark && w.wrote(nodeID(p.n)) > 0
		})
	}

	// The measurement starts here: what was signed before the fourth node had a stream is not owed to it on time.
	ticks.mu.Lock()
	ticks.unsent, ticks.missed = nil, nil
	ticks.mu.Unlock()
	start, signed, next := ticks.ticks(), ticks.signed(), 0
	testwait.Until(t, 90*time.Second, "30 ticks of the loop", func() bool {
		n := ticks.ticks() - start
		if n/7 > next { // a pair change every few ticks: its F0 event is signed and pushed
			next++
			if next%2 == 1 {
				f.write(t, half)
			} else {
				f.write(t, full)
			}
		}
		return n >= 31 // one a second: 30 s from the first to the last
	})
	end := time.Now()

	for _, p := range mutes {
		if why := p.over.Load(); why != nil {
			t.Errorf("node %d: the stream that reads nothing did not stay open: %s", p.n, *why)
		}
		// One message is with the transport and one waits to be handed to it: a stream that got more was not held.
		if got := w.wrote(nodeID(p.n)); got > 3 {
			t.Errorf("node %d: %d messages were written to a stream with no window", p.n, got)
		}
	}
	ticks.mu.Lock()
	reads, missed, events := append([]time.Time(nil), ticks.reads[start:]...), append([]uint64(nil), ticks.missed...), ticks.versions-signed
	ticks.mu.Unlock()
	if g := gap(reads, end); g > 5*time.Second {
		t.Errorf("a tick of the loop took %v to be followed by the next", g)
	}
	if events < 3 {
		t.Errorf("only %d events were signed while the streams were held", events)
	}
	if len(missed) != 0 {
		t.Errorf("tables not written to the fourth node before the tick after their event: %v", missed)
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if len(w.serverTimes) < 3 {
		t.Fatalf("%d ServerTimes to the fourth node in 30 ticks", len(w.serverTimes))
	}
	// Every 10 s, looked at every 200 ms, with room for a slow runner.
	if g := gap(w.serverTimes, end); g > 11500*time.Millisecond {
		t.Errorf("the fourth node waited %v for a ServerTime", g)
	}
	for writer, nodes := range w.nodes {
		if len(nodes) != 1 {
			t.Errorf("writer %s wrote to %d streams", writer, len(nodes))
		}
	}
	if len(w.nodes) != nodeCount {
		t.Errorf("%d writers for %d streams", len(w.nodes), nodeCount)
	}
}
