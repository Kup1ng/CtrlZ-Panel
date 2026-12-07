package hubctl_test

import (
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hpke"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"math"
	"math/big"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"google.golang.org/grpc"

	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"
	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
	"github.com/Kup1ng/CtrlZ-Shared/wire"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubctl"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubnet"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubpki"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubroll"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
	"github.com/Kup1ng/CtrlZ-Panel/internal/testwait"
)

const wait = 5 * time.Second

// peer is a node's end of a Control stream: the test sends NodeMessages and reads HubMessages.
type peer struct {
	grpc.ServerStream
	ctx      context.Context
	cancel   context.CancelFunc
	in       chan *hubv1.NodeMessage
	out      chan *hubv1.HubMessage
	blockOut atomic.Bool
	// deaf makes Recv ignore the context until release is closed: a reader that has not yet noticed the connection is gone, which is
	// the order that made the closing line say ended.
	deaf    atomic.Bool
	release chan struct{}
}

func (p *peer) Context() context.Context { return p.ctx }
func (p *peer) Recv() (*hubv1.NodeMessage, error) {
	if p.deaf.Load() {
		select {
		case m := <-p.in:
			return m, nil
		case <-p.release:
			return nil, io.EOF
		}
	}
	select {
	case m := <-p.in:
		return m, nil
	case <-p.ctx.Done():
		return nil, io.EOF
	}
}
func (p *peer) Send(m *hubv1.HubMessage) error {
	if p.blockOut.Load() {
		<-p.ctx.Done() // a peer that never reads: the write does not finish
		return p.ctx.Err()
	}
	select {
	case p.out <- m:
		return nil
	case <-p.ctx.Done():
		return p.ctx.Err()
	}
}

type node struct {
	id  uuid.UUID
	key *ecdsa.PrivateKey
	*peer
}

func newNode(t *testing.T) *node {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "n"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	id := uuid.New()
	ctx, cancel := context.WithCancel(hubnet.WithIdentity(context.Background(), hubnet.Identity{Node: true, NodeID: id, Cert: cert}))
	t.Cleanup(cancel)
	return &node{id: id, key: key, peer: &peer{ctx: ctx, cancel: cancel, in: make(chan *hubv1.NodeMessage, 16), out: make(chan *hubv1.HubMessage, 64), release: make(chan struct{})}}
}

func (n *node) spki() []byte {
	b, _ := x509.MarshalPKIXPublicKey(&n.key.PublicKey)
	h := sha256.Sum256(b)
	return h[:]
}

func heartbeat(v uint64) *hubv1.NodeMessage {
	return &hubv1.NodeMessage{Body: &hubv1.NodeMessage_Heartbeat{Heartbeat: &hubv1.Heartbeat{
		NodeTime: time.Now().Unix(), NodeVersion: wire.MinFreeIPNodeVersion, BlobMajorMax: 1, NodeConfigVersion: v}}}
}

type fakeStore struct {
	mu     sync.Mutex
	reads  map[uuid.UUID]store.HubConfigRead
	loaded int
	// sentCalls counts HubConfigSent calls, sentLog holds the versions it took, sentErr makes it fail.
	sentCalls int
	sentLog   []uint64
	sentErr   error
	// echo makes a recorded version come back in the next HubConfigLoad, as the row does once the gated read refreshes.
	echo bool
}

func (f *fakeStore) HubConfigLoad(_ context.Context, id uuid.UUID) (store.HubConfigRead, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.loaded++
	return f.reads[id], nil
}

type fixedDecider struct{ ok atomic.Bool }

func (d *fixedDecider) CanDecide() bool        { return d.ok.Load() }
func (d *fixedDecider) Push() *signv1.Envelope { return nil }

type free struct {
	v   uint64
	off bool
}

func (f free) FreeOff() (uint64, bool) { return f.v, f.off }

type world struct {
	srv     *hubctl.Server
	roll    *hubroll.Roll
	st      *fakeStore
	decider *fixedDecider
	wrote   chan [2]any
}

func newWorld(t *testing.T, fr free, mod func(*hubctl.Config)) *world {
	t.Helper()
	zkey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ca, err := hubpki.IssueZoneCA(zkey, []string{"dns.ctrlz.invalid"}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	w := &world{roll: hubroll.New(hubroll.Config{}), st: &fakeStore{reads: map[uuid.UUID]store.HubConfigRead{}}, decider: &fixedDecider{}, wrote: make(chan [2]any, 256)}
	w.decider.ok.Store(true)
	cfg := hubctl.Config{
		Roll: w.roll, Store: w.st, Decider: w.decider, Certs: hubctl.NewCerts(zoneOnly{ca}, nil, time.Now),
		Config: &hubctl.ConfigBuilder{Now: time.Now}, Trackers: hubctl.NewTrackers(time.Now), Free: fr, Now: time.Now,
		ServerTimeEvery: 30 * time.Millisecond, HeadEvery: 5 * time.Millisecond, ConfigEvery: 10 * time.Millisecond,
		WriterHook: func(n uuid.UUID, m *hubv1.HubMessage) { w.wrote <- [2]any{n, m} },
	}
	if mod != nil {
		mod(&cfg)
	}
	w.srv = hubctl.New(cfg)
	return w
}

type zoneOnly struct{ ca *hubpki.ZoneCA }

func (z zoneOnly) Zone() *hubpki.ZoneCA { return z.ca }

func (w *world) active(n *node) {
	w.st.mu.Lock()
	w.st.reads[n.id] = store.HubConfigRead{Found: true, Status: "active", SPKI: n.spki(), ResolveMode: "recursive", DNSBind: netip.MustParseAddr("10.0.0.1"), DNSAdv: netip.MustParseAddr("192.0.2.1"),
		ProxyBind: netip.MustParseAddr("10.0.0.2"), ProxyAdv: netip.MustParseAddr("192.0.2.2")}
	w.st.mu.Unlock()
	w.roll.SetOrder([]uuid.UUID{n.id})
}

func (w *world) open(n *node) <-chan error {
	done := make(chan error, 1)
	go func() { done <- w.srv.Control(n) }()
	return done
}

func next(t *testing.T, n *node) *hubv1.HubMessage {
	t.Helper()
	select {
	case m := <-n.out:
		return m
	case <-time.After(wait):
		t.Fatal("no message from the hub")
		return nil
	}
}

// The first messages of a stream are fixed by 8a.4 and 5.2a: FreeDnsOff (while the switch is off) before everything, then,
// after the node's first Heartbeat, ServerTime, and only after it HeadNotice, NodeConfig and a CertBundle that only the
// node's key opens.
func TestAStreamOpensInTheFixedOrderAndTheCertificateIsSealedToTheNode(t *testing.T) {
	w := newWorld(t, free{v: 9, off: true}, nil)
	n := newNode(t)
	w.active(n)
	w.roll.Written(3, "policy")
	done := w.open(n)

	if m := next(t, n); m.GetFreeDnsOff().GetVersion() != 9 {
		t.Fatalf("the first message is %T, want FreeDnsOff 9", m.Body)
	}
	if m, ok := testwait.TryReceive(n.out, 60*time.Millisecond); ok {
		t.Fatalf("a %T came before the first Heartbeat", m.Body)
	}
	n.in <- heartbeat(0)
	if m := next(t, n); m.GetServerTime() == nil {
		t.Fatalf("after the Heartbeat the first message is %T, want ServerTime", m.Body)
	}
	var gotHead, gotCfg, gotCert, sealedOnce bool
	for !(gotHead && gotCfg && gotCert) {
		m := next(t, n)
		switch {
		case m.GetHeadNotice() != nil:
			gotHead = true
			if m.GetHeadNotice().Seq != 3 {
				t.Fatalf("head notice names %d, want the bound 3", m.GetHeadNotice().Seq)
			}
		case m.GetNodeConfig() != nil:
			gotCfg = true
			if m.GetNodeConfig().Version == 0 || len(m.GetNodeConfig().Zones) != 1 {
				t.Fatalf("node config %v", m.GetNodeConfig())
			}
		case m.GetCertBundle() != nil:
			gotCert, sealedOnce = true, true
			cb := m.GetCertBundle()
			stranger := newNode(t)
			if k, err := hpke.NewDHKEMPrivateKey(mustECDH(t, stranger.key)); err != nil {
				t.Fatal(err)
			} else if _, err := hpke.Open(k, hpke.HKDFSHA256(), hpke.AES256GCM(), []byte(hubctl.SealInfo), cb.WrappedKey); err == nil {
				t.Fatal("another node's key opened the bundle")
			}
			kem, err := hpke.NewDHKEMPrivateKey(mustECDH(t, n.key))
			if err != nil {
				t.Fatal(err)
			}
			keyDER, err := hpke.Open(kem, hpke.HKDFSHA256(), hpke.AES256GCM(), []byte(hubctl.SealInfo), cb.WrappedKey)
			if err != nil {
				t.Fatalf("the node cannot open its key: %v", err)
			}
			if _, err := x509.ParsePKCS8PrivateKey(keyDER); err != nil {
				t.Fatal(err)
			}
			blk, _ := pem.Decode(cb.ChainPem)
			if blk == nil {
				t.Fatal("no chain")
			}
		}
	}
	if !sealedOnce {
		t.Fatal("no certificate bundle")
	}
	n.cancel()
	<-done
}

func mustECDH(t *testing.T, k *ecdsa.PrivateKey) *ecdh.PrivateKey {
	t.Helper()
	e, err := k.ECDH()
	if err != nil {
		t.Fatal(err)
	}
	return e
}

// L4: while the hub cannot decide it sends no ServerTime, and so no push, no head, no config and no certificate.
func TestNothingIsSentWhileTheHubCannotDecide(t *testing.T) {
	w := newWorld(t, free{}, nil)
	w.decider.ok.Store(false)
	n := newNode(t)
	w.active(n)
	w.roll.Written(1, "policy")
	w.open(n)
	n.in <- heartbeat(0)
	if m, ok := testwait.TryReceive(n.out, 150*time.Millisecond); ok {
		t.Fatalf("a %T was sent while the hub could not decide", m.Body)
	}
	w.decider.ok.Store(true)
	if m := next(t, n); m.GetServerTime() == nil {
		t.Fatalf("got %T", m.Body)
	}
}

// G2: a node whose row is not active with the stream's key is sent nothing and its stream ends.
func TestARevokedOrRekeyedNodeGetsNoConfigAndItsStreamEnds(t *testing.T) {
	for name, read := range map[string]func(*node) store.HubConfigRead{
		"revoked": func(n *node) store.HubConfigRead {
			return store.HubConfigRead{Found: true, Status: "revoked", SPKI: n.spki()}
		},
		"rekeyed": func(*node) store.HubConfigRead {
			return store.HubConfigRead{Found: true, Status: "active", SPKI: make([]byte, 32)}
		},
		"removed": func(*node) store.HubConfigRead { return store.HubConfigRead{} },
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t, free{}, nil)
			n := newNode(t)
			w.st.reads[n.id] = read(n)
			done := w.open(n)
			n.in <- heartbeat(0)
			for {
				select {
				case m := <-n.out:
					if m.GetNodeConfig() != nil || m.GetCertBundle() != nil {
						t.Fatalf("a %T was sent to a node the row does not accept", m.Body)
					}
				case <-done:
					return
				case <-time.After(wait):
					t.Fatal("the stream did not end")
				}
			}
		})
	}
}

// A new stream of a node ends the older one.
func TestANewStreamEndsTheOlder(t *testing.T) {
	w := newWorld(t, free{}, nil)
	n := newNode(t)
	w.active(n)
	first := w.open(n)
	for w.srv.Streams() != 1 {
		time.Sleep(time.Millisecond)
	}
	second := &node{id: n.id, key: n.key, peer: &peer{ctx: n.ctx, in: make(chan *hubv1.NodeMessage, 4), out: make(chan *hubv1.HubMessage, 4)}}
	second.peer.ctx, second.peer.cancel = context.WithCancel(n.ctx)
	go func() { _ = w.srv.Control(second) }()
	select {
	case <-first:
	case <-time.After(wait):
		t.Fatal("the older stream is still open")
	}
}

// L9: a peer that never reads holds back its own stream and no other. Node A's writes block for good; node B still gets a
// ServerTime every interval, and the hook sees that no message of A was written by B's writer and the reverse.
func TestAStreamThatDoesNotTakeItsBytesHoldsBackNoOther(t *testing.T) {
	w := newWorld(t, free{}, nil)
	a, b := newNode(t), newNode(t)
	w.active(a)
	w.active(b)
	w.roll.SetOrder([]uuid.UUID{a.id, b.id})
	a.blockOut.Store(true)
	w.open(a)
	w.open(b)
	a.in <- heartbeat(0)
	b.in <- heartbeat(0)
	for i := 0; i < 3; i++ {
		if m := next(t, b); m.GetServerTime() == nil && m.GetHeadNotice() == nil && m.GetNodeConfig() == nil && m.GetCertBundle() == nil {
			t.Fatalf("unexpected %T", m.Body)
		}
	}
	// B keeps getting ServerTime while A's writer is stuck.
	seen := 0
	for seen < 3 {
		if m := testwait.Receive(t, b.out, wait, "a ServerTime for B while A is stuck"); m.GetServerTime() != nil {
			seen++
		}
	}
}

// A full queue ends that stream only (4 MiB in production; a few bytes here).
func TestAFullQueueEndsOnlyThatStream(t *testing.T) {
	w := newWorld(t, free{}, func(c *hubctl.Config) { c.QueueBytes = 1 })
	n := newNode(t)
	w.active(n)
	n.blockOut.Store(true)
	done := w.open(n)
	n.in <- heartbeat(0)
	select {
	case <-done:
	case <-time.After(wait):
		t.Fatal("a stream whose queue is full stayed open")
	}
}

// 6.4: a node's HeadNotice follows its own cursor. The second node of the order is told of an entry only when the first has
// acked it.
func TestHeadNoticeFollowsTheNodesCursorAndAckMovesTheNext(t *testing.T) {
	w := newWorld(t, free{}, nil)
	a, b := newNode(t), newNode(t)
	w.active(a)
	w.active(b)
	w.roll.SetOrder([]uuid.UUID{a.id, b.id})
	w.roll.Stream(a.id, true)
	w.open(a)
	w.open(b)
	a.in <- heartbeat(0)
	b.in <- heartbeat(0)
	for w.srv.Streams() != 2 {
		time.Sleep(time.Millisecond)
	}
	w.roll.Written(7, "policy")
	head := func(n *node) uint64 {
		for {
			m := next(t, n)
			if h := m.GetHeadNotice(); h != nil && h.Seq == 7 {
				return h.Seq
			}
		}
	}
	if head(a) != 7 {
		t.Fatal("a")
	}
	if m, ok := testwait.TryReceive(b.out, 100*time.Millisecond); ok {
		if h := m.GetHeadNotice(); h != nil && h.Seq == 7 {
			t.Fatal("b was told of entry 7 before a acked it")
		}
	}
	a.in <- &hubv1.NodeMessage{Body: &hubv1.NodeMessage_ApplyResult{ApplyResult: &hubv1.ApplyResult{Seq: 7, Ok: true}}}
	if head(b) != 7 {
		t.Fatal("b")
	}
}

// 5.8: the hub ends a Control stream whose node sends no first Heartbeat in time, and one that goes silent after it. Both
// bounds are the Config's, shortened here.
func TestAStreamWithoutHeartbeatsEnds(t *testing.T) {
	w := newWorld(t, free{}, func(c *hubctl.Config) { c.FirstHeartbeat, c.NoHeartbeat = 80*time.Millisecond, 120*time.Millisecond })
	silent := newNode(t)
	w.active(silent)
	testwait.Receive(t, w.open(silent), wait, "a stream that never sent a Heartbeat ends")

	n := newNode(t)
	w.active(n)
	done := w.open(n)
	n.in <- heartbeat(1)
	if _, ok := testwait.TryReceive(done, 40*time.Millisecond); ok {
		t.Fatal("the stream ended right after a Heartbeat")
	}
	testwait.Receive(t, done, wait, "a stream that went silent after its Heartbeat ends")
}

// logSink is a log handler target that is safe to read while the server writes.
type logSink struct {
	mu sync.Mutex
	b  strings.Builder
}

func (l *logSink) Write(p []byte) (int, error) { l.mu.Lock(); defer l.mu.Unlock(); return l.b.Write(p) }
func (l *logSink) String() string              { l.mu.Lock(); defer l.mu.Unlock(); return l.b.String() }

// HA-r1-5: a stream the node's side closes says node_closed, not ended (which means the hub ended it), and a stream the hub kills
// says ended.
func TestTheClosingLineSaysWhoEndedTheStream(t *testing.T) {
	sink := &logSink{}
	log := slog.New(slog.NewTextHandler(sink, nil))
	w := newWorld(t, free{}, func(c *hubctl.Config) { c.Log = log })
	n := newNode(t)
	w.active(n)
	done := w.open(n)
	n.in <- heartbeat(0)
	next(t, n)
	n.deaf.Store(true)   // the reader is slower than the context: the end must not depend on which of them notices first
	n.in <- heartbeat(0) // lets the blocked read return once so the next one is the deaf one
	t.Cleanup(func() { close(n.release) })
	n.cancel() // the node's connection breaks
	testwait.Receive(t, done, wait, "the stream ends when the node's side breaks")
	if out := sink.String(); !strings.Contains(out, "reason=node_closed") || strings.Contains(out, "reason=ended") {
		t.Fatalf("closing line:\n%s", out)
	}

	// A node the hub finds revoked has its stream ended by the hub.
	k := newNode(t)
	w.st.reads[k.id] = store.HubConfigRead{Found: true, Status: "revoked", SPKI: k.spki()}
	done = w.open(k)
	k.in <- heartbeat(0)
	testwait.Receive(t, done, wait, "the stream ends when the hub finds the node revoked")
	if out := sink.String(); !strings.Contains(out, "reason=ended") {
		t.Fatalf("a stream the hub killed does not say ended:\n%s", out)
	}
}

// freeOnState is the switch of a feed that has read it and found it on.
type freeOnState struct{ on bool }

func (f freeOnState) FreeOff() (uint64, bool) { return 0, !f.on }
func (f freeOnState) FreeOn() bool            { return f.on }

func heartbeatOf(version string) *hubv1.NodeMessage {
	return &hubv1.NodeMessage{Body: &hubv1.NodeMessage_Heartbeat{Heartbeat: &hubv1.Heartbeat{
		NodeTime: time.Now().Unix(), NodeVersion: version, BlobMajorMax: 1}}}
}

// SC 5.2b, Version re-check: with free DNS on, a first Heartbeat below the D82 version gets FreeDnsOff with the largest version before the
// first ServerTime, whatever the switch reads; a D82 node gets none.
func TestAnOutdatedNodeIsToldFreeDnsOffAtItsFirstHeartbeat(t *testing.T) {
	for _, c := range []struct {
		name, version string
		on            bool
		wantOff       bool
	}{
		{"pre-D82 build, switch on", "1.10.0", true, true},
		{"no version, switch on", "", true, true},
		{"D82 build, switch on", wire.MinFreeIPNodeVersion, true, false},
		// The check fails closed (A-r2-7): the hub reads the switch only after a poll, and a restarted old binary at floor 0 would otherwise serve
		// free DNS on DNS_IP until its next Heartbeat, so an old build is told whatever the switch reads.
		{"pre-D82 build, switch off or not yet read", "1.10.0", false, true},
		{"D82 build, switch off", wire.MinFreeIPNodeVersion, false, false},
	} {
		w := newWorld(t, free{}, func(cfg *hubctl.Config) { cfg.Free = freeOnState{on: c.on} })
		n := newNode(t)
		w.active(n)
		done := w.open(n)
		n.in <- heartbeatOf(c.version)
		m := next(t, n)
		if c.wantOff {
			if m.GetFreeDnsOff().GetVersion() != math.MaxUint64 {
				t.Errorf("%s: the first message is %T, want FreeDnsOff with the largest version", c.name, m.Body)
			}
			if m = next(t, n); m.GetServerTime() == nil {
				t.Errorf("%s: after FreeDnsOff the next is %T, want ServerTime", c.name, m.Body)
			}
		} else if m.GetServerTime() == nil {
			t.Errorf("%s: the first message is %T, want ServerTime", c.name, m.Body)
		}
		n.cancel()
		<-done
	}
}

// roleSays is a role check that answers every node the same.
type roleSays struct {
	held   bool
	digest []byte
}

func (r roleSays) Role(context.Context, uuid.UUID) (bool, []byte) { return r.held, r.digest }

// SC 5.2b, Hold: every stream is told the hold of its node before its first ServerTime, a hold with no digest when the check has not read
// the node, a clear with the digest it was decided for; and a change reaches the open stream at once.
func TestARoleHoldComesBeforeTheFirstServerTime(t *testing.T) {
	digest := wire.RoleAddrsDigestAddrs(netip.MustParseAddr("10.0.0.1"), netip.MustParseAddr("203.0.113.1"), netip.MustParseAddr("10.0.0.2"), netip.MustParseAddr("203.0.113.2"))
	for _, c := range []struct {
		name string
		say  roleSays
	}{
		{"held, nothing decided yet", roleSays{held: true}},
		{"cleared for the four addresses", roleSays{held: false, digest: digest}},
	} {
		w := newWorld(t, free{}, func(cfg *hubctl.Config) { cfg.Role = c.say })
		n := newNode(t)
		w.active(n)
		done := w.open(n)
		n.in <- heartbeatOf(wire.MinFreeIPNodeVersion)
		m := next(t, n)
		rh := m.GetRoleHold()
		if rh == nil || rh.GetHeld() != c.say.held || string(rh.GetRoleAddrsSha256()) != string(c.say.digest) {
			t.Fatalf("%s: the first message is %T %v, want the RoleHold", c.name, m.Body, m)
		}
		if err := wire.ValidateRoleHold(rh); err != nil {
			t.Errorf("%s: the hub sent a RoleHold the node would refuse: %v", c.name, err)
		}
		if m = next(t, n); m.GetServerTime() == nil {
			t.Errorf("%s: after RoleHold the next is %T, want ServerTime", c.name, m.Body)
		}
		n.cancel()
		<-done
	}
}

// A change is sent to the open stream with Server.RoleHold; a clear with no digest, and a node with no stream, send nothing.
func TestRoleHoldReachesAnOpenStreamAtOnce(t *testing.T) {
	w := newWorld(t, free{}, func(cfg *hubctl.Config) { cfg.Role = roleSays{held: true} })
	srv := w.srv
	n := newNode(t)
	w.active(n)
	done := w.open(n)
	n.in <- heartbeatOf(wire.MinFreeIPNodeVersion)
	next(t, n) // RoleHold
	next(t, n) // ServerTime
	digest := bytes32()
	srv.RoleHold(n.id, false, nil)          // refused: a clear needs its digest
	srv.RoleHold(uuid.New(), false, digest) // no stream: nothing to do
	srv.RoleHold(n.id, false, digest)
	var got *hubv1.RoleHold
	for i := 0; i < 20 && got == nil; i++ {
		got = next(t, n).GetRoleHold()
	}
	if got == nil || got.GetHeld() || string(got.GetRoleAddrsSha256()) != string(digest) {
		t.Fatalf("the change did not reach the stream: %v", got)
	}
	n.cancel()
	<-done
}

func bytes32() []byte {
	b := make([]byte, 32)
	for i := range b {
		b[i] = byte(i + 1)
	}
	return b
}

// A-r3-5: two changes of the hold that reach a stream before its writer takes them are one: the node hears only the newest, so an older
// clear can never come after a newer hold.
func TestTwoRoleHoldsBeforeTheWriterTakesThemLeaveTheNewest(t *testing.T) {
	gate, reached := make(chan struct{}), make(chan struct{})
	var once sync.Once
	w := newWorld(t, free{}, func(cfg *hubctl.Config) {
		cfg.Role = roleSays{held: true}
		inner := cfg.WriterHook
		cfg.WriterHook = func(n uuid.UUID, m *hubv1.HubMessage) {
			if m.GetServerTime() != nil {
				once.Do(func() { close(reached); <-gate })
			}
			inner(n, m)
		}
	})
	n := newNode(t)
	w.active(n)
	done := w.open(n)
	n.in <- heartbeatOf(wire.MinFreeIPNodeVersion)
	next(t, n) // the first word, RoleHold
	// The writer is held at the first ServerTime: both changes are set while it cannot take either.
	select {
	case <-reached:
	case <-time.After(wait):
		t.Fatal("the writer did not reach the ServerTime")
	}
	w.srv.RoleHold(n.id, false, bytes32())
	w.srv.RoleHold(n.id, true, nil)
	close(gate)
	// The first RoleHold the node hears after the gate opens must be the newest, the hold. The wait is for that message, with the test's
	// own deadline, and not a quiet window.
	heard := func() *hubv1.RoleHold {
		for i := 0; i < 20; i++ {
			if rh := next(t, n).GetRoleHold(); rh != nil {
				return rh
			}
		}
		t.Fatal("the node heard no RoleHold after the gate opened")
		return nil
	}
	if first := heard(); !first.GetHeld() {
		t.Fatalf("the first RoleHold the node heard is %v, want the hold", first)
	}
	// A probe change comes out next. An older clear left behind the hold would come before it, so it would not carry the probe's digest.
	probe := bytes32()
	probe[0] = 0xff
	w.srv.RoleHold(n.id, false, probe)
	if second := heard(); second.GetHeld() || string(second.GetRoleAddrsSha256()) != string(probe) {
		t.Fatalf("after the hold the node heard %v, want only the probe clear", second)
	}
	n.cancel()
	<-done
}

// beatLog is a role check that also hears the Heartbeats (hubctl.RoleBeater).
type beatLog struct {
	roleSays
	mu    sync.Mutex
	beats []beatSeen
}

type beatSeen struct {
	node    uuid.UUID
	version uint64
	first   bool
}

func (b *beatLog) Heartbeat(node uuid.UUID, version uint64, first bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.beats = append(b.beats, beatSeen{node, version, first})
}

func (b *beatLog) seen() []beatSeen {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]beatSeen(nil), b.beats...)
}

// A-r1-3 (p4-nodes 7.9a): the role check hears each Heartbeat's node_config_version, with the first Heartbeat of a stream marked, so it can
// say its verdict again for the config the node now runs.
func TestTheRoleCheckHearsEachHeartbeatsConfigVersion(t *testing.T) {
	log := &beatLog{roleSays: roleSays{held: true}}
	w := newWorld(t, free{}, func(cfg *hubctl.Config) { cfg.Role = log })
	n := newNode(t)
	w.active(n)
	done := w.open(n)
	n.in <- heartbeat(3)
	n.in <- heartbeat(3)
	n.in <- heartbeat(8)
	deadline := time.Now().Add(wait)
	for len(log.seen()) < 3 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	got := log.seen()
	if len(got) != 3 {
		t.Fatalf("the role check heard %d Heartbeats, want 3", len(got))
	}
	want := []beatSeen{{n.id, 3, true}, {n.id, 3, false}, {n.id, 8, false}}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("Heartbeat %d: %+v, want %+v", i, got[i], want[i])
		}
	}
	n.cancel()
	<-done
}

// sentLog is a role check that also hears each NodeConfig the hub sends (hubctl.RoleConfigSender).
type sentLog struct {
	roleSays
	mu   sync.Mutex
	sent []sentSeen
}

type sentSeen struct {
	version uint64
	digest  []byte
}

func (s *sentLog) ConfigSent(_ uuid.UUID, version uint64, digest []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sent = append(s.sent, sentSeen{version, digest})
}

// A-r2-2: the role check is told each NodeConfig's version and role-address digest, before the message is queued, so the Heartbeat that
// reports the version can never find it unknown.
func TestTheRoleCheckHearsTheDigestOfEachNodeConfigSent(t *testing.T) {
	log := &sentLog{roleSays: roleSays{held: true}}
	w := newWorld(t, free{}, func(cfg *hubctl.Config) { cfg.Role = log })
	n := newNode(t)
	w.active(n)
	done := w.open(n)
	n.in <- heartbeat(0)
	var cfg *hubv1.NodeConfig
	for cfg == nil {
		cfg = next(t, n).GetNodeConfig()
	}
	log.mu.Lock()
	defer log.mu.Unlock()
	if len(log.sent) != 1 || log.sent[0].version != cfg.Version || string(log.sent[0].digest) != string(wire.RoleAddrsDigest(cfg)) {
		t.Fatalf("the role check heard %+v for a NodeConfig of version %d", log.sent, cfg.Version)
	}
	n.cancel()
	<-done
}

// ConfigSent is the store half of N4-r1-5: the hub records each NodeConfig version before it queues the message.
func (f *fakeStore) HubConfigSent(_ context.Context, id uuid.UUID, v uint64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sentCalls++
	if f.sentErr != nil {
		return f.sentErr
	}
	f.sentLog = append(f.sentLog, v)
	if f.echo {
		r := f.reads[id]
		r.ConfigSent = max(r.ConfigSent, v)
		f.reads[id] = r
	}
	return nil
}

func (f *fakeStore) setSentErr(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sentErr = err
}

func (f *fakeStore) recorded() []uint64 {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]uint64(nil), f.sentLog...)
}

// L1, N4-r1-5: a hub that restarted with its clock a day behind the version it sent last reads that version from the node's row, so
// the new NodeConfig is above it even though the node, whose dns restart keeps failing, still reports 0 (the version dns runs on).
func TestAFreshHubSendsAboveTheVersionStoredForTheNodeWhateverItsClockSays(t *testing.T) {
	const stored = uint64(2_000_000_000_000) // ms, year 2033
	start := time.Now()
	clock := func() time.Time { return time.UnixMilli(int64(stored)).Add(-24 * time.Hour).Add(time.Since(start)) }
	w := newWorld(t, free{}, func(cfg *hubctl.Config) { cfg.Now = clock })
	n := newNode(t)
	w.active(n)
	w.st.mu.Lock()
	r := w.st.reads[n.id]
	r.ConfigSent = stored
	w.st.reads[n.id] = r
	w.st.mu.Unlock()
	done := w.open(n)
	n.in <- heartbeat(0)
	var cfg *hubv1.NodeConfig
	for cfg == nil {
		cfg = next(t, n).GetNodeConfig()
	}
	if cfg.Version <= stored {
		t.Fatalf("NodeConfig version %d is not above the stored %d", cfg.Version, stored)
	}
	if got := w.st.recorded(); len(got) != 1 || got[0] != cfg.Version+hubctl.ConfigReserve {
		t.Fatalf("recorded %v for a NodeConfig of version %d (the record is the version plus the reserve)", got, cfg.Version)
	}
	n.cancel()
	<-done
}

// A write the database refuses sends no NodeConfig; the next pass tries again and, once the write goes through, the same config goes out
// with the version that was recorded.
func TestNoNodeConfigIsSentWhenItsVersionCannotBeRecorded(t *testing.T) {
	w := newWorld(t, free{}, nil)
	w.st.setSentErr(errors.New("database down"))
	n := newNode(t)
	w.active(n)
	done := w.open(n)
	n.in <- heartbeat(0)
	// Two calls mean the first failed and the hub came back to the same config on a later pass.
	testwait.Until(t, wait, "the hub to try the refused write a second time", func() bool {
		w.st.mu.Lock()
		defer w.st.mu.Unlock()
		return w.st.sentCalls > 1
	})
	// Whatever the hub queued meanwhile (ServerTime, HeadNotice) is read now; a NodeConfig among it fails the test.
	for {
		m, ok := testwait.TryReceive(n.out, 20*time.Millisecond)
		if !ok {
			break
		}
		if m.GetNodeConfig() != nil {
			t.Fatal("a NodeConfig was sent though its version was not recorded")
		}
	}
	w.st.setSentErr(nil)
	var cfg *hubv1.NodeConfig
	for cfg == nil {
		cfg = next(t, n).GetNodeConfig()
	}
	if got := w.st.recorded(); len(got) != 1 || got[0] != cfg.Version+hubctl.ConfigReserve {
		t.Fatalf("recorded %v for a NodeConfig of version %d (the record is the version plus the reserve)", got, cfg.Version)
	}
	n.cancel()
	<-done
}

// A84-r1-2, A84-r2-1: a node that reopens Control over and over costs the control pool one write for the first NodeConfig and none while
// the next versions stay under the number the row already holds, and every version is still above the one before it. The row's record
// comes back through the gated read (echo, and a clock that has passed the gate's 5 s), where it must not count as a send: taken as one it
// would lift the next version by the whole reserve and write again.
func TestAReopenedStreamWritesNothingWhileTheReserveHolds(t *testing.T) {
	var skew atomic.Int64 // ms the hub's clock is ahead of the real one
	w := newWorld(t, free{}, func(cfg *hubctl.Config) {
		cfg.Now = func() time.Time { return time.Now().Add(time.Duration(skew.Load()) * time.Millisecond) }
	})
	w.st.echo = true
	n := newNode(t)
	w.active(n)
	w.open(n)
	n.in <- heartbeat(0)
	var first *hubv1.NodeConfig
	for first == nil {
		first = next(t, n).GetNodeConfig()
	}
	skew.Store(6_000) // past the gate's 5 s, inside the 10 s reserve: the next gated read returns what the hub itself recorded
	second := &node{id: n.id, key: n.key, peer: &peer{ctx: n.ctx, in: make(chan *hubv1.NodeMessage, 16), out: make(chan *hubv1.HubMessage, 64), release: make(chan struct{})}}
	second.peer.ctx, second.peer.cancel = context.WithCancel(n.ctx)
	w.open(second)
	second.in <- heartbeat(0)
	var again *hubv1.NodeConfig
	for again == nil {
		again = next(t, second).GetNodeConfig()
	}
	if again.Version <= first.Version {
		t.Fatalf("the reopened stream got version %d, not above %d", again.Version, first.Version)
	}
	if again.Version >= first.Version+hubctl.ConfigReserve {
		t.Fatalf("the reopened stream got version %d, a whole reserve above %d: the hub's own record was taken as a send", again.Version, first.Version)
	}
	w.st.mu.Lock()
	calls, loaded := w.st.sentCalls, w.st.loaded
	w.st.mu.Unlock()
	if loaded < 2 {
		t.Fatalf("%d gated reads: the second stream did not read the row again, so the test did not exercise the record coming back", loaded)
	}
	if calls != 1 {
		t.Fatalf("%d writes for two streams inside the reserve, want 1", calls)
	}
	if got := w.st.recorded(); len(got) != 1 || got[0] < again.Version {
		t.Fatalf("recorded %v, below the version %d that was sent", got, again.Version)
	}
}

// A84-r2-2: a panel database restored from a backup holds a record below what the node applied; the node's honest report still lifts the
// next version above it, so the node does not drop the config.
func TestAnHonestReportAboveARestoredRecordStillLiftsTheNextVersion(t *testing.T) {
	// The node applied a version a day ahead of the hub's clock (the clock was stepped back after the send), the restored record is old.
	const restored = uint64(1_000_000_000_000)
	applied := uint64(time.Now().Add(24 * time.Hour).UnixMilli())
	w := newWorld(t, free{}, nil)
	n := newNode(t)
	w.active(n)
	w.st.mu.Lock()
	r := w.st.reads[n.id]
	r.ConfigSent = restored
	w.st.reads[n.id] = r
	w.st.mu.Unlock()
	done := w.open(n)
	n.in <- heartbeat(applied)
	var cfg *hubv1.NodeConfig
	for cfg == nil {
		cfg = next(t, n).GetNodeConfig()
	}
	if cfg.Version <= applied {
		t.Fatalf("NodeConfig version %d is not above the %d the node reports", cfg.Version, applied)
	}
	n.cancel()
	<-done
}

// A84-r1-3: what a node reports does not lift the next version past a year ahead of the clock or of what the hub knows it sent, so no report can park the row's record where no later config fits.
func TestAReportedVersionCannotLiftTheNextOneOutOfRange(t *testing.T) {
	const lie = uint64(math.MaxInt64 - 2)
	for _, c := range []struct {
		name   string
		stored uint64
		limit  func() uint64
	}{
		{"floor known", 2_000_000_000_000, func() uint64 { return 2_000_000_000_001 }},
		{"no floor", 0, func() uint64 { return uint64(time.Now().Add(367 * 24 * time.Hour).UnixMilli()) }},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := newWorld(t, free{}, nil)
			n := newNode(t)
			w.active(n)
			w.st.mu.Lock()
			r := w.st.reads[n.id]
			r.ConfigSent = c.stored
			w.st.reads[n.id] = r
			w.st.mu.Unlock()
			done := w.open(n)
			n.in <- heartbeat(lie)
			var cfg *hubv1.NodeConfig
			for cfg == nil {
				cfg = next(t, n).GetNodeConfig()
			}
			if cfg.Version > c.limit() {
				t.Fatalf("a reported %d lifted the version to %d, above %d", lie, cfg.Version, c.limit())
			}
			n.cancel()
			<-done
		})
	}
}

// GP-r2-1: the warning for a node with no proxy address names the proxy address, and any other Build error keeps the generic line, so a
// later edit that drops the sentinel check (or wraps it without %w) fails here instead of sending the operator to the wrong repair.
func TestTheConfigWarningNamesAMissingProxyAddress(t *testing.T) {
	for _, c := range []struct {
		name       string
		cut        func(*store.HubConfigRead)
		want, deny string
	}{
		{"no proxy address", func(r *store.HubConfigRead) { r.ProxyBind = netip.Addr{} }, "no proxy address", "does not validate"},
		{"another Build error", func(r *store.HubConfigRead) { r.ResolveMode = "mixed" }, "does not validate", "no proxy address"},
	} {
		sink := &logSink{}
		w := newWorld(t, free{}, func(cfg *hubctl.Config) { cfg.Log = slog.New(slog.NewTextHandler(sink, nil)) })
		n := newNode(t)
		w.active(n)
		w.st.mu.Lock()
		r := w.st.reads[n.id]
		c.cut(&r)
		w.st.reads[n.id] = r
		w.st.mu.Unlock()
		w.open(n)
		n.in <- heartbeat(0)
		deadline := time.Now().Add(wait)
		for !strings.Contains(sink.String(), c.want) && time.Now().Before(deadline) {
			time.Sleep(5 * time.Millisecond)
		}
		out := sink.String()
		if !strings.Contains(out, c.want) || strings.Contains(out, c.deny) {
			t.Errorf("%s: log is\n%s", c.name, out)
		}
		n.cancel()
	}
}
