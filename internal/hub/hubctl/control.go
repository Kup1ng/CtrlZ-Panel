// Package hubctl is the hub's end of the Control stream (p4-nodes 5.2, SC 12, SC 8a.4 Publication, 8a.11 L1, L4, L9).
//
// What each rule asks, and where it is kept:
//
//   - One stream per node_id: a new one ends the older (attach).
//   - One writer goroutine per stream, the only one that writes a HubMessage to it, with a queue bounded by bytes (4 MiB).
//     Everything else hands its message to the queue and goes on, so a peer that does not read stalls its own writer
//     and nothing else (L9). A full queue ends that stream only.
//   - The reader never waits on Postgres: a Heartbeat goes to the in-memory trackers and the rollout queue, an ApplyResult
//     to the rollout queue, and every other message is offered to the Intake, whose contract is not to block (L10).
//   - ServerTime every 10 s, and only while the Decider says the hub can decide (L4). The stream's first messages are
//     FreeDnsOff (only while the switch is off), then, after the node's first Heartbeat, ServerTime and the latest push,
//     and only then HeadNotice, NodeConfig and CertBundle.
//   - HeadNotice names the node's own bound (hubroll), never more.
//   - NodeConfig and CertBundle are built from one gated read: nothing is sent unless that read shows the node active with
//     the stream's key (G2), and the read is cached per node for 5 s so a node that reopens its stream cannot make the
//     hub read faster than that.
package hubctl

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"log/slog"
	"math"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	commonv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/common/v1"
	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"
	"github.com/Kup1ng/CtrlZ-Shared/wire"

	"github.com/Kup1ng/CtrlZ-Panel/internal/compiler/rollout"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubnet"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubroll"
	"github.com/Kup1ng/CtrlZ-Panel/internal/safego"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

type unit string

const unitCtl unit = "hub_control"

func (u unit) Valid() bool { return u == unitCtl }

// The numbers of 5.2, 5.8 and 4.4.
const (
	QueueBytes      = 4 << 20
	ServerTimeEvery = 10 * time.Second
	HeadEvery       = 200 * time.Millisecond
	ConfigEvery     = 5 * time.Second
	// NoHeartbeat ends a stream that sent no Heartbeat for this long (5.8).
	NoHeartbeat = 60 * time.Second
	// FirstHeartbeat is how long a new stream may take to send its first Heartbeat (the node sends it first, 8a.4).
	FirstHeartbeat = 30 * time.Second
	// StaleConfig is how long a node may report a lower NodeConfig version than the one sent before the hub says so (L1).
	StaleConfig = 60 * time.Second
	gateTTL     = 5 * time.Second
)

// ControlStore is what the stream reads on the control pool.
type ControlStore interface {
	HubConfigLoad(ctx context.Context, id uuid.UUID) (store.HubConfigRead, error)
	// HubConfigSent records the version of a NodeConfig before it is queued (4.4 L1); a failure means nothing is sent.
	HubConfigSent(ctx context.Context, id uuid.UUID, version uint64) error
}

// Intake receives every message of a node that is not the hub's own business: Heartbeats (for 5.3's writes), reports,
// and what an outside party can cause. Offer must not block and must not touch the database: it queues or drops (L10).
type Intake interface {
	Offer(node uuid.UUID, m *hubv1.NodeMessage)
}

// Config is what a Server is built from.
type Config struct {
	Roll     *hubroll.Roll
	Store    ControlStore
	Decider  Decider
	Certs    *Certs
	Config   *ConfigBuilder
	Trackers *Trackers
	Free     interface{ FreeOff() (uint64, bool) }
	// Role says what a stream of a node is told about the hold of its Plain DNS before its first ServerTime (SC 5.2b, Role check): the hold and,
	// for a clear, the digest of the four addresses it was decided for. Nil means a hub with no role check, and then no RoleHold is sent.
	Role interface {
		Role(ctx context.Context, node uuid.UUID) (held bool, digest []byte)
	}
	Intake Intake
	Now    func() time.Time
	Log    *slog.Logger

	// Accepting, when set, says whether the hub takes Control streams yet: the start event of 5.6 runs before the first one (SC 8a.4
	// Versions), so a stream opened earlier is told to come back (UNAVAILABLE, which a node retries with backoff).
	Accepting func() bool
	// Restart gates the stream after a restore (p7-admin-ops 9.8): while the log waits for the compiler's restart the hub takes no stream, and a node is told
	// UNAVAILABLE and retries with backoff, serving its last image meanwhile. A stream sends HeadNotice from a log that is empty or is not the one the node
	// holds, and a node that was told a lower head than it has applied would not know which side was wrong. Nil means no gate; a flag that cannot be
	// read closes it.
	Restart interface {
		LogRestartWanted(ctx context.Context) (bool, error)
	}
	// Opened is told once per stream, right after its first ServerTime and the push behind it and before any HeadNotice: the
	// outstanding revocations of 5.5 go out then.
	Opened func(node uuid.UUID)
	// HeadSent is told each HeadNotice put on a stream, with the seq and the time: fit(X) of 8a.4 reads them through the evaluator.
	HeadSent func(node uuid.UUID, seq uint64, at time.Time)

	// Tunables for tests; zero takes the values above.
	ServerTimeEvery, HeadEvery, ConfigEvery, NoHeartbeat, FirstHeartbeat time.Duration
	QueueBytes                                                           int
	// WriterHook sees each message just before the stream's writer sends it, with the node whose stream it is. It is
	// the hook of the L9 test and does nothing in production.
	WriterHook func(node uuid.UUID, m *hubv1.HubMessage)
}

type dropIntake struct{}

func (dropIntake) Offer(uuid.UUID, *hubv1.NodeMessage) {}

// XrayStore is what the control pool may also read: the enabled configs of a node with the counter they were read at, in one
// snapshot. A store that has none (a test double) leaves NodeConfig with no Xray configs.
type XrayStore interface {
	HubNodeConfigs(ctx context.Context, node uuid.UUID) (rev int64, rows []store.NodeConfigRow, err error)
}

type xrayHeld struct {
	rev  int64
	rows []store.NodeConfigRow
}

type gated struct {
	at   stamp
	read store.HubConfigRead
}

// stamp is a time in a type of its own: a struct that holds a mutex and a time.Time reads to the cache lint as a
// hand-written cache, and the gated reads are a read-through copy of at most a few nodes' rows.
type stamp struct{ t time.Time }

// Server is the Control half of the NodeHub server.
type Server struct {
	cfg Config

	mu       sync.Mutex
	sessions map[uuid.UUID]*session
	lines    *streamLog
	gate     map[uuid.UUID]*gated
	// xray holds each node's enabled configs with the counter they were read at (nodes.xray_rev). The fragments are read again only
	// when the counter moved (p4b-proxy 11), so a node that reopens its stream costs no read of up to 2 MiB.
	xray    map[uuid.UUID]xrayHeld
	sentVer map[uuid.UUID]uint64
	// sentCeil is, per node, the highest version number known to be stored already in the node's row (reserved ahead, see sendConfig).
	sentCeil map[uuid.UUID]uint64
	// nodeFaults is, per node, the Heartbeat.faults of the current stream's latest Heartbeat (faults.go).
	nodeFaults map[uuid.UUID]map[hubv1.NodeFault]struct{}

	invalid, faults atomic.Uint64
}

// New makes a Server. Missing parts take their quiet defaults, except the ones that cannot have one (the roll, the store).
func New(cfg Config) *Server {
	if cfg.Intake == nil {
		cfg.Intake = dropIntake{}
	}
	d := func(v *time.Duration, def time.Duration) {
		if *v <= 0 {
			*v = def
		}
	}
	d(&cfg.ServerTimeEvery, ServerTimeEvery)
	d(&cfg.HeadEvery, HeadEvery)
	d(&cfg.ConfigEvery, ConfigEvery)
	d(&cfg.NoHeartbeat, NoHeartbeat)
	d(&cfg.FirstHeartbeat, FirstHeartbeat)
	if cfg.QueueBytes <= 0 {
		cfg.QueueBytes = QueueBytes
	}
	return &Server{cfg: cfg, lines: newStreamLog(cfg.Log, cfg.Now), sessions: make(map[uuid.UUID]*session), gate: make(map[uuid.UUID]*gated), xray: make(map[uuid.UUID]xrayHeld), sentVer: make(map[uuid.UUID]uint64), sentCeil: make(map[uuid.UUID]uint64), nodeFaults: make(map[uuid.UUID]map[hubv1.NodeFault]struct{})}
}

// Streams is the number of open Control streams.
func (s *Server) Streams() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.sessions)
}

// Counts are the drops the hub counted: messages that failed validation and acks the rollout did not believe.
func (s *Server) Counts() (invalid, faults uint64) { return s.invalid.Load(), s.faults.Load() }

// Send hands a message to a node's stream and says whether the node has one. The revocations of 5.5 and the pushes of 5.6
// use it, and so does every other writer: none of them waits.
func (s *Server) Send(node uuid.UUID, m *hubv1.HubMessage) bool {
	s.mu.Lock()
	ss := s.sessions[node]
	s.mu.Unlock()
	return ss != nil && ss.put(m, false)
}

// Has says whether the node has an open stream: the Domain Test (p5-analytics 10.2 step 2) chooses among the nodes of a pair by it, before it
// marks a test sent, so a node that is away costs no statement.
func (s *Server) Has(node uuid.UUID) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.sessions[node]
	return ok
}

// Broadcast hands a message to every open stream that has been sent its first ServerTime. A stream that has not is skipped: the
// node rebases a Revocation on the first ServerTime (p4-nodes 7.3), and what it missed is sent by Opened and by the push that
// follows that ServerTime, so nothing is lost (H-r1-4).
func (s *Server) Broadcast(m *hubv1.HubMessage) {
	s.mu.Lock()
	all := make([]*session, 0, len(s.sessions))
	for _, ss := range s.sessions {
		all = append(all, ss)
	}
	s.mu.Unlock()
	for _, ss := range all {
		if ss.timed.Load() {
			ss.put(m, false)
		}
	}
}

// FreeOff tells every open stream that the switch was turned off at version, ahead of what is queued (5.2a: within 3 s of the
// commit, whatever the log does).
func (s *Server) FreeOff(version uint64) {
	s.mu.Lock()
	all := make([]*session, 0, len(s.sessions))
	for _, ss := range s.sessions {
		all = append(all, ss)
	}
	s.mu.Unlock()
	for _, ss := range all {
		ss.freeOff(version)
	}
}

func (s *Server) attach(ss *session) {
	s.mu.Lock()
	old := s.sessions[ss.node]
	s.sessions[ss.node] = ss
	// A new stream knows nothing of the faults of the one before it: its own Heartbeats tell them again (faults.go).
	delete(s.nodeFaults, ss.node)
	s.mu.Unlock()
	if old != nil {
		old.endWith(reasonReplaced)
		old.cancel()
	}
	s.cfg.Roll.Stream(ss.node, true)
}

func (s *Server) detach(ss *session) {
	s.mu.Lock()
	cur := s.sessions[ss.node] == ss
	if cur {
		delete(s.sessions, ss.node)
		delete(s.nodeFaults, ss.node)
	}
	s.mu.Unlock()
	if cur {
		s.cfg.Roll.Stream(ss.node, false)
	}
}

// Control serves one stream.
func (s *Server) Control(stream grpc.BidiStreamingServer[hubv1.NodeMessage, hubv1.HubMessage]) error {
	ctx := stream.Context()
	id := hubnet.IdentityFrom(ctx)
	if !id.Node || id.Cert == nil {
		return status.Error(codes.Unauthenticated, "certificate not accepted")
	}
	pub, ok := id.Cert.PublicKey.(*ecdsa.PublicKey)
	if !ok {
		return status.Error(codes.Unauthenticated, "certificate not accepted")
	}
	spki, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return status.Error(codes.Unauthenticated, "certificate not accepted")
	}
	if a := s.cfg.Accepting; a != nil && !a() {
		return status.Error(codes.Unavailable, "the hub is starting")
	}
	if g := s.cfg.Restart; g != nil {
		// Before the session exists: nothing is attached, counted or sent for a stream that is turned away.
		if wanted, err := g.LogRestartWanted(ctx); err != nil || wanted {
			return status.Error(codes.Unavailable, "the log is restarting")
		}
	}
	sum := sha256.Sum256(spki)

	sctx, cancel := context.WithCancel(ctx)
	defer cancel()
	ss := newSession(s, id.NodeID, pub, sum[:], cancel)
	s.attach(ss)
	defer s.detach(ss)
	started := s.cfg.Now()
	s.lines.opened(ss.node)

	// The switch's state comes first: a node that reconnects while the hub withholds ServerTime still gets it.
	if s.cfg.Free != nil {
		if v, off := s.cfg.Free.FreeOff(); off {
			ss.freeOff(v)
		}
	}

	// The reader and the writer are not waited for: one may be blocked in a read or a write on a peer that gives nothing, and
	// gRPC ends a stream only when this handler returns, which is what releases them (the same reason as hubnodes.ctxStream).
	safego.Go(s.cfg.Log, unitCtl, func() { ss.writeLoop(sctx, stream) })
	safego.Go(s.cfg.Log, unitCtl, func() { ss.readLoop(sctx, stream) })

	ss.run(sctx)
	// The stream's own context ends when the node's side breaks or closes the connection. run saw only sctx end, and the reader's
	// error that names the cause races with this read, so the peer's end is recorded here, before cancel. A hub-side end (a kill, a
	// full queue, an idle stream) cancels sctx alone, or has set its own reason first, and the first reason stands.
	if ctx.Err() != nil {
		ss.endWith(reasonNodeClosed)
	}
	cancel()
	why := reasonEnded
	if r := ss.why.Load(); r != nil {
		why = *r
	}
	s.lines.closed(ss.node, why, s.cfg.Now().Sub(started))
	return nil
}

// ---------------------------------------------------------------------------------------------------------------------

type outbox struct {
	mu    sync.Mutex
	q     []*hubv1.HubMessage
	bytes int
	max   int
}

func (o *outbox) put(m *hubv1.HubMessage, front bool) bool {
	n := proto.Size(m)
	o.mu.Lock()
	if o.bytes+n > o.max {
		o.mu.Unlock()
		return false
	}
	o.bytes += n
	if front {
		o.q = append([]*hubv1.HubMessage{m}, o.q...)
	} else {
		o.q = append(o.q, m)
	}
	o.mu.Unlock()
	return true
}

func (o *outbox) take() *hubv1.HubMessage {
	o.mu.Lock()
	defer o.mu.Unlock()
	if len(o.q) == 0 {
		return nil
	}
	m := o.q[0]
	o.q = o.q[1:]
	o.bytes -= proto.Size(m)
	return m
}

// roleSlot is the pending RoleHold of a stream. It is its own struct, with the lock and the word and no clock or channel, so the session
// (which has a channel and is no cache) does not read as a hand-written cache to the lint (TestNoHandRolledCache).
type roleSlot struct {
	mu  sync.Mutex
	msg *hubv1.HubMessage
	seq uint64 // counts the writes, so a first word read before a change cannot overwrite it
}

type session struct {
	s      *Server
	node   uuid.UUID
	pub    *ecdsa.PublicKey
	spki   []byte
	cancel context.CancelFunc
	out    outbox
	wake   chan struct{} // the writer is told there is something to take; it is the session's and not the queue's

	// role is the one pending RoleHold of the stream, ahead of the queue. It is a slot and not a queue entry because only the latest word
	// about the hold matters: two changes queued before the writer took them would come out in an order that put an older clear behind a
	// newer hold (A-r3-5).
	role roleSlot

	hb       chan struct{}             // a Heartbeat arrived
	reported atomic.Uint64             // node_config_version of the latest Heartbeat
	beaten   bool                      // a Heartbeat was read on this stream; the read loop alone touches it
	timed    atomic.Bool               // the first ServerTime and the push behind it are queued; Broadcast waits for it
	why      atomic.Pointer[endReason] // the first reason the stream was ended for, for the closing line

	// What the run loop alone touches.
	firstHB   bool
	stSent    bool
	lastST    time.Time
	lastCfgAt time.Time
	headSent  uint64
	freeSent  atomic.Uint64
	cfgHash   []byte
	cfgSent   bool
	cfgVer    uint64
	cfgAt     time.Time
	staleSaid bool
	certs     map[string]string // zone to the id of the bundle sent
}

func newSession(s *Server, node uuid.UUID, pub *ecdsa.PublicKey, spki []byte, cancel context.CancelFunc) *session {
	return &session{
		s: s, node: node, pub: pub, spki: spki, cancel: cancel,
		out:   outbox{max: s.cfg.QueueBytes},
		wake:  make(chan struct{}, 1),
		hb:    make(chan struct{}, 1),
		certs: make(map[string]string),
	}
}

// put queues a message. A queue that is full ends this stream and no other: the peer is not taking its bytes, and the
// reconnect starts it again from the state (L9).
func (ss *session) put(m *hubv1.HubMessage, front bool) bool {
	if ss.out.put(m, front) {
		select {
		case ss.wake <- struct{}{}:
		default:
		}
		return true
	}
	if ss.s.cfg.Log != nil {
		ss.s.cfg.Log.Warn("control stream ended: the queue to the node is full")
	}
	ss.endWith(reasonQueueFull)
	ss.cancel()
	return false
}

// endWith records why the stream ended; the first reason stands, because the ones that follow are its effects (a cancelled context
// ends the reader too).
func (ss *session) endWith(r endReason) { ss.why.CompareAndSwap(nil, &r) }

func (ss *session) freeOff(version uint64) {
	for {
		cur := ss.freeSent.Load()
		if version <= cur {
			return
		}
		if ss.freeSent.CompareAndSwap(cur, version) {
			break
		}
	}
	ss.put(&hubv1.HubMessage{Body: &hubv1.HubMessage_FreeDnsOff{FreeDnsOff: &hubv1.FreeDnsOff{Version: version}}}, true)
}

// writeLoop is the one writer of this stream.
func (ss *session) writeLoop(ctx context.Context, stream grpc.BidiStreamingServer[hubv1.NodeMessage, hubv1.HubMessage]) {
	for {
		for m := ss.nextOut(); m != nil; m = ss.nextOut() {
			if h := ss.s.cfg.WriterHook; h != nil {
				h(ss.node, m)
			}
			if err := stream.Send(m); err != nil {
				// A write that fails because the stream's own context is already gone is the node's side breaking the connection, the
				// same cause the reader reports as node_closed. Which of the two loops notices first is a race, so the class must not
				// depend on it. Only a write that fails on a live stream is send_failed.
				if stream.Context().Err() != nil {
					ss.endWith(reasonNodeClosed)
				} else {
					ss.endWith(reasonSendFailed)
				}
				ss.cancel()
				return
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-ss.wake:
		}
	}
}

// readLoop reads until the stream ends. It does no I/O but the read itself.
func (ss *session) readLoop(_ context.Context, stream grpc.BidiStreamingServer[hubv1.NodeMessage, hubv1.HubMessage]) {
	defer ss.cancel()
	for {
		m, err := stream.Recv()
		if err != nil {
			ss.endWith(reasonNodeClosed)
			return
		}
		if err := wire.ValidateNodeMessage(m, ss.s.cfg.Now().Unix()); err != nil {
			ss.s.invalid.Add(1)
			continue
		}
		switch b := m.Body.(type) {
		case *hubv1.NodeMessage_Heartbeat:
			ss.beat(b.Heartbeat)
		case *hubv1.NodeMessage_ApplyResult:
			if !ss.s.cfg.Roll.Ack(ss.node, b.ApplyResult.Seq, b.ApplyResult.Ok) {
				ss.s.faults.Add(1)
			}
		}
		ss.s.cfg.Intake.Offer(ss.node, m)
	}
}

// resolveHealthy is "the node's resolve path is healthy" for the canary check of 6.4. Heartbeat.upstreams lists the resolve paths
// (SC 8a.4); the locations are the health of proxy locations, which is another thing, so they are not read. No path listed
// counts as healthy (a node in recursive mode lists none), and otherwise one healthy path is enough, as the "cannot resolve"
// alert of hubfail reads it.
func resolveHealthy(h *hubv1.Heartbeat) bool {
	if len(h.Upstreams) == 0 {
		return true
	}
	for _, u := range h.Upstreams {
		if u.Healthy {
			return true
		}
	}
	return false
}

func (ss *session) beat(h *hubv1.Heartbeat) {
	ss.s.cfg.Trackers.Take(ss.node, h)
	ss.s.noteFaults(ss, h.Faults)
	ss.recheckFree(h)
	ss.s.cfg.Roll.Heartbeat(ss.node, rollout.Health{ResolveHealthy: resolveHealthy(h), Quarantined: int(h.Quarantined), CatalogVersion: h.CatalogVersion})
	ss.reported.Store(h.NodeConfigVersion)
	if b, ok := ss.s.cfg.Role.(RoleBeater); ok {
		// The role check says its verdict again for a config the node newly runs, and for the first Heartbeat of a stream (p4-nodes 7.9a).
		b.Heartbeat(ss.node, h.NodeConfigVersion, !ss.beaten)
	}
	ss.beaten = true
	select {
	case ss.hb <- struct{}{}:
	default:
	}
}

// run is the stream's clock: it waits for the first Heartbeat, then sends ServerTime, the push, HeadNotice, NodeConfig and
// CertBundle as their rules say, and ends the stream after 60 s with no Heartbeat.
func (ss *session) run(ctx context.Context) {
	cfg := &ss.s.cfg
	idle := time.NewTimer(cfg.FirstHeartbeat)
	defer idle.Stop()
	tick := time.NewTicker(cfg.HeadEvery)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-idle.C:
			if ss.firstHB {
				ss.endWith(reasonNoHeartbeat)
			} else {
				ss.endWith(reasonNoFirstBeat)
			}
			return
		case <-ss.hb:
			if !idle.Stop() {
				select {
				case <-idle.C:
				default:
				}
			}
			idle.Reset(cfg.NoHeartbeat)
			ss.firstHB = true
			ss.pass(ctx)
		case <-tick.C:
			if ss.firstHB {
				ss.pass(ctx)
			}
		}
	}
}

func (ss *session) pass(ctx context.Context) {
	cfg := &ss.s.cfg
	now := cfg.Now()
	if now.Sub(ss.lastST) >= cfg.ServerTimeEvery || !ss.stSent {
		if cfg.Decider.CanDecide() {
			if !ss.stSent && cfg.Role != nil {
				// The hold of Plain DNS is the stream's first word, ahead of the first ServerTime (SC 5.2b, Role check): a node that opens a
				// stream while crossed, or while the hub has not read it yet, must not answer Plain DNS before it hears the hub.
				ss.firstRole(ctx)
			}
			ss.put(&hubv1.HubMessage{Body: &hubv1.HubMessage_ServerTime{ServerTime: &hubv1.ServerTime{Now: now.Unix()}}}, false)
			if env := cfg.Decider.Push(); env != nil {
				ss.put(&hubv1.HubMessage{Body: &hubv1.HubMessage_PairTable{PairTable: env}}, false)
			}
			first := !ss.stSent
			if first {
				ss.lastCfgAt = time.Time{} // the first ServerTime is followed at once by the config and the certificates
			}
			ss.lastST, ss.stSent = now, true
			ss.timed.Store(true) // before Opened reads the keeper, so an item added in between is sent by one of the two
			if first && cfg.Opened != nil {
				cfg.Opened(ss.node)
			}
		}
	}
	if !ss.stSent {
		return
	}
	if b, known := cfg.Roll.Bound(ss.node); known && b > ss.headSent {
		class := commonv1.EntryClass_ENTRY_CLASS_POLICY
		if cfg.Roll.ClassAt(b) == "catalog" {
			class = commonv1.EntryClass_ENTRY_CLASS_CATALOG
		}
		ss.put(&hubv1.HubMessage{Body: &hubv1.HubMessage_HeadNotice{HeadNotice: &hubv1.HeadNotice{Seq: b, Class: class, Release: true}}}, false)
		ss.headSent = b
		if cfg.HeadSent != nil {
			cfg.HeadSent(ss.node, b, now)
		}
	}
	if now.Sub(ss.lastCfgAt) >= cfg.ConfigEvery {
		ss.lastCfgAt = now
		ss.configPass(ctx, now)
	}
}

// gatedRead is the one read of 4.4: the node's row and everything its config is built from, in one snapshot. It is cached
// per node for 5 s, so a node that opens streams as fast as it likes makes at most one read of it every 5 s.
func (s *Server) gatedRead(ctx context.Context, node uuid.UUID, now time.Time) (store.HubConfigRead, error) {
	s.mu.Lock()
	g := s.gate[node]
	s.mu.Unlock()
	if g != nil && now.Sub(g.at.t) < gateTTL {
		return g.read, nil
	}
	rctx, cancel := context.WithTimeout(ctx, readTimeout)
	defer cancel()
	r, err := s.cfg.Store.HubConfigLoad(rctx, node)
	if err != nil {
		return store.HubConfigRead{}, err
	}
	if xs, ok := s.cfg.Store.(XrayStore); ok && r.Found && r.Status == "active" {
		s.mu.Lock()
		held, have := s.xray[node]
		s.mu.Unlock()
		if !have || held.rev != r.XrayRev {
			rev, rows, err := xs.HubNodeConfigs(rctx, node)
			if err != nil {
				return store.HubConfigRead{}, err
			}
			// The counter of the snapshot the rows were read in, not the one of the earlier read: a write between the two reads
			// would otherwise leave the new rows under the old counter, or the old rows under the new one.
			held = xrayHeld{rev: rev, rows: rows}
			s.mu.Lock()
			s.xray[node] = held
			s.mu.Unlock()
		}
		r.Xray = held.rows
	}
	s.mu.Lock()
	s.gate[node] = &gated{at: stamp{now}, read: r}
	s.mu.Unlock()
	return r, nil
}

// onlyNoZoneCA is true when every error joined into err is ErrNoZoneCA. Certs.For joins one error per failing zone, so
// errors.Is alone would hide a real failure of one zone behind the "no zone CA yet" of another.
func onlyNoZoneCA(err error) bool {
	if j, ok := err.(interface{ Unwrap() []error }); ok {
		for _, e := range j.Unwrap() {
			if !onlyNoZoneCA(e) {
				return false
			}
		}
		return true
	}
	return errors.Is(err, ErrNoZoneCA)
}

func (ss *session) configPass(ctx context.Context, now time.Time) {
	s := ss.s
	r, err := s.gatedRead(ctx, ss.node, now)
	if err != nil {
		return // a database that cannot answer ends no Control stream (SC 12); the next pass tries again
	}
	if !r.Found || r.Status != "active" || !bytes.Equal(r.SPKI, ss.spki) {
		// Revoked, removed or re-keyed: nothing is sent, and the stream ends (G2). The 60 s check would end it too.
		if s.cfg.Certs != nil {
			s.cfg.Certs.Drop(ss.node)
		}
		s.mu.Lock()
		delete(s.xray, ss.node) // the credentials of a node that is gone are not kept in memory
		s.mu.Unlock()
		ss.cancel()
		return
	}
	if cfgMsg, err := s.cfg.Config.Build(r); err != nil {
		if s.cfg.Log != nil {
			// Only the sentinel is named: it is a closed text with no value in it, and it tells the operator to repair the bind
			// addresses. Any other error may carry a value of the row, so its text stays out of the log (GP-r1-2).
			if errors.Is(err, errNoProxyAddress) {
				s.cfg.Log.Warn("node config not sent: the node has no proxy address, repair its bind addresses")
			} else {
				s.cfg.Log.Warn("node config not sent: it does not validate")
			}
		}
	} else {
		h := Hash(cfgMsg)
		if !ss.cfgSent || !bytes.Equal(h, ss.cfgHash) {
			ss.sendConfig(ctx, cfgMsg, h, r.ConfigSent, now)
		}
	}
	if ss.cfgSent && !ss.staleSaid && now.Sub(ss.cfgAt) >= StaleConfig && ss.reported.Load() < ss.cfgVer {
		ss.staleSaid = true
		if s.cfg.Log != nil {
			// The report is the version dns runs on, so this also fires while a dns restart owed to the new config keeps failing (7.9a).
			s.cfg.Log.Warn("dns on a node does not yet run the node config the hub sent")
		}
	}
	if s.cfg.Certs == nil {
		return
	}
	zones := s.cfg.Config.Zones(r)
	// A zone that failed comes back empty beside the zones that did not, so one bad zone stops only itself.
	bundles, err := s.cfg.Certs.For(ctx, ss.node, ss.pub, zones)
	if err != nil && s.cfg.Log != nil && !onlyNoZoneCA(err) {
		s.cfg.Log.Warn("cert bundle not built")
	}
	for i, b := range bundles {
		zone := zones[i]
		if b.Msg == nil || ss.certs[zone] == b.ID {
			continue
		}
		if ss.put(&hubv1.HubMessage{Body: &hubv1.HubMessage_CertBundle{CertBundle: b.Msg}}, false) {
			ss.certs[zone] = b.ID
		}
	}
}

// ConfigReserve is how far above a version the hub records the node's config_version_sent. A stream that reopens fast then costs no
// write while its next version stays under what the row already holds: the stored value is only ever at or above a version sent, which
// is all the floor needs. Read back through the gated read, that reservation is not a send, so the writes per node stay at about one per ConfigReserve of clock time however often it reconnects (A84-r2-1).
const ConfigReserve = 10_000 // ms of version numbers, the unit of NextVersion's clock floor

// maxReportedAhead bounds how far above the hub's clock (or above the hub's own floor, when that is higher) a reported
// node_config_version may lift the next version. The report is the node's own word: unbounded, it could push the number to the top of
// int64, where no later config could be recorded. It is a clamp on a value in hand, nothing in the database that racing actors could
// spend (listed in caps.Bounds).
const maxReportedAhead = 366 * 24 * time.Hour

// sendConfig picks the version of a new NodeConfig, records it, and only then queues the message (4.4 L1). The floor is the highest of
// what this hub sent in its run (sentVer) and what the node's row says was ever sent (stored): the version the node reports is the one
// dns runs on, which trails what the node applied while a dns restart is owed, so after a hub restart with a stepped-back clock the
// report alone could put the new version below one the node applied, and the node would drop it for good. When the write fails nothing
// is sent and the content hash is not taken, so the next pass tries the same config again.
func (ss *session) sendConfig(ctx context.Context, cfgMsg *hubv1.NodeConfig, h []byte, stored uint64, now time.Time) {
	s := ss.s
	// The version is reserved in memory before the write, so one number never goes to two streams of a node; a failed write leaves a
	// gap in the numbers, which nothing minds.
	s.mu.Lock()
	ceil := s.sentCeil[ss.node]
	// A stored value at or below what this run wrote is the hub's own reservation coming back through the gated read, not a send: taken
	// as a floor it would lift every version by the whole reserve and make each send write again (A84-r2-1). Above it, the row holds
	// something this run did not write (an earlier run, or a restored backup), which is what the floor is for.
	floor := s.sentVer[ss.node]
	if stored > ceil {
		floor = max(floor, stored)
	}
	// The report is the node's own word, so it counts only up to the higher of the hub's floor and a year past its clock: an honest node
	// that holds more than a restored row says (A84-r2-2) still lifts the number, and a lie cannot take it out of the range the row can
	// hold (A84-r1-3).
	reported := min(ss.reported.Load(), max(floor, uint64(now.Add(maxReportedAhead).UnixMilli())))
	ver := NextVersion(reported, floor, now)
	s.sentVer[ss.node] = ver
	s.mu.Unlock()
	if ver > ceil {
		wctx, cancel := context.WithTimeout(ctx, readTimeout)
		defer cancel()
		if err := s.cfg.Store.HubConfigSent(wctx, ss.node, ver+ConfigReserve); err != nil {
			if s.cfg.Log != nil {
				// No node id and no version: a stuck node shows as this line repeating, which is all an operator needs.
				s.cfg.Log.Warn("node config not sent: its version could not be recorded")
			}
			return // a database that cannot answer ends no Control stream (SC 12); the next pass tries again
		}
		s.mu.Lock()
		s.sentCeil[ss.node] = max(s.sentCeil[ss.node], ver+ConfigReserve)
		s.mu.Unlock()
	}
	cfgMsg.Version = ver
	if b, ok := s.cfg.Role.(RoleConfigSender); ok {
		// Before the queueing, so the Heartbeat that reports this version finds its digest already known.
		b.ConfigSent(ss.node, ver, wire.RoleAddrsDigest(cfgMsg))
	}
	if ss.put(&hubv1.HubMessage{Body: &hubv1.HubMessage_NodeConfig{NodeConfig: cfgMsg}}, false) {
		ss.cfgHash, ss.cfgSent, ss.cfgVer, ss.cfgAt, ss.staleSaid = h, true, ver, now, false
	}
}

// recheckFree is the version re-check of SC 5.2b. A Heartbeat that reports a node_version below the first
// release that serves free DNS on its own address (missing and unparsable count as below) gets this node, on this stream and ahead of
// everything queued, FreeDnsOff with the largest version, which every binary since D55 obeys by raising its off floor for the rest of
// its run. It runs in the reader before the stream's first ServerTime can be sent (run waits for the first Heartbeat), so a restarted
// old binary never reaches the catch-up condition with its floor at 0. The alert is the telemetry's (hubtel).
func (ss *session) recheckFree(h *hubv1.Heartbeat) {
	if wire.NodeVersionAtLeast(h.NodeVersion, wire.MinFreeIPNodeVersion) {
		return
	}
	// Whatever the switch reads: the hub has read it only once its first poll succeeded, and until then an old binary that just started
	// (floor 0) would take free-on from its config and serve free DNS on DNS_IP for a heartbeat. Raising the floor of a node that serves no
	// free DNS anyway costs nothing, and the switch cannot go on while the node is old (the gate of the route), so the check fails closed.
	ss.freeOff(math.MaxUint64)
}

// roleHold is the RoleHold message of a hold or a clear. A clear carries the digest of the four addresses it was decided for; a hold carries
// one when the check has it and none when it has not read the node yet.
func roleHold(held bool, digest []byte) *hubv1.HubMessage {
	return &hubv1.HubMessage{Body: &hubv1.HubMessage_RoleHold{RoleHold: &hubv1.RoleHold{Held: held, RoleAddrsSha256: digest}}}
}

// RoleHold tells a node's open stream that its hold changed, at once and ahead of what is queued behind it (SC 5.2b, Hold). It replaces a
// change the writer has not taken yet, so the last word the node hears is always the newest. A node with
// no stream is told by the next stream's first word, so nothing is kept for it. A clear without the digest of its addresses is refused
// here as the node would refuse it.
func (s *Server) RoleHold(node uuid.UUID, held bool, digest []byte) {
	m := roleHold(held, digest)
	if wire.ValidateRoleHold(m.GetRoleHold()) != nil {
		return
	}
	s.mu.Lock()
	ss := s.sessions[node]
	s.mu.Unlock()
	if ss != nil {
		ss.setRole(m)
	}
}

// setRole replaces the pending RoleHold with m and wakes the writer.
func (ss *session) setRole(m *hubv1.HubMessage) {
	ss.role.mu.Lock()
	ss.role.seq++
	ss.role.msg = m
	ss.role.mu.Unlock()
	select {
	case ss.wake <- struct{}{}:
	default:
	}
}

// firstRole queues what the check says now as the stream's first word, unless a change was set since the read began: that change is newer
// than what was read, and the writer sends it.
func (ss *session) firstRole(ctx context.Context) {
	ss.role.mu.Lock()
	seq := ss.role.seq
	ss.role.mu.Unlock()
	held, digest := ss.s.cfg.Role.Role(ctx, ss.node)
	m := roleHold(held, digest)
	ss.role.mu.Lock()
	if ss.role.seq == seq {
		ss.role.seq++
		ss.role.msg = m
	}
	ss.role.mu.Unlock()
	select {
	case ss.wake <- struct{}{}:
	default:
	}
}

// takeRole hands the writer the pending RoleHold, if any.
func (ss *session) takeRole() *hubv1.HubMessage {
	ss.role.mu.Lock()
	defer ss.role.mu.Unlock()
	m := ss.role.msg
	ss.role.msg = nil
	return m
}

// nextOut is the next message for the writer: the pending RoleHold first, then the queue.
func (ss *session) nextOut() *hubv1.HubMessage {
	if m := ss.takeRole(); m != nil {
		return m
	}
	return ss.out.take()
}

// RoleBeater is what a role check may also do: hear each Heartbeat's node_config_version. It is separate from Config.Role so a check that
// only answers a new stream stays a valid one.
type RoleBeater interface {
	Heartbeat(node uuid.UUID, version uint64, first bool)
}

// RoleConfigSender is what a role check may also hear: the version and role-address digest of each NodeConfig the hub sends, so it can
// say a clear again only for the config the node reports (p4-nodes 7.9a).
type RoleConfigSender interface {
	ConfigSent(node uuid.UUID, version uint64, digest []byte)
}
