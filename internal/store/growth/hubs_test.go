package growth_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"
	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
	"github.com/Kup1ng/CtrlZ-Shared/manifest"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubctl"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubnet"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubroll"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubsign"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubxfer"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
	"github.com/Kup1ng/CtrlZ-Panel/internal/testpg"
	"github.com/Kup1ng/CtrlZ-Panel/internal/testwait"
)

// T-378, stage 3 of the growth path (p6-ops 9.10): two `hub` processes on one database. What a hub process is made of, for
// this proof, is what hub.Build wires on the node side (internal/hub/node.go): a store of the hub role, the lease
// `hub-decider`, the rollout state with the feed that fills it from config_log, and the transfer service that answers
// GetHead and FetchEntries. Each part is the real one and each process has its own copy of it; the two share only the
// database, as two containers would. What is not here is the mTLS listener and the Control stream, which carry no log state
// of their own (a Compose run of two hub services is the server run).

// countingSigner counts the heads a hub signs, so "only the holder signs" is read off the signer and not inferred from a
// refusal that might come from somewhere else.
type countingSigner struct {
	inner *hubsign.Signer
	n     atomic.Int64
}

func (c *countingSigner) Head(seq uint64, hash []byte, at int64) (*signv1.Envelope, error) {
	c.n.Add(1)
	return c.inner.Head(seq, hash, at)
}

// hubProc is one hub process.
type hubProc struct {
	name   string
	lease  *hubctl.Lease
	decide *hubctl.LeaseDecider
	roll   *hubroll.Roll
	feed   *hubctl.Feed
	signer *countingSigner
	xfer   *hubxfer.Service
}

func newHubProc(t *testing.T, ctx context.Context, db *testpg.DB, name string, key ed25519.PrivateKey) *hubProc {
	t.Helper()
	st := db.Store(ctx, t, store.RoleHub)
	p := &hubProc{name: name, roll: hubroll.New(hubroll.Config{}), signer: &countingSigner{inner: hubsign.New(key)}}
	p.feed = &hubctl.Feed{St: st, Roll: p.roll}
	// A restarted hub is another holder (random id), as in hub.Build.
	p.lease = hubctl.NewLease(st, uuid.NewString(), time.Now, nil)
	p.decide = &hubctl.LeaseDecider{Lease: p.lease, Trackers: hubctl.NewTrackers(time.Now)}
	p.xfer = hubxfer.New(hubxfer.Service{Log: st, Bounds: p.roll, Signer: p.signer, Deciding: p.lease.Held, Now: time.Now})
	if err := p.feed.Start(ctx); err != nil {
		t.Fatalf("%s: the feed does not start: %v", name, err)
	}
	return p
}

// stream records what a server-streaming call sends, as the transfer tests of hubxfer do.
type stream[T any] struct {
	grpc.ServerStream
	ctx  context.Context
	mu   sync.Mutex
	sent []*T
}

func (s *stream[T]) Context() context.Context     { return s.ctx }
func (s *stream[T]) SetHeader(metadata.MD) error  { return nil }
func (s *stream[T]) SendHeader(metadata.MD) error { return nil }
func (s *stream[T]) SetTrailer(metadata.MD)       {}
func (s *stream[T]) SendMsg(any) error            { return nil }
func (s *stream[T]) RecvMsg(any) error            { return nil }
func (s *stream[T]) Send(m *T) error {
	s.mu.Lock()
	s.sent = append(s.sent, m)
	s.mu.Unlock()
	return nil
}

func nodeCtx(n uuid.UUID) context.Context {
	return hubnet.WithIdentity(context.Background(), hubnet.Identity{Node: true, NodeID: n})
}

func (p *hubProc) entries(t *testing.T, node uuid.UUID, after uint64) []*hubv1.StoredEntry {
	t.Helper()
	st := &stream[hubv1.StoredEntry]{ctx: nodeCtx(node)}
	if err := p.xfer.FetchEntries(&hubv1.FetchEntriesRequest{AfterSeq: after}, st); err != nil {
		t.Fatalf("%s: FetchEntries after %d: %v", p.name, after, err)
	}
	return st.sent
}

// head returns the seq of the head the hub signs for the node, verified with the policy key's root as a node would.
func (p *hubProc) head(node uuid.UUID, pub ed25519.PublicKey) (uint64, error) {
	env, err := p.xfer.GetHead(nodeCtx(node), &hubv1.GetHeadRequest{})
	if err != nil {
		return 0, err
	}
	id := manifest.KeyID(pub)
	root := &signv1.Root{Version: 1, ExpiresAt: 1 << 40, Threshold: 1,
		Keys:  []*signv1.PublicKey{{KeyId: id, Ed25519: pub}},
		Roles: []*signv1.RoleGrant{{Role: signv1.Role_ROLE_POLICY, KeyIds: [][]byte{id}, Threshold: 1, ExpiresAt: 1 << 40}}}
	payload, err := manifest.Verify(env, root, signv1.Role_ROLE_POLICY, manifest.TypeHead, time.Now().Unix())
	if err != nil {
		return 0, err
	}
	var h signv1.SignedHead
	if err := proto.Unmarshal(payload, &h); err != nil {
		return 0, err
	}
	return h.Seq, nil
}

// logWriter plays the compiler: it appends hash-chained entries to config_log as the superuser (the compiler's own login
// is the single writer under the log lock, which this proof does not need).
type logWriter struct {
	t    *testing.T
	ctx  context.Context
	db   *testpg.DB
	next uint64
	prev []byte
	rows map[uint64][]byte // seq -> entry hash
}

func (w *logWriter) write(n int) {
	w.t.Helper()
	for i := 0; i < n; i++ {
		w.next++
		payload := []byte{byte(w.next), 1, 2, 3}
		h := sha256.Sum256(append(append([]byte{}, w.prev...), payload...))
		if err := w.db.Exec(w.ctx, `INSERT INTO ctrlz.config_log (seq, class, prev_hash, entry_hash, payload) VALUES ($1, 'policy', $2, $3, $4)`,
			int64(w.next), w.prev, h[:], payload); err != nil {
			w.t.Fatalf("write entry %d: %v", w.next, err)
		}
		w.prev = h[:]
		w.rows[w.next] = h[:]
	}
}

func TestTwoHubsShareOneDatabaseAndOnlyTheLeaseHolderSigns(t *testing.T) {
	ctx, db := newDB(t, 5*time.Minute)
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	log := &logWriter{t: t, ctx: ctx, db: db, rows: map[uint64][]byte{}}
	log.write(3)

	h1 := newHubProc(t, ctx, db, "hub1", priv)
	h2 := newHubProc(t, ctx, db, "hub2", priv)
	node := uuid.New()

	// Both processes are up and one lease exists: the first to ask has it, the second is refused for as long as the first
	// renews, and neither the lease nor the decider of the second says it may decide.
	h1.lease.Renew(ctx)
	h2.lease.Renew(ctx)
	if !h1.lease.Held() || h2.lease.Held() {
		t.Fatalf("hub-decider held by hub1 %v and hub2 %v, want only hub1", h1.lease.Held(), h2.lease.Held())
	}
	if !h1.decide.CanDecide() || h2.decide.CanDecide() {
		t.Fatalf("CanDecide: hub1 %v, hub2 %v, want only hub1", h1.decide.CanDecide(), h2.decide.CanDecide())
	}

	// Only the holder signs a head. The refusal of the other is not enough: its signer must not have been called.
	if seq, err := h1.head(node, pub); err != nil || seq != 3 {
		t.Fatalf("hub1 head: seq %d, %v, want 3", seq, err)
	}
	if _, err := h2.head(node, pub); status.Code(err) != codes.Unavailable {
		t.Fatalf("hub2 without the lease answered %v, want Unavailable", err)
	}
	if h1.signer.n.Load() != 1 || h2.signer.n.Load() != 0 {
		t.Fatalf("heads signed: hub1 %d, hub2 %d, want 1 and 0", h1.signer.n.Load(), h2.signer.n.Load())
	}

	// The node reads the log from hub1 up to its head.
	got := h1.entries(t, node, 0)
	assertRun(t, got, 1, 3, log.rows)

	// A new entry is seen by both processes through their own feeds, and the node, which keeps its own position
	// (applied_seq), asks hub2 for what comes after entry 3: the entries are the log's and not a hub's, so hub2 serves them
	// with no lease (the signed head is what makes them believed, and only the holder signs it).
	log.write(1)
	h1.feed.PollLog(ctx)
	h2.feed.PollLog(ctx)
	assertRun(t, h2.entries(t, node, 3), 4, 4, log.rows)

	// hub1 stops renewing (the process died or was cut off). Nobody may hold the lease at the same moment, and hub2
	// takes it once the database says the ten seconds are over.
	overlap := false
	testwait.UntilEvery(t, time.Minute, 500*time.Millisecond, "hub2 to take the hub-decider lease from a dead hub1", func() bool {
		h2.lease.Renew(ctx)
		if h1.lease.Held() && h2.lease.Held() {
			overlap = true
		}
		return h2.lease.Held()
	})
	if overlap {
		t.Fatal("the lease was held by both hubs at one moment")
	}
	if h1.lease.Held() || h1.decide.CanDecide() {
		t.Fatal("hub1 still counts itself as the decider after hub2 took the lease")
	}

	// Entries written while the node had no signed head from anyone are there for it on the new hub: no gap, no repeat.
	log.write(2)
	h2.feed.PollLog(ctx)
	if !h2.decide.CanDecide() {
		t.Fatal("hub2 holds the lease and cannot decide")
	}
	assertRun(t, h2.entries(t, node, 4), 5, 6, log.rows)
	if seq, err := h2.head(node, pub); err != nil || seq != 6 {
		t.Fatalf("hub2 head after the move: seq %d, %v, want 6", seq, err)
	}
	if h2.signer.n.Load() != 1 {
		t.Fatalf("hub2 signed %d heads, want 1", h2.signer.n.Load())
	}
	// The old hub, still running, signs nothing now.
	if _, err := h1.head(node, pub); status.Code(err) != codes.Unavailable {
		t.Fatalf("hub1 after losing the lease answered %v, want Unavailable", err)
	}
	if h1.signer.n.Load() != 1 {
		t.Fatalf("hub1 signed %d heads in all, want its one", h1.signer.n.Load())
	}
}

// assertRun says the entries are exactly from..to, in order, each with the hash the log holds, and that every entry's
// bytes are the ones written: a node that moved between hubs must see one contiguous log.
func assertRun(t *testing.T, got []*hubv1.StoredEntry, from, to uint64, hashes map[uint64][]byte) {
	t.Helper()
	if uint64(len(got)) != to-from+1 {
		t.Fatalf("got %d entries, want seq %d to %d", len(got), from, to)
	}
	for i, e := range got {
		want := from + uint64(i)
		if e.Seq != want {
			t.Fatalf("entry %d has seq %d, want %d", i, e.Seq, want)
		}
		if !bytes.Equal(e.EntryHash, hashes[want]) {
			t.Fatalf("seq %d has a hash that is not the log's", want)
		}
		if !bytes.Equal(e.EntryBytes, []byte{byte(want), 1, 2, 3}) {
			t.Fatalf("seq %d has bytes that are not the log's", want)
		}
	}
}
