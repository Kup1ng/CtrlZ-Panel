package hubfault_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"google.golang.org/protobuf/proto"

	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"
	policyv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/policy/v1"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubctl"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubfail"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubprobe"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubsign"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// viewStub is the hub's log view as the loop reads it, holding the membership the test puts in it.
type viewStub struct {
	mu  sync.Mutex
	pt  *policyv1.PairTable
	seq uint64
}

func (v *viewStub) set(pt *policyv1.PairTable, seq uint64) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.pt, v.seq = pt, seq
}

func (v *viewStub) Membership() (*policyv1.PairTable, uint64, bool) {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.pt, v.seq, v.pt != nil
}

// MembershipAt answers for the one table the stub keeps.
func (v *viewStub) MembershipAt(seq uint64) (*policyv1.PairTable, uint64, bool) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.pt == nil || v.seq > seq {
		return nil, 0, false
	}
	return v.pt, v.seq, true
}

func (v *viewStub) ReleasePoint(_ map[string]string, latest uint64) uint64 { return latest }

type heldLease struct{}

func (heldLease) Held() bool { return true }

// commitLog is the evaluation loop's pool with what each commit did and how long it took.
type commitLog struct {
	*store.Store
	mu      sync.Mutex
	commits []committed
}

type committed struct {
	err  error
	took time.Duration
}

func (c *commitLog) HubFailCommit(ctx context.Context, ev store.HubFailEvent) (uint64, error) {
	start := time.Now()
	v, err := c.Store.HubFailCommit(ctx, ev)
	c.mu.Lock()
	c.commits = append(c.commits, committed{err: err, took: time.Since(start)})
	c.mu.Unlock()
	return v, err
}

func (c *commitLog) all() []committed {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]committed(nil), c.commits...)
}

// SC 8a.11 L4 on a real database: with every connection the hub's other work uses held busy, the loop's statements wait for none;
// with a row lock on a node the due F0 event writes, while F1 is due for another node, F7 falls due and a Hold request that F4
// would carry out waits, each commit fails after the statement timeout of 1 s and nothing is signed, the hub stops being able to
// decide, and once the lock is gone F0 sets its flag.
//
// Mutations it catches: the loop on a pool that other work uses; no statement timeout on the loop's pool, or a longer one; a tick
// that goes on to its later rows after a row's event failed to commit.
func TestL4ARowLockFailsTheCommitInOneSecondAndSignsNothing(t *testing.T) {
	f := newFleet(t, false)
	clk := &clock{t: f.now}
	before := f.membership([2]int{1, 2})              // c3 and c4 are in no pair yet
	after := f.membership([2]int{1, 2}, [2]int{3, 4}) // c3 joins as a primary, so F0 withdraws it first
	f.settled(t, before)
	pools := f.pools(t)
	release := make(chan struct{})
	var wg sync.WaitGroup
	t.Cleanup(func() { close(release); wg.Wait() })
	// The loop's pool as the hub wires it, shared with no other field, and every pool the other fields lead to held full.
	stores := pools.Stores()
	for _, p := range otherPools(t, pools, stores, "Eval") {
		exhaust(t, p.name, p.st, p.size, release, &wg)
	}
	evalPool := stores.Eval.(*store.Store)
	eval := &commitLog{Store: evalPool}
	view := &viewStub{}
	view.set(before, 1)
	trackers := hubctl.NewTrackers(clk.Now)
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	loop := hubfail.New(hubfail.Config{Store: eval, View: view, Beats: trackers, Lease: heldLease{}, Signer: hubsign.New(key), Now: clk.Now})
	ctx := context.Background()

	// beat hands the loop a Heartbeat of node n that sees its pair peer, up or down.
	beat := func(n, peer int, down bool) {
		id := nodeID(peer)
		view, err := proto.Marshal(&hubv1.PeerView{PairTableVersion: 5, Peers: []*hubv1.PeerProbe{{NodeId: id[:], Known: true, Down: down}}})
		if err != nil {
			t.Fatal(err)
		}
		trackers.Take(nodeID(n), &hubv1.Heartbeat{NodeTime: clk.Now().Unix(), NodeVersion: "1", BlobMajorMax: 1, PeerView: view})
	}
	round := func(n int, pass bool) {
		loop.Report(hubprobe.Result{Node: nodeID(n), At: clk.Now(), DoT: pass, DoH: pass})
	}
	version := func() (v int64) {
		if err := f.db.Scan(ctx, `SELECT version FROM ctrlz.pair_event_state`, nil, &v); err != nil {
			t.Fatal(err)
		}
		return v
	}

	loop.Tick(ctx)
	if !loop.Started() {
		t.Fatal("the start event did not commit with every other connection held")
	}
	for range 4 { // three probe rounds make a node probe up
		clk.Advance(time.Second)
		beat(1, 2, false)
		beat(2, 1, false)
		beat(3, 4, false)
		beat(4, 3, false)
		for n := 1; n <= nodeCount; n++ {
			round(n, true)
		}
		loop.Tick(ctx)
	}
	if !loop.Ready() {
		t.Fatal("the hub cannot decide with every node healthy")
	}
	settled, commits := version(), len(eval.all())

	// Another transaction holds c3's row: the F0 event of the new pair writes it.
	conn, err := f.db.Super(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close(context.Background()) })
	tx, err := conn.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `SELECT 1 FROM ctrlz.nodes WHERE id = $1 FOR UPDATE`, nodeID(3)); err != nil {
		t.Fatal(err)
	}
	// F4 would carry out this request at once: c4's peer c3 is fit and not withdrawn until F0 has committed.
	request := uuid.New()
	if err := f.db.Exec(ctx, `INSERT INTO ctrlz.node_dns_requests (id, node_id, kind) VALUES ($1, $2, 'hold')`, request, nodeID(4)); err != nil {
		t.Fatal(err)
	}
	view.set(after, 2)

	locked := func() {
		t.Helper()
		n := len(eval.all())
		loop.Tick(ctx)
		all := eval.all()
		if len(all) != n+1 {
			t.Fatalf("a tick under the lock made %d commits, want one that fails", len(all)-n)
		}
		c := all[n]
		if c.err == nil {
			t.Fatal("an event committed while the lock was held")
		}
		// The bound of L4 is 1 s: a timeout of 2 s already shows, and the role's own lock timeout is 10 s.
		if c.took < 500*time.Millisecond || c.took > 1900*time.Millisecond {
			t.Fatalf("the commit under the lock took %v, want the statement timeout of 1 s", c.took)
		}
	}
	// c1 dies: no Heartbeat from it, its probe fails and c2 sees it down, so F1 falls due 20 s from now.
	for i := range 6 {
		clk.Advance(5 * time.Second)
		beat(2, 1, true)
		beat(3, 4, false)
		beat(4, 3, false)
		round(1, false)
		for n := 2; n <= nodeCount; n++ {
			round(n, true)
		}
		locked()
		// The recency bound of L4 is 10 s from the last ended tick: a read that succeeds does not renew it while the event fails.
		switch i {
		case 0:
			if !loop.Ready() {
				t.Error("the hub cannot decide 5 s after its last ended tick")
			}
		case 1:
			clk.Advance(time.Second)
			if loop.Ready() {
				t.Error("the hub can still decide 11 s after its last ended tick")
			}
		}
	}
	clk.Advance(10 * time.Minute) // F7 falls due
	beat(2, 1, true)
	beat(3, 4, false)
	beat(4, 3, false)
	locked()

	var state string
	var held, withdrawn bool
	if err := f.db.Scan(ctx, `SELECT state FROM ctrlz.node_dns_requests WHERE id = $1`, []any{request}, &state); err != nil {
		t.Fatal(err)
	}
	if err := f.db.Scan(ctx, `SELECT dns_hold FROM ctrlz.nodes WHERE id = $1`, []any{nodeID(4)}, &held); err != nil {
		t.Fatal(err)
	}
	if got := version(); got != settled || state != "pending" || held {
		t.Fatalf("under the lock: version %d (was %d), request %s, c4 held %v", got, settled, state, held)
	}
	if len(eval.all()) != commits+7 {
		t.Fatalf("%d commits under the lock, want 7", len(eval.all())-commits)
	}

	if err := tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	clk.Advance(time.Second)
	beat(2, 1, true)
	beat(3, 4, false)
	beat(4, 3, false)
	loop.Tick(ctx)
	all := eval.all()
	if len(all) != commits+8 || all[len(all)-1].err != nil {
		t.Fatalf("after the lock: %d commits, last %v", len(all)-commits, all[len(all)-1].err)
	}
	if err := f.db.Scan(ctx, `SELECT dns_withdrawn FROM ctrlz.nodes WHERE id = $1`, []any{nodeID(3)}, &withdrawn); err != nil {
		t.Fatal(err)
	}
	if got := version(); got == settled || !withdrawn {
		t.Fatalf("after the lock: version %d, c3 withdrawn %v; F0 did not set its flag", got, withdrawn)
	}
}
