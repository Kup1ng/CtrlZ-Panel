package hubfault_test

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	policyv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/policy/v1"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hub"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
	"github.com/Kup1ng/CtrlZ-Panel/internal/testwait"
)

type gateMode int

const (
	gatePass gateMode = iota
	gateHold          // the call waits until the mode changes
	gateFail          // the call fails without reaching the database
)

// evalGate is the evaluation loop's pool with a gate on its reads and one on its commits.
type evalGate struct {
	*store.Store

	mu            sync.Mutex
	reads, commit gateMode
	changed       chan struct{} // closed when a mode changes

	read  atomic.Int64 // reads that have answered
	asked atomic.Int64 // reads that were asked for
	tried atomic.Int64 // commits that were asked for
}

func (g *evalGate) set(reads, commit gateMode) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.reads, g.commit = reads, commit
	close(g.changed)
	g.changed = make(chan struct{})
}

func (g *evalGate) pass(ctx context.Context, mode func() gateMode) error {
	for {
		g.mu.Lock()
		m, changed := mode(), g.changed
		g.mu.Unlock()
		switch m {
		case gatePass:
			return nil
		case gateFail:
			return errors.New("test: the call fails")
		}
		select {
		case <-changed:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

func (g *evalGate) HubFailRead(ctx context.Context) (store.HubFailState, error) {
	g.asked.Add(1)
	if err := g.pass(ctx, func() gateMode { return g.reads }); err != nil {
		return store.HubFailState{}, err
	}
	st, err := g.Store.HubFailRead(ctx)
	g.read.Add(1)
	return st, err
}

func (g *evalGate) HubFailCommit(ctx context.Context, ev store.HubFailEvent) (uint64, error) {
	g.tried.Add(1)
	if err := g.pass(ctx, func() gateMode { return g.commit }); err != nil {
		return 0, err
	}
	return g.Store.HubFailCommit(ctx, ev)
}

// peersOf is the pair peer of each node of a PairTable: what row F0 of 8a.6 compares. The test has its own, so that what it expects
// does not come from the code it checks.
func peersOf(pt *policyv1.PairTable) map[string]string {
	m := map[string]string{}
	for _, p := range pt.GetPairs() {
		if len(p.Fallback) != 0 {
			m[string(p.Primary)], m[string(p.Fallback)] = string(p.Fallback), string(p.Primary)
		}
	}
	return m
}

// due says whether row F0 is due for this membership against last_table.
func due(member *policyv1.PairTable, was map[string]string) bool {
	now := peersOf(member)
	for _, n := range member.GetNodes() {
		a, aok := now[string(n.NodeId)]
		b, bok := was[string(n.NodeId)]
		if aok != bok || a != b {
			return true
		}
	}
	return false
}

// point is the release point of L12 as the test computes it from the log it wrote and the last_table in pair_event_state: the highest
// seq whose membership in force leaves row F0 not due.
func (f *fleet) point(t *testing.T) (p uint64) {
	t.Helper()
	var b []byte
	if err := f.db.Scan(context.Background(), `SELECT last_table FROM ctrlz.pair_event_state`, nil, &b); err != nil {
		t.Fatal(err)
	}
	var last policyv1.PairTable
	if err := proto.Unmarshal(b, &last); err != nil {
		t.Fatal(err)
	}
	was := peersOf(&last)
	var member *policyv1.PairTable
	for _, e := range f.written {
		if e.table != nil {
			member = e.table
		}
		if member != nil && !due(member, was) {
			p = e.seq
		}
	}
	return p
}

// releaseCase is a hub over a zone whose log holds one entry, with the gate on its evaluation loop.
type releaseCase struct {
	f        *fleet
	before   *policyv1.PairTable // the pair (c1, c2), as last_table holds it
	enrolled *policyv1.PairTable // c3, just enrolled, takes the primary slot from c1
	pools    *hub.Pools
	eval     *evalGate
	h        *running
	nodes    [nodeCount]*agent
	streams  []*control // of node 2, the first of the rollout order, which no other node's answer holds back
}

func newReleaseCase(t *testing.T) *releaseCase {
	t.Helper()
	f := newFleet(t, false)
	s := &releaseCase{f: f, before: f.membership([2]int{1, 2}), enrolled: f.membership([2]int{3, 2})}
	f.write(t, s.before)
	f.settled(t, s.before)
	s.pools = f.pools(t)
	s.eval = &evalGate{Store: s.pools.Stores().Eval.(*store.Store), changed: make(chan struct{})}
	return s
}

func (s *releaseCase) serve(t *testing.T) {
	t.Helper()
	stores := s.pools.Stores()
	stores.Eval = s.eval
	s.h = s.f.start(t, stores, time.Now, nil)
	for i := range s.nodes {
		s.nodes[i] = s.h.agent(t, i+1)
	}
}

// stream opens node 2's Control stream, which hears the head notices.
func (s *releaseCase) stream(t *testing.T) {
	t.Helper()
	c := s.nodes[1].control(t)
	c.keepBeating(t)
	s.streams = append(s.streams, c)
}

// noticed is the highest seq any head notice named.
func (s *releaseCase) noticed() (seq uint64) {
	for _, c := range s.streams {
		for _, r := range c.messages() {
			seq = max(seq, r.m.GetHeadNotice().GetSeq())
		}
	}
	return seq
}

func callCtx(t *testing.T) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(cancel)
	return ctx
}

// write adds an entry and returns once the feed has told the rollout of it.
func (s *releaseCase) write(t *testing.T, pt *policyv1.PairTable) {
	t.Helper()
	seq := s.f.write(t, pt)
	testwait.Until(t, 15*time.Second, "the hub to read the new entry", func() bool { return s.h.hub.Roll.Latest() >= seq })
}

// commitsTried returns once the loop has asked for two more commits: it has then decided on the newest membership it holds.
func (s *releaseCase) commitsTried(t *testing.T) {
	t.Helper()
	n := s.eval.tried.Load()
	testwait.Until(t, 30*time.Second, "the loop to try its event again", func() bool { return s.eval.tried.Load() >= n+2 })
}

// reaches waits until the hub serves node 2 the entry seq.
func (s *releaseCase) reaches(t *testing.T, seq uint64) {
	t.Helper()
	testwait.Until(t, 30*time.Second, "the release point to reach the entry", func() bool {
		last, err := s.nodes[1].fetch(callCtx(t))
		return err == nil && last >= seq
	})
}

// check is the Rule of L12 at this step: what FetchEntries serves and GetSnapshot gives is the release point, and nothing else the
// hub says, to any node, names a higher seq. want is the point the case means, and it must be the one the log and last_table give.
func (s *releaseCase) check(t *testing.T, step string, want uint64) {
	t.Helper()
	if got := s.f.point(t); got != want {
		t.Fatalf("%s: by the log and last_table the release point is %d, the case means %d", step, got, want)
	}
	if last, err := s.nodes[1].fetch(callCtx(t)); err != nil || last != want {
		t.Errorf("%s: FetchEntries serves up to %d (%v), the release point is %d", step, last, err, want)
	}
	if seq, err := s.nodes[1].snapshot(callCtx(t)); err != nil || seq != want {
		t.Errorf("%s: GetSnapshot gives the snapshot of %d (%v), the release point is %d", step, seq, err, want)
	}
	if seq, err := s.nodes[1].head(callCtx(t)); err == nil && seq > want {
		t.Errorf("%s: GetHead names %d, above the release point %d", step, seq, want)
	}
	for _, a := range s.nodes {
		var last uint64
		var err error
		// The rollout holds a node 5 s behind the one before it in its order, so each is waited for. No answer may pass the point
		// meanwhile. The fourth is the one some steps revoke in the table: it is only asked not to pass it.
		testwait.UntilEvery(t, 20*time.Second, 200*time.Millisecond, "every node to reach the release point", func() bool {
			last, err = a.fetch(callCtx(t))
			if last > want {
				t.Fatalf("%s: node %d was served %d, above the release point %d", step, a.n, last, want)
			}
			return a.n == 4 || (err == nil && last == want)
		})
		if seq, err := a.head(callCtx(t)); err == nil && seq > want {
			t.Errorf("%s: node %d was given the head %d, above the release point %d", step, a.n, seq, want)
		}
	}
	// The stream looks at its bound five times a second.
	if testwait.Holds(time.Second, 100*time.Millisecond, func() bool { return s.noticed() > want }) {
		t.Errorf("%s: a head notice named %d, above the release point %d", step, s.noticed(), want)
	}
}

// SC 8a.11 L12: no entry above the release point is announced, named as the head, served or put in a snapshot, and the release point
// is the highest seq whose membership leaves row F0 not due against last_table, whether a commit of the F0 event is held, fails,
// succeeds or is never needed, and across a restart of the hub.
//
// Mutations it catches: a hub that announces or serves the entry while F0 is due for its membership; one that serves the latest entry
// when F0 is not due for it and holds every entry otherwise; one that releases an entry only on a signing event after it, or holds it
// while F0 is due for a later membership; one that serves before it has read pair_event_state.
func TestL12APairChangeIsServedOnlyWithItsF0Event(t *testing.T) {
	t.Run("a held commit", func(t *testing.T) {
		s := newReleaseCase(t)
		s.serve(t)
		s.stream(t)
		s.reaches(t, 1)
		s.check(t, "at the start", 1)
		s.eval.set(gatePass, gateHold)
		tried := s.eval.tried.Load()
		s.write(t, s.enrolled)
		testwait.Until(t, 15*time.Second, "the F0 commit to be held", func() bool { return s.eval.tried.Load() > tried })
		s.check(t, "with the F0 commit held", 1)
		s.eval.set(gatePass, gatePass)
		s.reaches(t, 2)
		s.check(t, "once F0 has committed", 2)
		testwait.Until(t, 10*time.Second, "the head notice of the released entry", func() bool { return s.noticed() == 2 })
	})

	t.Run("a failing commit and an emptied SPKI behind the pair change", func(t *testing.T) {
		s := newReleaseCase(t)
		s.serve(t)
		s.stream(t)
		s.reaches(t, 1)
		s.eval.set(gatePass, gateFail)
		s.write(t, s.enrolled)
		s.commitsTried(t)
		s.check(t, "with the F0 commit failing", 1)
		s.write(t, revoked(s.enrolled, 4))
		s.commitsTried(t)
		s.check(t, "with a revocation behind the pair change", 1)
		s.eval.set(gatePass, gatePass)
		s.reaches(t, 3)
		s.check(t, "once F0 has committed", 3)
	})

	t.Run("a restart between the log commit and the first tick", func(t *testing.T) {
		s := newReleaseCase(t)
		s.serve(t)
		s.stream(t)
		s.reaches(t, 1)
		s.h.stop()
		s.f.write(t, s.enrolled) // while no hub runs
		s.eval.set(gateHold, gateFail)
		asked := s.eval.asked.Load()
		s.serve(t)
		refused := func(call string, seq uint64, err error) {
			t.Helper()
			if seq != 0 || status.Code(err) != codes.Unavailable || status.Convert(err).Message() != "not ready" {
				t.Errorf("before pair_event_state is read, %s answers %d %v", call, seq, err)
			}
		}
		// Over three seconds of looks, at a rate the hub admits from one node. FetchEntries and GetSnapshot ask no lease, so what
		// refuses them is the row this hub has not read.
		for range 15 {
			last, err := s.nodes[1].fetch(callCtx(t))
			refused("FetchEntries", last, err)
			seq, err := s.nodes[1].head(callCtx(t))
			refused("GetHead", seq, err)
			seq, err = s.nodes[1].snapshot(callCtx(t))
			refused("GetSnapshot", seq, err)
			if t.Failed() {
				t.FailNow()
			}
			time.Sleep(200 * time.Millisecond)
		}
		if s.eval.asked.Load() == asked {
			t.Fatal("the new hub's loop never asked for the row")
		}
		s.eval.set(gatePass, gateFail)
		s.reaches(t, 1)
		s.commitsTried(t)
		s.check(t, "after the restart, with the start event failing", 1)
		s.eval.set(gatePass, gatePass)
		s.reaches(t, 2)
		s.stream(t)
		s.check(t, "once the start event has committed F0", 2)
		testwait.Until(t, 10*time.Second, "the head notice of the released entry", func() bool { return s.noticed() == 2 })
	})

	t.Run("a failing commit and a revert", func(t *testing.T) {
		s := newReleaseCase(t)
		s.serve(t)
		s.stream(t)
		s.reaches(t, 1)
		s.eval.set(gatePass, gateFail)
		s.write(t, s.enrolled)
		s.commitsTried(t)
		s.check(t, "with the F0 commit failing", 1)
		s.write(t, s.before) // the pair change is reverted, so no F0 is due
		s.reaches(t, 3)
		s.check(t, "once the revert is read, with every commit failing", 3)
	})

	t.Run("a committed event, an emptied SPKI, then a failing pair change", func(t *testing.T) {
		s := newReleaseCase(t)
		s.serve(t)
		s.stream(t)
		s.reaches(t, 1)
		s.write(t, s.enrolled)
		s.reaches(t, 2)
		s.check(t, "once F0 has committed", 2)
		s.eval.set(gatePass, gateFail)
		s.write(t, revoked(s.enrolled, 4))
		s.reaches(t, 3)
		s.check(t, "with the revocation, which needs no event", 3)
		s.write(t, revoked(s.before, 4))
		s.commitsTried(t)
		s.check(t, "with the second pair change's F0 commit failing", 3)
	})
}
