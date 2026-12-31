package hubproxy

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"google.golang.org/protobuf/proto"

	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubprobe"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
	"github.com/Kup1ng/CtrlZ-Panel/internal/testwait"
)

type fakeBeats struct {
	mu sync.Mutex
	m  map[uuid.UUID]*hubv1.Heartbeat
	at map[uuid.UUID]time.Time
}

func (f *fakeBeats) Latest(n uuid.UUID) (*hubv1.Heartbeat, time.Time, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	hb, ok := f.m[n]
	return hb, f.at[n], ok
}

// view makes the Heartbeat of node `from` that holds one PeerProbe about `of`.
func (f *fakeBeats) view(t *testing.T, from, of uuid.UUID, at time.Time, known, down bool) {
	t.Helper()
	pv, err := proto.Marshal(&hubv1.PeerView{Peers: []*hubv1.PeerProbe{{NodeId: of[:], ProxyKnown: known, ProxyDown: down}}})
	if err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.m[from] = &hubv1.Heartbeat{PeerView: pv}
	f.at[from] = at
}

type rig struct {
	m       *Monitor
	beats   *fakeBeats
	mu      sync.Mutex
	raised  []string
	ended   []string
	ops     []string // "raise" and "end" in the order the telemetry queue would run them
	now     time.Time
	a, b    uuid.UUID
	c       uuid.UUID
	onRaise func()      // runs inside Raise, before the raise is queued
	left    []uuid.UUID // when set, the membership: the nodes that have not been revoked
}

func newRig(t *testing.T) *rig {
	t.Helper()
	r := &rig{beats: &fakeBeats{m: map[uuid.UUID]*hubv1.Heartbeat{}, at: map[uuid.UUID]time.Time{}}, now: time.Unix(1_800_000_000, 0),
		a: uuid.New(), b: uuid.New(), c: uuid.New()}
	r.m = New(Config{
		Nodes: func() []uuid.UUID {
			if r.left != nil {
				return r.left
			}
			return []uuid.UUID{r.a, r.b, r.c}
		},
		Beats: r.beats,
		Now:   func() time.Time { return r.now },
		Raise: func(sev string, kind store.HubAlertKind, params map[string]string, failed func()) bool {
			r.mu.Lock()
			defer r.mu.Unlock()
			if kind != store.HubAlertProxyUnreachable || sev != "warning" || params["key"] != params["node_id"] {
				t.Errorf("unexpected alert %q %q %v", sev, kind, params)
			}
			if r.onRaise != nil {
				r.mu.Unlock()
				r.onRaise()
				r.mu.Lock()
			}
			r.raised = append(r.raised, params["key"])
			r.ops = append(r.ops, "raise")
			return true
		},
		Resolve: func(kind store.HubAlertKind, key string, failed func()) bool {
			r.mu.Lock()
			defer r.mu.Unlock()
			if kind != store.HubAlertProxyUnreachable {
				t.Errorf("unexpected kind %q", kind)
			}
			r.ended = append(r.ended, key)
			r.ops = append(r.ops, "end")
			return true
		},
	})
	return r
}

// round makes n rounds of node a's PROXY_IP 5 s apart.
func (r *rig) round(n int, ok bool) {
	for i := 0; i < n; i++ {
		r.now = r.now.Add(5 * time.Second)
		r.m.Report(hubprobe.ProxyResult{Node: r.a, At: r.now, OK: ok})
	}
}

func (r *rig) counts() (int, int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.raised), len(r.ended)
}

// The 3-round rule: two failed rounds are not a state, the third is.
func TestHubStateNeedsThreeRounds(t *testing.T) {
	r := newRig(t)
	r.round(2, false)
	if raised, ended := r.counts(); raised != 0 || ended != 0 {
		t.Fatalf("after two failed rounds: raised %d ended %d", raised, ended)
	}
	r.round(1, false)
	if raised, _ := r.counts(); raised != 1 {
		t.Fatalf("after three failed rounds raised %d, want 1", raised)
	}
	r.mu.Lock()
	key := r.raised[0]
	r.mu.Unlock()
	if key != r.a.String() {
		t.Fatalf("key %q is not the node's dashed UUID", key)
	}
	// More failed rounds are the same alert, not a row for each.
	r.round(5, false)
	if raised, _ := r.counts(); raised != 1 {
		t.Fatalf("raised %d times, want once", raised)
	}
}

// Every node with a known view must have it down; one that sees it up ends the alert, and a view that is unknown counts for nothing.
func TestEveryKnownViewMustBeDown(t *testing.T) {
	r := newRig(t)
	r.now = r.now.Add(time.Second)
	r.beats.view(t, r.b, r.a, r.now, true, true)
	r.beats.view(t, r.c, r.a, r.now, false, false) // c has no view of a
	r.round(3, false)
	if raised, _ := r.counts(); raised != 1 {
		t.Fatalf("hub down, the only known view down: raised %d, want 1", raised)
	}
}

func TestOneNodeSeeingItUpKeepsTheAlertOut(t *testing.T) {
	r := newRig(t)
	r.round(2, false)
	r.beats.view(t, r.b, r.a, r.now.Add(5*time.Second), true, true)
	r.beats.view(t, r.c, r.a, r.now.Add(5*time.Second), true, false)
	r.round(1, false)
	if raised, _ := r.counts(); raised != 0 {
		t.Fatalf("a node sees it up, raised %d, want 0", raised)
	}
	// When that node then sees it down too, the alert comes.
	r.beats.view(t, r.c, r.a, r.now.Add(5*time.Second), true, true)
	r.round(1, false)
	if raised, _ := r.counts(); raised != 1 {
		t.Fatalf("every known view down, raised %d, want 1", raised)
	}
	// And one node seeing it up ends it again.
	r.beats.view(t, r.b, r.a, r.now.Add(5*time.Second), true, false)
	r.round(1, false)
	if _, ended := r.counts(); ended == 0 {
		t.Fatalf("a node sees it up again and nothing was ended")
	}
}

// The hub seeing the address up ends the alert, after three passed rounds.
func TestHubSeeingItUpEndsTheAlert(t *testing.T) {
	r := newRig(t)
	r.round(3, false)
	if raised, _ := r.counts(); raised != 1 {
		t.Fatalf("raised %d", raised)
	}
	r.round(2, true)
	_, e2 := r.counts()
	r.round(1, true)
	if _, ended := r.counts(); ended <= e2 {
		t.Fatalf("three passed rounds ended nothing (before %d, after %d)", e2, ended)
	}
}

// A Heartbeat older than BeatFresh says nothing: a node that went quiet does not hold the alert back.
func TestStaleViewIsIgnored(t *testing.T) {
	r := newRig(t)
	r.beats.view(t, r.b, r.a, r.now.Add(-2*BeatFresh), true, false)
	r.round(3, false)
	if raised, _ := r.counts(); raised != 1 {
		t.Fatalf("a stale view of up held the alert back: raised %d", raised)
	}
}

// A node outside the membership is not judged, and its state is dropped.
func TestNodeOutsideMembershipIsIgnored(t *testing.T) {
	r := newRig(t)
	for i := 0; i < 3; i++ {
		r.now = r.now.Add(5 * time.Second)
		r.m.Report(hubprobe.ProxyResult{Node: uuid.New(), At: r.now})
	}
	if raised, ended := r.counts(); raised != 0 || ended != 0 {
		t.Fatalf("raised %d ended %d for a stranger", raised, ended)
	}
}

// The first round the hub can judge after its start ends an alert an earlier run left open, even though this process raised nothing.
func TestFirstJudgementEndsAnOldAlert(t *testing.T) {
	r := newRig(t)
	r.round(3, true)
	if _, ended := r.counts(); ended != 1 {
		t.Fatalf("ended %d, want 1", ended)
	}
}

// G-PG1-24: a node that is revoked or removed after its alert was raised ends the alert with its place in the membership, even though
// no round of it can come any more.
func TestAnAlertEndsWhenItsNodeLeavesTheMembership(t *testing.T) {
	r := newRig(t)
	r.round(3, false)
	if raised, _ := r.counts(); raised != 1 {
		t.Fatalf("raised %d, want 1", raised)
	}
	r.left = []uuid.UUID{r.b, r.c}
	r.now = r.now.Add(5 * time.Second)
	r.m.Report(hubprobe.ProxyResult{Node: r.b, At: r.now, OK: true}) // any node's round is a look
	r.mu.Lock()
	defer r.mu.Unlock()
	found := false
	for _, k := range r.ended {
		if k == r.a.String() {
			found = true
		}
	}
	if !found {
		t.Fatalf("the alert of the node that left was not ended: %v", r.ended)
	}
}

// G-PG1-24 (edge): when the last node of the membership leaves, no node has a round and nothing calls Report again, so the open alert is
// ended by the timed sweep. And a hub that has no membership loaded yet ends nothing, because it knows nothing of who has left.
func TestTheTimedSweepEndsTheAlertOfTheLastNodeToLeave(t *testing.T) {
	r := newRig(t)
	known := true
	r.m.cfg.Known = func() bool { return known }
	r.left = []uuid.UUID{r.a}
	r.round(3, false)
	if raised, _ := r.counts(); raised != 1 {
		t.Fatalf("raised %d, want 1", raised)
	}

	// The membership is not loaded: an empty list means nothing, and the alert stays.
	known, r.left = false, []uuid.UUID{}
	r.m.Sweep()
	if _, ended := r.counts(); ended != 0 {
		t.Fatalf("a hub with no membership ended %d alerts", ended)
	}

	// Loaded and empty: the last node left, and the sweep ends its alert once.
	known = true
	r.m.Sweep()
	r.m.Sweep()
	if _, ended := r.counts(); ended != 1 {
		t.Fatalf("ended %d, want 1", ended)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.ended) != 1 || r.ended[0] != r.a.String() {
		t.Fatalf("ended %v, want the node that left", r.ended)
	}
}

// GTP-r1-5: a sweep that runs between the moment judge marks an alert open and the moment it queues the raise must not end it before it
// exists. The membership loses the node inside Raise (a revoke while a probe round was in flight), and a timed sweep starts at that
// moment; it must wait, so the end is queued after the raise and the row is closed. Without the serialization the sweep ran in the gap,
// the end found no row, and the alert opened after it stayed for good. Inside the raise the test looks, for a short while, for an end
// that has been queued: an unserialized sweep makes one at once, a serialized sweep is parked on the lock and makes none.
func TestASweepInTheGapBetweenMarkAndRaiseEndsTheAlertAfterTheRaise(t *testing.T) {
	r := newRig(t)
	r.left = []uuid.UUID{r.a}
	swept := make(chan struct{})
	r.onRaise = func() {
		r.left = []uuid.UUID{}
		go func() { r.m.Sweep(); close(swept) }()
		endQueued := func() bool {
			r.mu.Lock()
			defer r.mu.Unlock()
			return len(r.ops) > 0
		}
		if testwait.Holds(100*time.Millisecond, 5*time.Millisecond, endQueued) {
			t.Error("the sweep ended the alert before its raise was queued")
		}
	}
	r.round(3, false)
	select {
	case <-swept:
	case <-time.After(5 * time.Second):
		t.Fatal("the sweep never finished")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.ops) != 2 || r.ops[0] != "raise" || r.ops[1] != "end" {
		t.Fatalf("queue order %v, want the raise and then the end of the node that left", r.ops)
	}
}

// GTP-r1-4: Run is what ends the alert of the last node to leave, so it must tick, sweep and stop with its context.
func TestRunSweepsOnItsTimerAndStopsWithItsContext(t *testing.T) {
	r := newRig(t)
	r.m.cfg.SweepEvery = 5 * time.Millisecond
	r.left = []uuid.UUID{r.a}
	r.round(3, false)
	r.left = []uuid.UUID{}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { r.m.Run(ctx); close(done) }()
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, ended := r.counts(); ended == 1 {
			break
		}
		if time.Now().After(deadline) {
			cancel()
			t.Fatal("the timer never ended the alert of the node that left")
		}
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not stop with its context")
	}
}

// GTP-r2-3: the timed sweep ends the alerts of the nodes that left and nothing else. Two nodes have an open alert, one of them leaves,
// and the sweep ends that one; the other, still in the membership, keeps its alert open (a sweep that closed every open key once a
// membership is loaded would end both, and the next round would raise the second again).
func TestTheTimedSweepLeavesTheAlertOfANodeStillInTheMembership(t *testing.T) {
	r := newRig(t)
	for i := 0; i < 3; i++ {
		r.now = r.now.Add(5 * time.Second)
		r.m.Report(hubprobe.ProxyResult{Node: r.a, At: r.now, OK: false})
		r.m.Report(hubprobe.ProxyResult{Node: r.b, At: r.now, OK: false})
	}
	if raised, _ := r.counts(); raised != 2 {
		t.Fatalf("raised %d, want 2", raised)
	}
	r.left = []uuid.UUID{r.b, r.c}
	r.m.Sweep()
	r.m.Sweep()
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.ended) != 1 || r.ended[0] != r.a.String() {
		t.Fatalf("ended %v, want only the node that left", r.ended)
	}
	if !r.m.open.Raised(r.b.String()) {
		t.Fatal("the alert of a node still in the membership was ended")
	}
	if r.m.open.Raised(r.a.String()) {
		t.Fatal("the alert of the node that left is still open")
	}
}
