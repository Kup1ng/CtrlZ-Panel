package hubproxy

import (
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"google.golang.org/protobuf/proto"

	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubprobe"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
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
	m      *Monitor
	beats  *fakeBeats
	mu     sync.Mutex
	raised []string
	ended  []string
	now    time.Time
	a, b   uuid.UUID
	c      uuid.UUID
	left   []uuid.UUID // when set, the membership: the nodes that have not been revoked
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
			r.raised = append(r.raised, params["key"])
			return true
		},
		Resolve: func(kind store.HubAlertKind, key string, failed func()) bool {
			r.mu.Lock()
			defer r.mu.Unlock()
			if kind != store.HubAlertProxyUnreachable {
				t.Errorf("unexpected kind %q", kind)
			}
			r.ended = append(r.ended, key)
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
