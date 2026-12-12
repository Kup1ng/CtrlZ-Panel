package hubtel

import (
	"context"
	"sync"
	"testing"
	"time"

	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"

	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// released is the hub's view of the current catalogue version, which a test moves.
type released struct {
	mu    sync.Mutex
	v     uint64
	known bool
}

func (r *released) get() (uint64, bool) { r.mu.Lock(); defer r.mu.Unlock(); return r.v, r.known }
func (r *released) set(v uint64, known bool) {
	r.mu.Lock()
	r.v, r.known = v, known
	r.mu.Unlock()
}

// lagStore records the kind and the params of every alert it is asked to insert, which the shared fake does not keep.
type lagStore struct {
	*p4bStore
	mu3    sync.Mutex
	kinds  []store.HubAlertKind
	params []map[string]string
}

func (s *lagStore) HubAlert(ctx context.Context, sev string, k store.HubAlertKind, p map[string]string) error {
	s.mu3.Lock()
	s.kinds, s.params = append(s.kinds, k), append(s.params, p)
	s.mu3.Unlock()
	return s.p4bStore.HubAlert(ctx, sev, k, p)
}

func newLagWorld(t *testing.T, rel *released) (*world, *lagStore) {
	t.Helper()
	w := newWorld(t)
	ps := &lagStore{p4bStore: newP4bStore()}
	w.fs = ps.fakeStore
	w.tel = New(Config{Trackers: w.tr, Store: ps, Outside: ps, Directory: w.dir, Now: w.clk.now, CatalogReleased: rel.get})
	return w, ps
}

func catalogVersion(v uint64) func(*hubv1.Heartbeat) {
	return func(h *hubv1.Heartbeat) { h.CatalogVersion = v }
}

func lagRaised(ps *lagStore, k store.HubAlertKind) int {
	ps.mu3.Lock()
	defer ps.mu3.Unlock()
	n := 0
	for _, a := range ps.kinds {
		if a == k {
			n++
		}
	}
	return n
}

// p6-catalog 11.2: a node whose catalogue version differs from the released one for 30 minutes raises catalog_node_lag, once, and it is closed when the
// node agrees (after the calm every node alert of P4b waits).
func TestANodeThatDiffersFor30MinutesRaisesCatalogNodeLagAndAgreeingClosesIt(t *testing.T) {
	rel := &released{v: 10, known: true}
	w, ps := newLagWorld(t, rel)
	n := id(1)
	beat(w, n, catalogVersion(9))
	w.clk.add(CatalogLagAfter - time.Second)
	beat(w, n, catalogVersion(9))
	if lagRaised(ps, store.HubAlertCatalogNodeLag) != 0 {
		t.Fatal("raised before 30 minutes")
	}
	w.clk.add(2 * time.Second)
	for i := 0; i < 5; i++ {
		beat(w, n, catalogVersion(9))
	}
	if got := lagRaised(ps, store.HubAlertCatalogNodeLag); got != 1 {
		t.Fatalf("raised %d times, want once", got)
	}
	closed := len(ps.closes())
	beat(w, n, catalogVersion(10))
	if len(ps.closes()) != closed {
		t.Fatal("closed at the first Heartbeat that agrees, before the calm")
	}
	w.clk.add(NodeClearAfter)
	beat(w, n, catalogVersion(10))
	got := ps.closes()[closed:]
	if len(got) != 1 || got[0] != "catalog_node_lag/"+n.String() {
		t.Fatalf("closed %v", got)
	}
}

// A node that agrees at its first Heartbeat never raises, however long it lives.
func TestANodeThatAgreesNeverRaises(t *testing.T) {
	rel := &released{v: 10, known: true}
	w, ps := newLagWorld(t, rel)
	n := id(1)
	for i := 0; i < 5; i++ {
		beat(w, n, catalogVersion(10))
		w.clk.add(time.Hour)
	}
	if lagRaised(ps, store.HubAlertCatalogNodeLag) != 0 {
		t.Fatal("a node on the released version raised catalog_node_lag")
	}
}

// A release restarts the clock of every node behind it: 29 minutes behind version 10 and then version 11 comes out, so the node has had no time to get 11.
func TestANewReleaseStartsTheThirtyMinutesAgain(t *testing.T) {
	rel := &released{v: 10, known: true}
	w, ps := newLagWorld(t, rel)
	n := id(1)
	beat(w, n, catalogVersion(9))
	w.clk.add(29 * time.Minute)
	beat(w, n, catalogVersion(9))
	rel.set(11, true)
	beat(w, n, catalogVersion(10))
	w.clk.add(29 * time.Minute)
	beat(w, n, catalogVersion(10))
	if lagRaised(ps, store.HubAlertCatalogNodeLag) != 0 {
		t.Fatal("raised 29 minutes after the newest release")
	}
	w.clk.add(2 * time.Minute)
	beat(w, n, catalogVersion(10))
	if lagRaised(ps, store.HubAlertCatalogNodeLag) != 1 {
		t.Fatal("not raised 31 minutes after the newest release")
	}
}

// "Differs": after a compensation the released version is an older one, and a node still on the failed newer one is as wrong as a node behind.
func TestANodeAheadOfTheReleasedVersionLagsToo(t *testing.T) {
	rel := &released{v: 10, known: true}
	w, ps := newLagWorld(t, rel)
	n := id(1)
	beat(w, n, catalogVersion(11))
	w.clk.add(CatalogLagAfter + time.Second)
	beat(w, n, catalogVersion(11))
	if lagRaised(ps, store.HubAlertCatalogNodeLag) != 1 {
		t.Fatal("a node on a version the panel took back did not raise")
	}
}

// With no version known or none current, no node lags; and one node's lag raises for that node only.
func TestNoReleasedVersionMeansNoLagAndTheKeyIsTheNode(t *testing.T) {
	rel := &released{}
	w, ps := newLagWorld(t, rel)
	a, b := id(1), id(2)
	beat(w, a, catalogVersion(0))
	w.clk.add(2 * CatalogLagAfter)
	beat(w, a, catalogVersion(0))
	rel.set(0, true) // known, and no version is current
	beat(w, a, catalogVersion(0))
	w.clk.add(2 * CatalogLagAfter)
	beat(w, a, catalogVersion(0))
	if lagRaised(ps, store.HubAlertCatalogNodeLag) != 0 {
		t.Fatal("raised with no released version")
	}
	rel.set(10, true)
	beat(w, a, catalogVersion(0))
	beat(w, b, catalogVersion(10))
	w.clk.add(CatalogLagAfter + time.Second)
	beat(w, a, catalogVersion(0))
	beat(w, b, catalogVersion(10))
	if got := lagRaised(ps, store.HubAlertCatalogNodeLag); got != 1 {
		t.Fatalf("raised %d, want one for the node that lags", got)
	}
	ps.mu3.Lock()
	defer ps.mu3.Unlock()
	for i, k := range ps.kinds {
		if k == store.HubAlertCatalogNodeLag && ps.params[i]["key"] != a.String() {
			t.Fatalf("keyed by %q, want node a", ps.params[i]["key"])
		}
	}
}

// The alert is a node kind: it is closed through node_alert_close, which the migration gives the kind.
func TestCatalogNodeLagIsANodeKind(t *testing.T) {
	if !store.HubAlertIsNodeKind(store.HubAlertCatalogNodeLag) {
		t.Fatal("catalog_node_lag is not closed through node_alert_close")
	}
	found := false
	for _, k := range nodeKinds() {
		found = found || (k.kind == store.HubAlertCatalogNodeLag && k.sev == "warning")
	}
	if !found {
		t.Fatal("catalog_node_lag is not a warning of the Heartbeat's kinds")
	}
}
