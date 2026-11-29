package hubwatch_test

import (
	"testing"
	"time"

	"github.com/google/uuid"

	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubwatch"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

type world struct {
	now     time.Time
	nodes   []uuid.UUID
	beat    map[uuid.UUID]time.Time
	raised  []map[string]string
	resolve []string
}

func (w *world) Latest(n uuid.UUID) (*hubv1.Heartbeat, time.Time, bool) {
	at, ok := w.beat[n]
	return &hubv1.Heartbeat{}, at, ok
}

func (w *world) watch() *hubwatch.Watch {
	return hubwatch.New(hubwatch.Config{
		Nodes: func() []uuid.UUID { return w.nodes }, Beats: w, Now: func() time.Time { return w.now },
		Raise: func(sev string, k store.HubAlertKind, p map[string]string) {
			if k != store.HubAlertNodeStreamLost || sev != "critical" {
				panic("wrong alert")
			}
			w.raised = append(w.raised, p)
		},
		Resolve: func(k store.HubAlertKind, key string) bool { w.resolve = append(w.resolve, key); return true },
	})
}

func id(b byte) uuid.UUID { return uuid.UUID{0: b, 6: 0x70, 8: 0x80} }

func TestASilentActiveNodeRaisesOnceAndAHeartbeatResolves(t *testing.T) {
	a, b := id(1), id(2)
	w := &world{now: time.Unix(1_800_000_000, 0), nodes: []uuid.UUID{a, b}, beat: map[uuid.UUID]time.Time{}}
	w.beat[a], w.beat[b] = w.now, w.now
	wt := w.watch()
	wt.Pass() // first look: both are heard, and what an earlier hub left open is ended once for each
	if len(w.resolve) != 2 || len(w.raised) != 0 {
		t.Fatalf("first look: resolves %v raises %v", w.resolve, w.raised)
	}
	w.resolve = nil
	for i := 0; i < 20; i++ { // 100 s: b keeps talking, a does not
		w.now = w.now.Add(5 * time.Second)
		w.beat[b] = w.now
		wt.Pass()
		if i < 17 && len(w.raised) != 0 {
			t.Fatalf("raised at %d s", (i+1)*5)
		}
	}
	if len(w.raised) != 1 || w.raised[0]["key"] != a.String() || w.raised[0]["node"] != a.String() || len(w.raised[0]) != 2 {
		t.Fatalf("raised %v, want the one node as key and subject and nothing else", w.raised)
	}
	if len(w.resolve) != 0 {
		t.Fatalf("resolved while silent: %v", w.resolve)
	}
	w.now = w.now.Add(5 * time.Second)
	w.beat[a], w.beat[b] = w.now, w.now
	wt.Pass()
	wt.Pass()
	if len(w.resolve) != 1 || w.resolve[0] != a.String() {
		t.Fatalf("the stream is back: %v", w.resolve)
	}
}

func TestANodeNeverHeardGetsTheGraceFromTheFirstLook(t *testing.T) {
	a := id(1)
	w := &world{now: time.Unix(1_800_000_000, 0), nodes: []uuid.UUID{a}, beat: map[uuid.UUID]time.Time{}}
	wt := w.watch()
	wt.Pass()
	w.now = w.now.Add(90 * time.Second)
	wt.Pass()
	if len(w.raised) != 0 {
		t.Fatal("raised at exactly the limit: it is more than 90 s")
	}
	w.now = w.now.Add(time.Second)
	wt.Pass()
	wt.Pass()
	if len(w.raised) != 1 {
		t.Fatalf("raised %d times for a node that never spoke", len(w.raised))
	}
}

func TestANodeThatLeavesTheMembershipEndsItsAlert(t *testing.T) {
	a := id(1)
	w := &world{now: time.Unix(1_800_000_000, 0), nodes: []uuid.UUID{a}, beat: map[uuid.UUID]time.Time{}}
	wt := w.watch()
	wt.Pass()
	w.now = w.now.Add(2 * time.Minute)
	wt.Pass()
	w.resolve = nil
	w.nodes = nil // revoked while silent
	wt.Pass()
	if len(w.resolve) != 1 || w.resolve[0] != a.String() {
		t.Fatalf("resolves %v", w.resolve)
	}
}
