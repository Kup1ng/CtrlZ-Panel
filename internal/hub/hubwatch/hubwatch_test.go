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
	now       time.Time
	nodes     []uuid.UUID
	beat      map[uuid.UUID]time.Time
	raised    []map[string]string
	resolve   []string
	failRaise func() // the writer-failed note of the latest raise taken
	refuse    bool   // the alert queue is full
	notAccept bool   // the hub does not take Control streams
}

func (w *world) Latest(n uuid.UUID) (*hubv1.Heartbeat, time.Time, bool) {
	at, ok := w.beat[n]
	return &hubv1.Heartbeat{}, at, ok
}

func (w *world) watch() *hubwatch.Watch {
	return hubwatch.New(hubwatch.Config{
		Nodes: func() []uuid.UUID { return w.nodes }, Beats: w, Now: func() time.Time { return w.now },
		Accepting: func() bool { return !w.notAccept },
		Raise: func(sev string, k store.HubAlertKind, p map[string]string, failed func()) bool {
			if k != store.HubAlertNodeStreamLost || sev != "critical" {
				panic("wrong alert")
			}
			if w.refuse {
				return false
			}
			w.raised = append(w.raised, p)
			w.failRaise = failed
			return true
		},
		Resolve: func(k store.HubAlertKind, key string, _ func()) bool { w.resolve = append(w.resolve, key); return true },
	})
}

func id(b byte) uuid.UUID { return uuid.UUID{0: b, 6: 0x70, 8: 0x80} }

// step moves the clock by d and passes once.
func (w *world) step(wt *hubwatch.Watch, d time.Duration) {
	w.now = w.now.Add(d)
	wt.Pass()
}

// hear moves the clock by d, records a Heartbeat of n at the new time and passes once.
func (w *world) hear(wt *hubwatch.Watch, d time.Duration, n uuid.UUID) {
	w.now = w.now.Add(d)
	w.beat[n] = w.now
	wt.Pass()
}

func TestASilentActiveNodeRaisesOnceAndIsResolvedAfterItIsHeardForAMinute(t *testing.T) {
	a, b := id(1), id(2)
	w := &world{now: time.Unix(1_800_000_000, 0), nodes: []uuid.UUID{a, b}, beat: map[uuid.UUID]time.Time{}}
	w.beat[a], w.beat[b] = w.now, w.now
	wt := w.watch()
	wt.Pass() // first look: a Heartbeat from before this look says nothing yet
	if len(w.resolve) != 0 || len(w.raised) != 0 {
		t.Fatalf("first look: resolves %v raises %v", w.resolve, w.raised)
	}
	for i := 0; i < 20; i++ { // 100 s: b keeps talking, a does not
		w.hear(wt, 5*time.Second, b)
		if i < 17 && len(w.raised) != 0 {
			t.Fatalf("raised at %d s", (i+1)*5)
		}
	}
	if len(w.raised) != 1 || w.raised[0]["key"] != a.String() || w.raised[0]["node"] != a.String() || len(w.raised[0]) != 2 {
		t.Fatalf("raised %v, want the one node as key and subject and nothing else", w.raised)
	}
	// b was heard for a minute, so its first-look end has come. a is silent and nothing was ended for it.
	for _, k := range w.resolve {
		if k == a.String() {
			t.Fatalf("resolved while silent: %v", w.resolve)
		}
	}
	w.resolve = nil
	// a speaks again: the alert stays until it has been heard for a minute.
	for i := 0; i < 12; i++ {
		w.beat[a] = w.now.Add(5 * time.Second)
		w.hear(wt, 5*time.Second, b)
	}
	if len(w.resolve) != 0 {
		t.Fatalf("resolved after 55 s of Heartbeats: %v", w.resolve)
	}
	w.beat[a] = w.now.Add(5 * time.Second)
	w.hear(wt, 5*time.Second, b)
	wt.Pass()
	if len(w.resolve) != 1 || w.resolve[0] != a.String() {
		t.Fatalf("the stream has been back for a minute: %v", w.resolve)
	}
}

func TestANodeNeverHeardGetsTheGraceFromTheFirstLook(t *testing.T) {
	a := id(1)
	w := &world{now: time.Unix(1_800_000_000, 0), nodes: []uuid.UUID{a}, beat: map[uuid.UUID]time.Time{}}
	wt := w.watch()
	wt.Pass()
	w.step(wt, 90*time.Second)
	if len(w.raised) != 0 {
		t.Fatal("raised at exactly the limit: it is more than 90 s")
	}
	w.step(wt, time.Second)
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
	w.step(wt, 2*time.Minute)
	w.resolve = nil
	w.nodes = nil // revoked while silent
	wt.Pass()
	if len(w.resolve) != 1 || w.resolve[0] != a.String() {
		t.Fatalf("resolves %v", w.resolve)
	}
}

// HA-r1-9: a hub that starts while a node is dead must not end the node's alert, and one that restarts more often than 90 s must not
// hide the node for ever. The key of a node this process has not heard is left as it is.
func TestAHubStartDoesNotEndTheAlertOfANodeThatIsStillSilent(t *testing.T) {
	a := id(1)
	w := &world{now: time.Unix(1_800_000_000, 0), nodes: []uuid.UUID{a}, beat: map[uuid.UUID]time.Time{}}
	w.beat[a] = w.now.Add(-time.Hour) // its last Heartbeat is from before the hub started
	for i := 0; i < 5; i++ {          // five starts, each lasting 60 s
		wt := w.watch()
		wt.Pass()
		w.step(wt, 30*time.Second)
		w.step(wt, 30*time.Second)
	}
	if len(w.resolve) != 0 {
		t.Fatalf("a start ended the alert of a silent node: %v", w.resolve)
	}
	wt := w.watch()
	wt.Pass()
	w.step(wt, 91*time.Second)
	if len(w.raised) != 1 {
		t.Fatalf("the node was silent for 91 s in one process and no alert was asked for: %v", w.raised)
	}
	if len(w.resolve) != 0 {
		t.Fatalf("resolves %v", w.resolve)
	}
}

// A node that is heard after the start ends what an earlier hub left open, after a minute of Heartbeats.
func TestAHubStartEndsTheAlertOfANodeThatIsHeardAgain(t *testing.T) {
	a := id(1)
	w := &world{now: time.Unix(1_800_000_000, 0), nodes: []uuid.UUID{a}, beat: map[uuid.UUID]time.Time{}}
	wt := w.watch()
	wt.Pass()
	for i := 0; i < 14; i++ {
		w.hear(wt, 5*time.Second, a)
	}
	if len(w.resolve) != 1 || w.resolve[0] != a.String() || len(w.raised) != 0 {
		t.Fatalf("resolves %v raises %v", w.resolve, w.raised)
	}
}

// HA-r1-4: nothing is judged while the hub does not take streams, and the grace of each node counts from the moment it does.
func TestNothingIsJudgedWhileTheHubIsNotAccepting(t *testing.T) {
	a := id(1)
	w := &world{now: time.Unix(1_800_000_000, 0), nodes: []uuid.UUID{a}, beat: map[uuid.UUID]time.Time{}, notAccept: true}
	wt := w.watch()
	for i := 0; i < 40; i++ { // 200 s
		w.step(wt, 5*time.Second)
	}
	if len(w.raised) != 0 || len(w.resolve) != 0 {
		t.Fatalf("a hub that was not accepting raised %v resolved %v", w.raised, w.resolve)
	}
	w.notAccept = false
	wt.Pass()
	w.step(wt, 60*time.Second)
	if len(w.raised) != 0 {
		t.Fatal("the grace did not start when the hub began to accept")
	}
	w.step(wt, 31*time.Second)
	if len(w.raised) != 1 {
		t.Fatalf("raised %d, want one after the grace", len(w.raised))
	}
}

// HA-r1-3: a raise the queue refused is asked again at the next pass, and the alert is raised once when the queue takes it.
func TestARefusedRaiseIsAskedAgain(t *testing.T) {
	a := id(1)
	w := &world{now: time.Unix(1_800_000_000, 0), nodes: []uuid.UUID{a}, beat: map[uuid.UUID]time.Time{}}
	wt := w.watch()
	wt.Pass()
	w.refuse = true
	w.step(wt, 100*time.Second)
	w.step(wt, 5*time.Second)
	if len(w.raised) != 0 {
		t.Fatal("raised while the queue refused")
	}
	w.refuse = false
	w.step(wt, 5*time.Second)
	w.step(wt, 5*time.Second)
	if len(w.raised) != 1 {
		t.Fatalf("raised %d times after the queue took it, want 1", len(w.raised))
	}
}

// HA-r1-2: a link that drops and returns in turn is one alert, whose end waits for a minute of Heartbeats.
func TestAFlappingNodeIsOneAlert(t *testing.T) {
	a := id(1)
	w := &world{now: time.Unix(1_800_000_000, 0), nodes: []uuid.UUID{a}, beat: map[uuid.UUID]time.Time{}}
	wt := w.watch()
	wt.Pass()
	w.step(wt, 100*time.Second)
	for i := 0; i < 3; i++ { // silent 95 s, heard for one pass, again and again
		w.hear(wt, 5*time.Second, a)
		for j := 0; j < 19; j++ {
			w.step(wt, 5*time.Second)
		}
	}
	if len(w.raised) != 1 || len(w.resolve) != 0 {
		t.Fatalf("raised %d rows and resolved %v for a flapping node, want 1 and none", len(w.raised), w.resolve)
	}
}

// HA-r1-2: an alert that was resolved is raised again no sooner than Reraise after it was last raised.
func TestAResolvedAlertIsNotRaisedAgainBeforeReraise(t *testing.T) {
	a := id(1)
	w := &world{now: time.Unix(1_800_000_000, 0), nodes: []uuid.UUID{a}, beat: map[uuid.UUID]time.Time{}}
	wt := w.watch()
	wt.Pass()
	w.step(wt, 100*time.Second)
	if len(w.raised) != 1 {
		t.Fatalf("raised %d", len(w.raised))
	}
	for i := 0; i < 14; i++ { // heard for a full minute: resolved
		w.hear(wt, 5*time.Second, a)
	}
	if len(w.resolve) != 1 {
		t.Fatalf("resolves %v", w.resolve)
	}
	for i := 0; i < 24; i++ { // two minutes of silence: past LostAfter, before Reraise from the first raise
		w.step(wt, 5*time.Second)
	}
	if len(w.raised) != 1 {
		t.Fatalf("raised %d rows: the second is held back for Reraise", len(w.raised))
	}
	w.step(wt, hubwatch.Reraise)
	if len(w.raised) != 2 {
		t.Fatalf("raised %d, want the second row after Reraise", len(w.raised))
	}
}

// HA-r1-2: a raise the queue took and the writer then failed to insert is asked again once Reraise has passed, while the node stays
// silent. Fails if: the watch keeps the node as raised after the writer's note, so no row ever exists for the dead node.
func TestARaiseTheWriterFailedToInsertIsRaisedAgain(t *testing.T) {
	a := id(1)
	w := &world{now: time.Unix(1_800_000_000, 0), nodes: []uuid.UUID{a}, beat: map[uuid.UUID]time.Time{}}
	wt := w.watch()
	wt.Pass()
	w.step(wt, 100*time.Second)
	if len(w.raised) != 1 || w.failRaise == nil {
		t.Fatalf("raised %d, note %v", len(w.raised), w.failRaise != nil)
	}
	w.failRaise() // the insert failed on the writer's goroutine
	w.step(wt, 5*time.Second)
	if len(w.raised) != 1 {
		t.Fatalf("raised %d: the new try is held back for Reraise, not made at the next pass", len(w.raised))
	}
	w.step(wt, hubwatch.Reraise)
	if len(w.raised) != 2 {
		t.Fatalf("raised %d, want the second try after Reraise", len(w.raised))
	}
	w.step(wt, 5*time.Second)
	if len(w.raised) != 2 {
		t.Fatalf("raised %d: a raise that was written is not asked again", len(w.raised))
	}
}
