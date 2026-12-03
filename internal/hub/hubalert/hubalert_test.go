package hubalert_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubalert"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

type sink struct {
	calls  []string
	accept bool
	failed func() // the failure callback of the latest request taken
}

func (s *sink) resolve(_ store.HubAlertKind, key string, failed func()) bool {
	if s.accept {
		s.calls = append(s.calls, key)
		s.failed = failed
	}
	return s.accept
}

func TestFirstLookResolvesOnceAndABadOneResolvesOnTheWayBack(t *testing.T) {
	s := &sink{accept: true}
	o := hubalert.NewOpen(store.HubAlertNodeStreamLost, s.resolve, nil)

	// A key never seen: an earlier process may have left its alert open, so the first good look resolves.
	o.Good("a")
	o.Good("a")
	if len(s.calls) != 1 {
		t.Fatalf("calls after two good looks: %v, want one", s.calls)
	}
	o.Bad("a")
	o.Bad("a")
	o.Good("a")
	o.Good("a")
	if len(s.calls) != 2 {
		t.Fatalf("calls after a bad run and a good one: %v, want two", s.calls)
	}
}

func TestARefusedRequestIsAskedAgain(t *testing.T) {
	s := &sink{}
	o := hubalert.NewOpen(store.HubAlertNodeStreamLost, s.resolve, nil)
	o.Bad("a")
	o.Good("a") // refused: the queue was full
	s.accept = true
	o.Good("a")
	if len(s.calls) != 1 {
		t.Fatalf("calls %v, want the one that was refused once", s.calls)
	}
	o.Good("a")
	if len(s.calls) != 1 {
		t.Fatalf("calls %v, a third look must ask for nothing", s.calls)
	}
}

func TestKeysAreTheOnesThatAreOpen(t *testing.T) {
	s := &sink{accept: true}
	o := hubalert.NewOpen(store.HubAlertNodeStreamLost, s.resolve, nil)
	o.Bad("a")
	o.Bad("b")
	o.Good("a")
	if k := o.Keys(); len(k) != 1 || k[0] != "b" {
		t.Fatalf("keys %v, want b", k)
	}
}

func TestNilResolveFollowsNothing(t *testing.T) {
	o := hubalert.NewOpen(store.HubAlertNodeStreamLost, nil, nil)
	o.Bad("a")
	o.Good("a")
}

// A request the queue took and the writer then failed to deliver is asked again at the next look, as a refused one is.
func TestAFailedRequestIsAskedAgain(t *testing.T) {
	s := &sink{accept: true}
	o := hubalert.NewOpen(store.HubAlertNodeStreamLost, s.resolve, nil)
	o.Bad("a")
	o.Good("a")
	if len(s.calls) != 1 {
		t.Fatalf("calls %v", s.calls)
	}
	o.Good("a") // taken and not yet failed: nothing more is asked
	if len(s.calls) != 1 {
		t.Fatalf("calls %v, a second look must wait for the answer", s.calls)
	}
	s.failed() // the writer could not reach the database
	o.Good("a")
	if len(s.calls) != 2 {
		t.Fatalf("calls %v, the failed request must be asked again", s.calls)
	}
}

// Only an alert this process raised may be ended by what it saw before.
func TestRaisedIsOnlyWhatThisProcessOpened(t *testing.T) {
	o := hubalert.NewOpen(store.HubAlertNodeStreamLost, (&sink{accept: true}).resolve, nil)
	if o.Raised("a") {
		t.Fatal("a key nobody opened is raised")
	}
	o.Bad("a")
	if !o.Raised("a") {
		t.Fatal("an open key is not raised")
	}
	o.Good("a")
	if o.Raised("a") {
		t.Fatal("a resolved key is still raised")
	}
}

// HA-r2-2: a resolution that keeps failing is asked again once a minute, not at every look.
// Fails if: failed puts the key back with no wait, so a hub role without the grant makes one try for each key at every pass.
func TestAFailedResolutionWaitsBeforeTheNextTry(t *testing.T) {
	now := time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	s := &sink{accept: true}
	o := hubalert.NewOpen(store.HubAlertNodeStreamLost, s.resolve, clock)
	o.Bad("a")
	o.Good("a")
	s.failed()
	for i := 0; i < 5; i++ { // five looks inside the wait
		now = now.Add(5 * time.Second)
		o.Good("a")
	}
	if len(s.calls) != 1 {
		t.Fatalf("calls %v, the looks inside the wait must ask for nothing", s.calls)
	}
	if !o.Raised("a") {
		t.Fatal("the wait lost the key: a caller that ends alerts of its open keys would never look again")
	}
	now = now.Add(hubalert.RetryAfter)
	o.Good("a")
	if len(s.calls) != 2 {
		t.Fatalf("calls %v, the first look after the wait must ask again", s.calls)
	}
	s.failed() // fails again: the wait starts over
	o.Good("a")
	if len(s.calls) != 2 {
		t.Fatalf("calls %v, a second failure waits again", s.calls)
	}
}

// The condition coming back ends the wait: the resolution that follows its end is a new one.
func TestABadLookEndsTheWait(t *testing.T) {
	now := time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC)
	s := &sink{accept: true}
	o := hubalert.NewOpen(store.HubAlertNodeStreamLost, s.resolve, func() time.Time { return now })
	o.Bad("a")
	o.Good("a")
	s.failed()
	o.Bad("a")
	o.Good("a")
	if len(s.calls) != 2 {
		t.Fatalf("calls %v, a new bad run and its end must resolve at once", s.calls)
	}
}

// HA-r1-1 and HA-r1-4: a failure note of an old resolution that arrives after the condition began again sets no wait and puts no old
// state back. Fails if: failed sets the wait without looking at a Bad that came after the Good, so the end of the new run is held a
// minute.
func TestALateFailedNoteAfterABadSetsNoWait(t *testing.T) {
	now := time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC)
	s := &sink{accept: true}
	o := hubalert.NewOpen(store.HubAlertNodeStreamLost, s.resolve, func() time.Time { return now })
	o.Bad("a")
	o.Good("a") // the first resolution is queued
	late := s.failed
	o.Bad("a") // the condition returns before the writer has failed
	late()     // the old resolution fails now
	if !o.Raised("a") {
		t.Fatal("the late note took the open state of the new run away")
	}
	o.Good("a") // the new run ends inside what would have been the wait
	if len(s.calls) != 2 {
		t.Fatalf("calls %v, the end of the new run must resolve at once", s.calls)
	}
}

type failingResolver struct{ calls int }

func (f *failingResolver) HubAlertResolve(context.Context, store.HubAlertKind, string) (int, error) {
	f.calls++
	return 0, errors.New("database down")
}

// Direct reports its failure through failed, so a component with no queue waits too.
func TestDirectFailureWaits(t *testing.T) {
	now := time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC)
	f := &failingResolver{}
	o := hubalert.NewOpen(store.HubAlertNTSLeafWritten, hubalert.Direct(f), func() time.Time { return now })
	o.Good("panel")
	o.Good("panel")
	o.Good("panel")
	if f.calls != 1 {
		t.Fatalf("%d tries inside the wait, want 1", f.calls)
	}
	now = now.Add(hubalert.RetryAfter)
	o.Good("panel")
	if f.calls != 2 {
		t.Fatalf("%d tries after the wait, want 2", f.calls)
	}
}

// TestALateUndoOfAnOldRaiseKeepsTheMarkOfANewerOne: raise 1 fails slowly, the condition ends and begins again, and raise 2 is taken. The
// writer's late note of raise 1 must not erase raise 2's mark, or the next look raises a third time (B7-r2-2).
func TestALateUndoOfAnOldRaiseKeepsTheMarkOfANewerOne(t *testing.T) {
	s := &sink{accept: true}
	o := hubalert.NewOpen(store.HubAlertNodeStreamLost, s.resolve, nil)
	undo1 := o.Raising("a")
	o.Good("a")
	undo2 := o.Raising("a")
	undo1() // the late note of the first insert
	if !o.Raised("a") {
		t.Fatal("the late undo of an old raise cleared the mark of the newer one")
	}
	undo2() // the newer raise failing is still undone
	if o.Raised("a") {
		t.Error("the undo of the latest raise left the key raised")
	}
}

// TestTheUndoOfTheLatestRaiseClearsTheKey: a raise that did not happen goes back to unraised, so the next look raises again.
func TestTheUndoOfTheLatestRaiseClearsTheKey(t *testing.T) {
	o := hubalert.NewOpen(store.HubAlertNodeStreamLost, (&sink{accept: true}).resolve, nil)
	undo := o.Raising("a")
	if !o.Raised("a") {
		t.Fatal("Raising did not mark the key")
	}
	undo()
	if o.Raised("a") {
		t.Error("the key stayed raised after its raise did not happen")
	}
}

// TestAResolutionThatFailsAfterTheUndoOfItsRaiseDoesNotRaiseTheKeyAgain (B7-r3-1): the condition holds (raise queued), ends (resolution
// queued), and the database is down for both writes. The insert fails first and is undone; the resolution then fails. The hub must not
// believe in the alert it never wrote, or a condition that holds again is never raised while the fault lasts. Fails if: failed puts
// open back for a raise the undo has taken away.
func TestAResolutionThatFailsAfterTheUndoOfItsRaiseDoesNotRaiseTheKeyAgain(t *testing.T) {
	now := time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)
	s := &sink{accept: true}
	o := hubalert.NewOpen(store.HubAlertNodeStreamLost, s.resolve, func() time.Time { return now })
	undo := o.Raising("a")
	o.Good("a") // the condition ended: the resolution is queued behind the insert
	resolutionFailed := s.failed
	undo()             // the writer's insert failed
	resolutionFailed() // and so did its resolution
	if o.Raised("a") {
		t.Fatal("a failed resolution put back the mark of a raise that was undone")
	}
	undo2 := o.Raising("a") // the condition holds again: the next look raises
	if !o.Raised("a") {
		t.Fatal("Raising did not mark the key")
	}
	undo2()
	if o.Raised("a") {
		t.Error("the undo of the new raise left the key raised")
	}
}
