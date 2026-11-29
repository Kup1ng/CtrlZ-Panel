package hubalert_test

import (
	"testing"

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
	o := hubalert.NewOpen(store.HubAlertNodeStreamLost, s.resolve)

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
	o := hubalert.NewOpen(store.HubAlertNodeStreamLost, s.resolve)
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
	o := hubalert.NewOpen(store.HubAlertNodeStreamLost, s.resolve)
	o.Bad("a")
	o.Bad("b")
	o.Good("a")
	if k := o.Keys(); len(k) != 1 || k[0] != "b" {
		t.Fatalf("keys %v, want b", k)
	}
}

func TestNilResolveFollowsNothing(t *testing.T) {
	o := hubalert.NewOpen(store.HubAlertNodeStreamLost, nil)
	o.Bad("a")
	o.Good("a")
}

// A request the queue took and the writer then failed to deliver is asked again at the next look, as a refused one is.
func TestAFailedRequestIsAskedAgain(t *testing.T) {
	s := &sink{accept: true}
	o := hubalert.NewOpen(store.HubAlertNodeStreamLost, s.resolve)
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
	o := hubalert.NewOpen(store.HubAlertNodeStreamLost, (&sink{accept: true}).resolve)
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
