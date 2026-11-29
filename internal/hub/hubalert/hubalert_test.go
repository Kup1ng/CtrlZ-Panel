package hubalert_test

import (
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubalert"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

type sink struct {
	calls  []string
	accept bool
}

func (s *sink) resolve(_ store.HubAlertKind, key string) bool {
	if s.accept {
		s.calls = append(s.calls, key)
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
