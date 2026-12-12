package updates_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/updates"
)

type countStepper struct {
	n   int
	err error
}

func (s *countStepper) Step(context.Context) error { s.n++; return s.err }

// A Stepper runs once in each pass the engine holds the lease for, and one that fails does not stop the pass or the steppers after it: the catalogue's
// requests are answered in a pass of their own and must not be held back by another class's failure.
func TestSteppersRunEachPassAndOneFailureDoesNotStopTheRest(t *testing.T) {
	bad := &countStepper{err: errors.New("boom")}
	good := &countStepper{}
	k := newKit(t, func(c *updates.Config) { c.Steppers = []updates.Stepper{bad, good} })
	for i := 0; i < 2; i++ {
		if err := k.eng.Tick(context.Background()); err == nil || !strings.Contains(err.Error(), "boom") {
			t.Fatalf("tick %d: %v, want the stepper's error to be joined in", i, err)
		}
	}
	if bad.n != 2 || good.n != 2 {
		t.Fatalf("steppers ran %d and %d times in two passes, want 2 and 2", bad.n, good.n)
	}
}

// With no engine lease no stepper runs: two workers must never both answer the same request.
func TestSteppersNeedTheLease(t *testing.T) {
	s := &countStepper{}
	k := newKit(t, func(c *updates.Config) { c.Steppers = []updates.Stepper{s} })
	k.db.stealLease = true
	k.tick()
	if s.n != 0 {
		t.Fatalf("a stepper ran without the lease")
	}
}
