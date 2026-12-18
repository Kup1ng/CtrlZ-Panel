package hubctl_test

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubctl"
)

// restartGate is the Restart of Config with an answer a test sets.
type restartGate struct {
	wanted atomic.Bool
	failed atomic.Bool
}

func (g *restartGate) LogRestartWanted(context.Context) (bool, error) {
	if g.failed.Load() {
		return false, errors.New("database down")
	}
	return g.wanted.Load(), nil
}

// TestNoStreamIsTakenWhileTheLogRestarts: with the flag of 9.8 set the hub answers UNAVAILABLE and keeps nothing of the stream; a flag that cannot be read
// refuses it too; with the flag clear the same node gets its ServerTime. A gate removed from Control, or one that opens on a failed read, fails here.
func TestNoStreamIsTakenWhileTheLogRestarts(t *testing.T) {
	g := &restartGate{}
	g.wanted.Store(true)
	w := newWorld(t, free{}, func(c *hubctl.Config) { c.Restart = g })
	n := newNode(t)
	w.active(n)
	if err := w.srv.Control(n); status.Code(err) != codes.Unavailable {
		t.Fatalf("while the restart is wanted: %v, want Unavailable", err)
	}
	if w.srv.Streams() != 0 {
		t.Fatal("a refused stream was registered")
	}
	g.wanted.Store(false)
	g.failed.Store(true)
	if err := w.srv.Control(n); status.Code(err) != codes.Unavailable {
		t.Fatalf("with a flag that cannot be read: %v, want Unavailable", err)
	}
	g.failed.Store(false)
	done := w.open(n)
	n.in <- heartbeat(0)
	if m := next(t, n); m.GetServerTime() == nil {
		t.Fatalf("an accepted stream starts with ServerTime, got %T", m.Body)
	}
	n.cancel()
	<-done
}
