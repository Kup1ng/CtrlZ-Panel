package hostops

import (
	"context"
	"errors"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostlock"
)

// backByHand is `adopt back` typed by hand, with a host lock that nobody holds. asked counts how often it was taken and not given back.
func (h *windowRig) backByHand(asked *int) (string, error) {
	return AdoptBackByHand(context.Background(), h.wenv, func(context.Context) (func(), error) {
		if asked != nil {
			*asked++
			return func() { *asked-- }, nil
		}
		return func() {}, nil
	})
}

// startCancelled holds that after `back` nothing converts the panel: the job that systemd still starts finds nothing to do and changes
// nothing.
func (h *windowRig) startCancelled(what string, before map[string]string, said string, err error) {
	h.t.Helper()
	if err != nil || !strings.Contains(said, "cancelled") {
		h.t.Errorf("%s: %q, %v", what, said, err)
	}
	if _, err := os.Stat(filepath.Join(h.penv.Guard.Work, adoptRequestName)); !errors.Is(err, fs.ErrNotExist) {
		h.t.Errorf("%s: the request of `start` is still there: %v", what, err)
	}
	if h.guard.job != "" {
		h.t.Errorf("%s: the job is %q", what, h.guard.job)
	}
	if err, _ := h.job(0); err == nil {
		h.t.Errorf("%s: a job that was cancelled ran", what)
	}
	if h.wenv.store().Load().Exists || !h.oldContainers || !h.oldWrites || !h.oldTable || h.guard.table != "" ||
		!maps.Equal(before, h.hostFiles()) {
		h.t.Errorf("%s: the panel was changed after `back`", what)
	}
}

// `back` typed right after `start`, before the job has opened its run, ends the start: whether the job is only queued, waits to read
// its request, or has read it and is at its checks. Mutations: answering `nothing to go back from` from the decision table alone;
// looking only for the request, or only at the unit; leaving the job running; leaving the request for it.
func TestAdoptBackBeforeTheRunIsOpen(t *testing.T) {
	for _, c := range []struct {
		name string
		to   func(h *windowRig)
	}{
		{"the job has not read its request", func(*windowRig) {}},
		{"the job is only queued", func(h *windowRig) { h.guard.job = "" }},
		{"the job is at its checks", func(h *windowRig) {
			if _, killed := h.job(1); !killed || h.guard.job != "activating" {
				h.t.Fatalf("the job did not stop at its first call: %q", h.guard.job)
			}
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := newWindowRig(t)
			before := h.hostFiles()
			h.start()
			c.to(h)
			said, err := h.backByHand(nil)
			h.startCancelled(c.name, before, said, err)
		})
	}
}

// With no request and no job the lock is asked: `start` holds it over all its checks, and only then leaves a request. Mutations:
// saying `nothing to go back from` while a `start` is at its checks; not looking again under the lock at what a `start` that just
// ended has left; keeping the lock.
func TestAdoptBackAsksTheHostLock(t *testing.T) {
	t.Run("start is at its checks", func(t *testing.T) {
		h := newWindowRig(t)
		held := &hostlock.HeldError{Holder: "ctrlz-host adopt start"}
		said, err := AdoptBackByHand(context.Background(), h.wenv, func(context.Context) (func(), error) { return nil, held })
		if !errors.Is(err, error(held)) || said != "" {
			t.Errorf("%q, %v", said, err)
		}
	})
	t.Run("start ended just before the lock", func(t *testing.T) {
		h := newWindowRig(t)
		before := h.hostFiles()
		released := false
		said, err := AdoptBackByHand(context.Background(), h.wenv, func(context.Context) (func(), error) {
			h.start()
			return func() { released = true }, nil
		})
		if !released {
			t.Error("the lock was kept")
		}
		h.startCancelled("start ended just before the lock", before, said, err)
	})
	t.Run("nothing is on its way", func(t *testing.T) {
		h := newWindowRig(t)
		asked := 0
		said, err := h.backByHand(&asked)
		if err != nil || !strings.HasPrefix(said, "nothing to go back from") || asked != 0 || h.guard.back != "" {
			t.Errorf("%q, %v, lock kept %d, back %q", said, err, asked, h.guard.back)
		}
	})
}

// A job that cannot be ended is an error, and one that opened its run while it was being ended is followed by the way back.
// Mutations: reporting the start as cancelled over a job that still runs; not reading the decision table again after the stop.
func TestAdoptBackStopsTheJob(t *testing.T) {
	t.Run("the job does not end", func(t *testing.T) {
		h := newWindowRig(t)
		h.start()
		h.guard.immortal = true
		if said, err := h.backByHand(nil); err == nil {
			t.Errorf("%q over a job that runs", said)
		}
	})
	t.Run("the run opened meanwhile", func(t *testing.T) {
		h := newWindowRig(t)
		h.start()
		h.wenv.guardCut = func(step string) error {
			if step == "kill the run" {
				return h.wenv.store().Begin(context.Background(), newAdoptRun("late"), false)
			}
			return nil
		}
		said, err := h.backByHand(nil)
		if err != nil || !strings.Contains(said, AdoptBackUnit+" is started") || h.guard.back == "" {
			t.Errorf("%q, %v, back %q", said, err, h.guard.back)
		}
	})
}
