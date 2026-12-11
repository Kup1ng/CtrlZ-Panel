package updates

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"testing"
	"time"
)

// leaseScript is a database whose lease statement answers from a script, one entry a call: nil renews, errLeaseGone says another holder
// has it, any other error is a store that failed.
type leaseScript struct {
	mu    sync.Mutex
	steps []error
	calls int
}

var errLeaseGone = errors.New("script: another holder")

type scriptTx struct {
	Tx
	d *leaseScript
}

func (t scriptTx) LeaseTake(string, string, int) (bool, error) {
	t.d.mu.Lock()
	defer t.d.mu.Unlock()
	i := t.d.calls
	t.d.calls++
	if i >= len(t.d.steps) {
		return true, nil
	}
	switch err := t.d.steps[i]; {
	case err == nil:
		return true, nil
	case errors.Is(err, errLeaseGone):
		return false, nil
	default:
		return false, err
	}
}

func (d *leaseScript) Do(_ context.Context, fn func(Tx) error) error { return fn(scriptTx{d: d}) }
func (d *leaseScript) Sweep(context.Context, time.Time) error        { return nil }

func holdWith(t *testing.T, steps ...error) (context.Context, func(), *leaseScript) {
	t.Helper()
	d := &leaseScript{steps: steps}
	e := &Engine{db: d, log: slog.New(slog.DiscardHandler), holder: "h", beat: 5 * time.Millisecond}
	ctx, stop := e.holdLease(context.Background())
	return ctx, stop, d
}

func waitCalls(d *leaseScript, n int) {
	for i := 0; i < 400; i++ {
		d.mu.Lock()
		c := d.calls
		d.mu.Unlock()
		if c >= n {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// O3b-r2-2, r2-6: a store that fails a few beats is not a lost lease; the step goes on and the beat recovers.
func TestABlinkingStoreDoesNotEndTheStep(t *testing.T) {
	boom := errors.New("pool timeout")
	ctx, stop, d := holdWith(t, boom, boom, boom, nil, boom, boom)
	defer stop()
	waitCalls(d, 7)
	if ctx.Err() != nil {
		t.Fatal("the step was ended by renewals that failed fewer than four in a row")
	}
}

// A lease another holder took ends the step at once, and a store that stays down for leaseBeatFails beats ends it too.
func TestALostLeaseEndsTheStep(t *testing.T) {
	ctx, stop, _ := holdWith(t, nil, errLeaseGone)
	defer stop()
	select {
	case <-ctx.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("the step went on after another holder took the lease")
	}
}

func TestAStoreThatStaysDownEndsTheStepAfterFourBeats(t *testing.T) {
	boom := errors.New("pool timeout")
	ctx, stop, d := holdWith(t, boom, boom, boom, boom)
	defer stop()
	select {
	case <-ctx.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("the step went on though the lease could have lapsed")
	}
	if d.calls != leaseBeatFails {
		t.Fatalf("%d renewals before the end, want %d", d.calls, leaseBeatFails)
	}
}
