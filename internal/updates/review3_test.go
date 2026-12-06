package updates

import (
	"context"
	"log/slog"
	"sync"
	"testing"
	"time"
)

// Tests of the third review round of O3b that need the engine's own fields (package updates); the ones through the public surface are in
// review3_ext_test.go.

// stallDB is a store whose every statement waits until its context ends, as a pool with no free connection does.
type stallDB struct {
	mu    sync.Mutex
	calls int
}

func (d *stallDB) Do(ctx context.Context, _ func(Tx) error) error {
	d.mu.Lock()
	d.calls++
	d.mu.Unlock()
	<-ctx.Done()
	return ctx.Err()
}
func (d *stallDB) Sweep(context.Context, time.Time) error { return nil }

// O3b-r3-2: a renewal that stalls is cut after one beat and counted, and the step ends once the lease could have lapsed, not after four
// renewals that each took the transaction timeout.
func TestAStalledStoreEndsTheStepWhenTheLeaseCouldHaveLapsed(t *testing.T) {
	d := &stallDB{}
	e := &Engine{db: d, log: slog.New(slog.DiscardHandler), holder: "h", beat: 5 * time.Millisecond, leaseLen: 15 * time.Millisecond}
	ctx, stop := e.holdLease(context.Background())
	defer stop()
	select {
	case <-ctx.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("the step went on though the store stalled past the lease")
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.calls >= leaseBeatFails {
		t.Fatalf("%d renewals before the end: the end came from the count, not the time", d.calls)
	}
}

// O3b-r4-3: the time limit counts from the last real renewal, not from the start of the step. A step that begins when the lease is nearly
// spent ends at the first failed beat; counted from its own start it would run on past the lease.
func TestTheTimeLimitCountsFromTheLastRenewalNotFromTheStep(t *testing.T) {
	d := &stallDB{}
	e := &Engine{db: d, log: slog.New(slog.DiscardHandler), holder: "h", beat: 50 * time.Millisecond, leaseLen: 200 * time.Millisecond}
	old := e.clock().Add(-100 * time.Millisecond)
	e.leaseAt.Store(&old) // the last renewal is older than the step
	ctx, stop := e.holdLease(context.Background())
	defer stop()
	select {
	case <-ctx.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("the step went on though the store stalled past the lease")
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.calls != 1 {
		t.Fatalf("%d renewals before the end, want 1: the limit was counted from the start of the step", d.calls)
	}
}
