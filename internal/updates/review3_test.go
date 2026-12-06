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
