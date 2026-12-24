//go:build linux

package backup

import (
	"context"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostlock"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/catalog"
	"github.com/Kup1ng/CtrlZ-Panel/internal/testwait"
)

// appendGate stops the first catalog write it is asked for, which in a run with `.on` already there is the append of the first segment: its
// object is in the repository and its line is not. It says when a second writer arrives.
type appendGate struct {
	inner   catalog.Locker
	calls   atomic.Int32
	entered chan struct{}
	release chan struct{}
	second  chan struct{}
}

func (g *appendGate) Lock(ctx context.Context) (func(), error) {
	switch g.calls.Add(1) {
	case 1:
		close(g.entered)
		<-g.release
	case 2:
		close(g.second)
	}
	return g.inner.Lock(ctx)
}

// Two `wal` runs meet on one queued segment: the minute timer and the drain of a restore, or a typed run. The second waits until the first has
// written the segment's line, so there is one line for one object and the repository verifies.
//
// Mutation: WALRun without its own lock (lockWAL). The second run then writes the object again (age output is random) and appends its line, the
// first appends a second one, and verify reports a hash that differs.
func TestTwoWALRunsArchiveASegmentOnce(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	if _, err := r.env.WALRun(ctx); err != nil { // makes `.on`, so that the next run's first catalog write is a segment's line
		t.Fatal(err)
	}
	r.queue(seg3, "segment three")
	gate := &appendGate{inner: r.env.Lock, entered: make(chan struct{}), release: make(chan struct{}), second: make(chan struct{})}
	r.env.Lock = gate
	first, second := make(chan error, 1), make(chan error, 1)
	go func() { _, err := r.env.WALRun(ctx); first <- err }()
	select {
	case <-gate.entered:
	case err := <-first:
		t.Fatalf("the first run ended before it wrote a line: %v", err)
	case <-time.After(20 * time.Second):
		t.Fatal("the first run never reached its line")
	}
	other := *r.env
	go func() { _, err := other.WALRun(ctx); second <- err }()
	var secondDone bool
	var secondErr error
	// Up to two seconds for the second run to do what it can only do without the lock: reach its own line, or end, while the first is still
	// before its line. With the lock neither happens and the wait runs out; the count of the lines below is what judges.
	testwait.Holds(2*time.Second, 10*time.Millisecond, func() bool {
		select {
		case <-gate.second:
			return true
		case secondErr = <-second:
			secondDone = true
			return true
		default:
			return false
		}
	})
	close(gate.release)
	if err := <-first; err != nil {
		t.Fatalf("first run: %v", err)
	}
	if !secondDone {
		select {
		case secondErr = <-second:
		case <-time.After(60 * time.Second):
			t.Fatal("the second run never ended")
		}
	}
	if secondErr != nil {
		t.Fatalf("second run: %v", secondErr)
	}
	n := 0
	for _, l := range r.lineKinds(catalog.KindWAL) {
		if l.Name == seg3+".zst.age" {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("%d lines for one segment", n)
	}
	if v := r.verify(); !v.OK() {
		t.Fatalf("verify: %v", v.Problems)
	}
}

// The minute timer does not stand in line behind a run that is going: it ends at once and says so. A typed run and the drain of a restore wait,
// since they promise that the queue is empty when they return.
//
// Mutation: the timer's run waiting (it would hold its unit active for as long as the other run takes), or every run giving up when the lock is
// held (a restore would go on with segments still queued).
func TestAWALRunThatMeetsTheLockSkipsOrWaits(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	if _, err := r.env.WALRun(ctx); err != nil {
		t.Fatal(err)
	}
	r.queue(seg3, "segment three")
	held, err := hostlock.Acquire(ctx, filepath.Join(r.env.Paths.Ops, walLockName), "test", 0)
	if err != nil {
		t.Fatal(err)
	}
	timer := *r.env
	timer.SkipIfBusy = true
	bounded, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	rep, err := timer.WALRun(bounded)
	if err != nil || !rep.Busy || rep.Archived != 0 {
		t.Fatalf("the timer's run: %+v %v", rep, err)
	}
	if _, err := os.Lstat(filepath.Join(r.env.Paths.WALArchive, seg3)); err != nil {
		t.Fatalf("the queue was touched: %v", err)
	}
	released := make(chan error, 1)
	go func() {
		time.Sleep(500 * time.Millisecond)
		released <- held.Release()
	}()
	rep, err = r.env.WALRun(bounded)
	if rerr := <-released; rerr != nil {
		t.Fatal(rerr)
	}
	if err != nil || rep.Busy || rep.Archived != 1 {
		t.Fatalf("the typed run: %+v %v", rep, err)
	}
}
