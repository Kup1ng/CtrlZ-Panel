package password_test

import (
	"context"
	"runtime/debug"
	"runtime/metrics"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/auth/password"
)

// heapHeld is the heap memory the process holds from the system: what live and dead objects take and
// what is free but not yet given back (MemStats HeapSys less HeapReleased, read without stopping the
// world, so it can be sampled while a hash runs).
func heapHeld() (held, objects uint64) {
	s := []metrics.Sample{
		{Name: "/memory/classes/heap/objects:bytes"},
		{Name: "/memory/classes/heap/unused:bytes"},
		{Name: "/memory/classes/heap/free:bytes"},
	}
	metrics.Read(s)
	return s[0].Value.Uint64() + s[1].Value.Uint64() + s[2].Value.Uint64(), s[0].Value.Uint64()
}

// TestOneSlotHoldsOneBlock: the budget of the gate is a statement about memory, not about how many
// hashes compute at once. A run leaves its block behind as garbage, and until a collection takes it
// the next run allocates beside it: two admin logins a minute apart held two 46 MiB blocks and the
// kernel killed the container at its 128 MiB (found by the VM lab; GOMEMLIMIT is soft and does not
// finish a collection before a large allocation is served). So the gate collects the block before it
// gives the slot on, and one slot is one block however many runs went through it.
//
// The parameters are the production ones and the memory limit is the admin container's GOMEMLIMIT.
// The margin is half a block: enough for the test binary's own churn, too little for a second block.
func TestOneSlotHoldsOneBlock(t *testing.T) {
	params := password.DefaultParams()
	block := uint64(params.MemoryKiB) << 10
	h, err := password.NewHasher(params, password.NewGateBudget(1, time.Second, 64))
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	defer debug.SetMemoryLimit(debug.SetMemoryLimit(96 << 20))
	defer debug.SetGCPercent(debug.SetGCPercent(100))
	debug.FreeOSMemory() // the blocks of earlier tests are not this test's
	base, baseObjects := heapHeld()

	var peak atomic.Uint64
	see := func() {
		held, _ := heapHeld()
		for {
			p := peak.Load()
			if held <= p || peak.CompareAndSwap(p, held) {
				return
			}
		}
	}
	stop, stopped := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(stopped)
		tick := time.NewTicker(time.Millisecond)
		defer tick.Stop()
		for {
			select {
			case <-stop:
				return
			case <-tick.C:
				see()
			}
		}
	}()

	// The paths of a login and of a password change: the dummy of an unknown name, a new hash, a right
	// and a wrong password against it.
	var stored = pw("")
	runs := []func() error{
		func() error { _, err := h.Verify(ctx, pw("a password nobody has"), pw("")); return err },
		func() (err error) { stored, err = h.Hash(ctx, pw("a password of some length")); return err },
		func() error { _, err := h.Verify(ctx, pw("a password of some length"), stored); return err },
		func() error { _, err := h.Verify(ctx, pw("another password"), stored); return err },
	}
	for i, run := range runs {
		if err := run(); err != nil {
			t.Fatal(err)
		}
		see()
		// What the run left on the heap when it gave the slot back. A collection that the run's own
		// allocation started cannot take the block (it was allocated during it), so only the gate's
		// own collection makes this true.
		if _, objects := heapHeld(); objects > baseObjects+block/2 {
			t.Errorf("run %d: %d MiB of heap objects after the slot was given back, %d before the runs: the block is still there", i, objects>>20, baseObjects>>20)
		}
	}
	close(stop)
	<-stopped

	if got, limit := peak.Load(), base+block+block/2; got > limit {
		t.Errorf("the runs of one slot held up to %d MiB of heap, want at most %d (%d before them, one block of %d and half a block)",
			got>>20, limit>>20, base>>20, block>>20)
	}
	t.Logf("heap held: %d MiB before, %d MiB at most, block %d MiB", base>>20, peak.Load()>>20, block>>20)
}

// TestAWaiterGetsTheSlotAfterTheBlockIsGone: the collection comes before the release. A waiter that
// got the slot first would allocate its block while the run before is still being collected, which is
// the two blocks of TestOneSlotHoldsOneBlock under load, where logins queue.
func TestAWaiterGetsTheSlotAfterTheBlockIsGone(t *testing.T) {
	params := password.DefaultParams()
	block := uint64(params.MemoryKiB) << 10
	gate := password.NewGateBudget(1, 10*time.Second, 64)
	h, err := password.NewHasher(params, gate)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	debug.FreeOSMemory()
	_, baseObjects := heapHeld()

	hold, err := gate.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	queued := func(n int) {
		for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(time.Millisecond) {
			if _, plain := gate.Waiting(); plain == n {
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("%d requests never queued", n)
			}
		}
	}
	ran := make(chan error, 1)
	go func() {
		_, err := h.Verify(ctx, pw("a password nobody has"), pw(""))
		ran <- err
	}()
	queued(1)
	found := make(chan uint64, 1)
	go func() {
		release, err := gate.Acquire(ctx)
		if err != nil {
			found <- ^uint64(0)
			return
		}
		defer release()
		_, objects := heapHeld()
		found <- objects
	}()
	queued(2)
	hold()

	if objects := <-found; objects > baseObjects+block/2 {
		t.Errorf("the next holder of the slot found %d MiB of heap objects, %d before the run: the block of the run before is still there",
			objects>>20, baseObjects>>20)
	}
	if err := <-ran; err != nil {
		t.Fatal(err)
	}
}

// TestEveryFullRunCollectsOnceAndATinyRunNever: a wrong password and a name nobody has pay the same
// collection as a right one (rule known-unknown-oracle), and the 8 KiB one-time hash pays none, with
// a slot or without: a forced collection is CPU that a stranger would get for the price of a request.
func TestEveryFullRunCollectsOnceAndATinyRunNever(t *testing.T) {
	ctx := context.Background()
	h, err := password.NewHasher(password.DefaultParams(), password.NewGateBudget(1, time.Second, 64))
	if err != nil {
		t.Fatal(err)
	}
	forced := func() uint64 {
		s := []metrics.Sample{{Name: "/gc/cycles/forced:gc-cycles"}}
		metrics.Read(s)
		return s[0].Value.Uint64()
	}
	oneTimePW, err := password.NewOneTime()
	if err != nil {
		t.Fatal(err)
	}
	var stored, oneTime = pw(""), pw("")
	for _, c := range []struct {
		name string
		run  func() error
		want uint64
	}{
		{"a new hash", func() (err error) { stored, err = h.Hash(ctx, pw("a password of some length")); return err }, 1},
		{"a right password", func() error { _, err := h.Verify(ctx, pw("a password of some length"), stored); return err }, 1},
		{"a wrong password", func() error { _, err := h.Verify(ctx, pw("another password"), stored); return err }, 1},
		{"a name nobody has", func() error { _, err := h.Verify(ctx, pw("another password"), pw("")); return err }, 1},
		{"a one-time hash", func() (err error) { oneTime, err = h.HashOneTime(oneTimePW); return err }, 0},
		{"a one-time password without a slot", func() error { _, err := h.VerifyGateFree(ctx, oneTimePW, oneTime); return err }, 0},
		{"a one-time password in a slot", func() error { _, err := h.Verify(ctx, oneTimePW, oneTime); return err }, 0},
	} {
		before := forced()
		if err := c.run(); err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if got := forced() - before; got != c.want {
			t.Errorf("%s: %d forced collections, want %d", c.name, got, c.want)
		}
	}
}
