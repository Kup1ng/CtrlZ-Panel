package password

import (
	"context"
	"errors"
	"testing"
	"time"
)

// The gate's own refusals, below the checks of the Hasher: derive is the last line
// of the rule, so it is tested with the Hasher out of the way (rule
// argon2-memory-budget).
func TestGateDeriveRefusesWhatDoesNotFit(t *testing.T) {
	ctx := context.Background()
	g := NewGateBudget(2, 20*time.Millisecond, 128) // 64 MiB a slot
	in, salt := []byte("password"), make([]byte, saltLen)

	if _, err := g.derive(ctx, in, salt, Params{MemoryKiB: 65537, Time: 1, Threads: 1}, hashLen, inSlot); !errors.Is(err, ErrOverBudget) {
		t.Errorf("one KiB over a slot: %v", err)
	}
	if g.Computed() != 0 {
		t.Errorf("a refused run was counted: %d", g.Computed())
	}
	if _, err := g.derive(ctx, in, salt, Params{MemoryKiB: 64, Time: 1, Threads: 1}, hashLen, inSlot); err != nil {
		t.Errorf("a small run: %v", err)
	}

	// tinyFree is a request, not a right: only a run of tinyMemKiB or less skips
	// the slot, however the caller asked.
	r1, _ := g.Acquire(ctx)
	r2, _ := g.Acquire(ctx)
	defer r1()
	defer r2()
	if _, err := g.derive(ctx, in, salt, Params{MemoryKiB: 64, Time: 1, Threads: 1}, hashLen, tinyFree); !errors.Is(err, ErrBusy) {
		t.Errorf("a 64 KiB run that asked for no slot, gate full: %v, want ErrBusy", err)
	}
	if _, err := g.derive(ctx, in, salt, oneTimeParams(), hashLen, tinyFree); err != nil {
		t.Errorf("the one-time run that asked for no slot, gate full: %v", err)
	}
	if _, err := g.derive(ctx, in, salt, oneTimeParams(), hashLen, inSlot); !errors.Is(err, ErrBusy) {
		t.Errorf("the one-time run that did not ask, gate full: %v, want ErrBusy", err)
	}
}

// TestTheBlockIsCollectedWhileTheSlotIsHeld: the order of the two deferred calls of derive, without a
// race. The collection is replaced by a function that looks at the gate: with one slot and nobody
// waiting, a slot that has been given on is back in the pool, so none free means it is still held. A
// waiter cannot say this reliably, because a collection in the wrong order runs beside it (rule
// argon2-memory-budget). A run that panics collects too, and a tiny run never does.
func TestTheBlockIsCollectedWhileTheSlotIsHeld(t *testing.T) {
	ctx := context.Background()
	g := NewGateBudget(1, time.Second, 64)
	free := func() int {
		g.mu.Lock()
		defer g.mu.Unlock()
		return g.free
	}
	calls := 0
	g.collect = func() {
		calls++
		if n := free(); n != 0 {
			t.Errorf("collected with %d slot free: the slot was given on before the block was taken", n)
		}
	}
	in, salt := []byte("password"), make([]byte, saltLen)
	// Above tinyMemKiB and no larger than that needs: the block is not measured here.
	full := Params{MemoryKiB: 64, Time: 1, Threads: 1}
	// argon2 panics on zero iterations, after derive has taken the slot and deferred both calls.
	panicking := full
	panicking.Time = 0

	for _, c := range []struct {
		name   string
		params Params
		mode   slotMode
		panics bool
		want   int
	}{
		{"a full run", full, inSlot, false, 1},
		{"a full run that asked for no slot", full, tinyFree, false, 1},
		{"a run that panics", panicking, inSlot, true, 1},
		{"a tiny run in a slot", oneTimeParams(), inSlot, false, 0},
		{"a tiny run without a slot", oneTimeParams(), tinyFree, false, 0},
	} {
		calls = 0
		panicked := func() (panicked bool) {
			defer func() { panicked = recover() != nil }()
			if _, err := g.derive(ctx, in, salt, c.params, hashLen, c.mode); err != nil {
				t.Errorf("%s: %v", c.name, err)
			}
			return false
		}()
		if panicked != c.panics {
			t.Errorf("%s: panicked %v, want %v", c.name, panicked, c.panics)
		}
		if calls != c.want {
			t.Errorf("%s: collected %d times, want %d", c.name, calls, c.want)
		}
		if n := free(); n != 1 {
			t.Fatalf("%s: %d slots free afterwards, want 1", c.name, n)
		}
	}
}

func TestCeilingIsTheBudgetPerSlot(t *testing.T) {
	for _, c := range []struct {
		slots     int
		budgetMiB uint64
		want      uint32
	}{
		{1, 64, 65536},
		{2, 128, 65536},
		{4, 192, 49152},
		{1, 1 << 20, maxStoredMemKiB}, // never above the absolute bound on a stored hash
	} {
		if got := NewGateBudget(c.slots, 0, c.budgetMiB).CeilingKiB(); got != c.want {
			t.Errorf("%d slots in %d MiB: ceiling %d KiB, want %d", c.slots, c.budgetMiB, got, c.want)
		}
	}
}
