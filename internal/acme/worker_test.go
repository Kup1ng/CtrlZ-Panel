package acme

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/certcheck"
)

type fakeLease struct {
	granted  atomic.Int32
	released atomic.Int32
	deny     bool
	lost     chan struct{}
}

func (l *fakeLease) Acquire(context.Context) (func(), <-chan struct{}, bool, error) {
	if l.deny {
		return nil, nil, false, nil
	}
	l.granted.Add(1)
	return func() { l.released.Add(1) }, l.lost, true, nil
}

// Run takes the lease, ticks, and gives the lease back when the context ends.
func TestRunTicksUnderTheLeaseAndReleasesIt(t *testing.T) {
	h := newHarness(t)
	h.store.settings.Enabled = true // with the switch off a pass reads no directory, so there would be nothing to see
	lease := &fakeLease{}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		Run(ctx, h.iss, lease, nil)
		close(done)
	}()
	// The first tick reads the directory of the chosen CA: the account leaves `new`. That is the condition to wait on.
	deadline := time.Now().Add(20 * time.Second)
	for {
		a, _ := h.store.ListAccounts(ctx)
		if a[0].State == AccountTerms {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("Run never ticked")
		}
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	<-done
	if lease.granted.Load() != 1 || lease.released.Load() != 1 {
		t.Fatalf("lease granted %d, released %d", lease.granted.Load(), lease.released.Load())
	}
}

// A worker that does not get the lease does nothing at all.
func TestRunWithoutTheLeaseDoesNothing(t *testing.T) {
	h := newHarness(t)
	h.store.settings.Enabled = true // with the switch off a pass reads no directory, so there would be nothing to see
	lease := &fakeLease{deny: true}
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	Run(ctx, h.iss, lease, nil)
	if a, _ := h.store.ListAccounts(context.Background()); a[0].State != AccountNew {
		t.Fatal("a worker without the lease read a directory")
	}
}

// 5.3 step 1: an order left in presenting or validating by a worker that died is queued again at the next start.
func TestStuckOrdersAreQueuedAgainAtStart(t *testing.T) {
	h := newHarness(t)
	// A closed gate, so the order is not taken again within the same tick and the state shows.
	for _, state := range []OrderState{OrderPresenting, OrderValidating} {
		id := h.queue(certcheck.Wildcard, PurposeIssue, zoneSet)
		h.store.order(id).State = state
		h.iss.startChecked = false
		if err := h.tick(); err != nil {
			t.Fatal(err)
		}
		if got := h.orderState(id).State; got != OrderQueued {
			t.Fatalf("%s order is %s after the start", state, got)
		}
		h.store.order(id).State = OrderFailed
	}
}

func TestNewLegoConnectorNeedsTheACMEClient(t *testing.T) {
	if _, err := NewLegoConnector(nil); err == nil {
		t.Fatal("a connector without the ACME class client")
	}
	if _, err := New(Config{}); err == nil {
		t.Fatal("an issuer without a store")
	}
}

// O6-r1-13: a lost lease stops the pass in flight and Run asks for the lease again, so two workers never order beside each other
// and the order the first one left in flight is reset when it holds the lease again.
func TestRunStopsWhenTheLeaseIsLost(t *testing.T) {
	h := newHarness(t)
	lease := &fakeLease{lost: make(chan struct{})}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() {
		Run(ctx, h.iss, lease, nil)
		close(done)
	}()
	waitFor(t, func() bool { return lease.granted.Load() == 1 })
	close(lease.lost) // the channel stays closed, so every later grant is lost at once
	waitFor(t, func() bool { return lease.released.Load() >= 1 && lease.granted.Load() >= 2 })
	cancel()
	<-done
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("the condition never held")
		}
		time.Sleep(5 * time.Millisecond)
	}
}
