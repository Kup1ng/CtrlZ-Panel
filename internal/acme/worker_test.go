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
}

func (l *fakeLease) Acquire(context.Context) (func(), bool, error) {
	if l.deny {
		return nil, false, nil
	}
	l.granted.Add(1)
	return func() { l.released.Add(1) }, true, nil
}

// Run takes the lease, ticks, and gives the lease back when the context ends.
func TestRunTicksUnderTheLeaseAndReleasesIt(t *testing.T) {
	h := newHarness(t)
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
