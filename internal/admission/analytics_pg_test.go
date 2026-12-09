package admission_test

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/admission"
)

// A tenant that holds no Postgres slot takes a free one at once, whoever else is queued: the queue of another tenant that
// waits behind its own slot is no reason to refuse it (B3-r2-2).
func TestAnalyticsPostgresFreeSlotIgnoresOtherTenantsQueue(t *testing.T) {
	a := admission.NewAnalytics(admission.AnalyticsConfig{ProcessPG: 2, Wait: 5 * time.Second})
	rel, err := a.Postgres(context.Background(), "a")
	if err != nil {
		t.Fatal(err)
	}
	defer rel()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _, _ = a.Postgres(ctx, "a") }() // a's second read queues behind its own slot
	waitFor(t, func() bool { return a.PostgresWaiting() == 1 })

	got := make(chan error, 1)
	go func() {
		r, err := a.Postgres(context.Background(), "b")
		if err == nil {
			r()
		}
		got <- err
	}()
	select {
	case err := <-got:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("a tenant with no slot waited behind another tenant's queue while a slot was free")
	}
}

// One tenant's backlog is bounded: past its line the request is refused at once, and the other tenants' queue places are
// untouched.
func TestAnalyticsPostgresTenantLineIsBounded(t *testing.T) {
	a := admission.NewAnalytics(admission.AnalyticsConfig{ProcessPG: 2, Line: 3, Wait: 5 * time.Second})
	rel, err := a.Postgres(context.Background(), "a")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	for i := 0; i < 3; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); _, _ = a.Postgres(ctx, "a") }()
	}
	waitFor(t, func() bool { return a.PostgresWaiting() == 3 })
	start := time.Now()
	if _, err := a.Postgres(context.Background(), "a"); !errors.Is(err, admission.ErrAnalyticsBusy) {
		t.Fatalf("a fourth waiter of one tenant: %v, want ErrAnalyticsBusy", err)
	}
	if time.Since(start) > time.Second {
		t.Error("the refusal waited")
	}
	// A tenant that already holds the other slot may still queue: its own line is empty.
	rb, err := a.Postgres(context.Background(), "b")
	if err != nil {
		t.Fatal(err)
	}
	rb()
	cancel()
	wg.Wait()
	rel()
	if n := a.PostgresWaiting(); n != 0 {
		t.Errorf("%d waiters left", n)
	}
}

// The queue of the whole process is bounded, so the walk a release makes under the lock is short.
func TestAnalyticsPostgresProcessLineIsBounded(t *testing.T) {
	a := admission.NewAnalytics(admission.AnalyticsConfig{ProcessPG: 1, Wait: 10 * time.Second})
	rel, err := a.Postgres(context.Background(), "holder")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	for i := 0; i < admission.AnalyticsPGLine; i++ {
		wg.Add(1)
		go func(i int) { defer wg.Done(); _, _ = a.Postgres(ctx, fmt.Sprintf("t%d", i)) }(i)
	}
	waitFor(t, func() bool { return a.PostgresWaiting() == admission.AnalyticsPGLine })
	if _, err := a.Postgres(context.Background(), "late"); !errors.Is(err, admission.ErrAnalyticsBusy) {
		t.Fatalf("a request past the process line: %v, want ErrAnalyticsBusy", err)
	}
	cancel()
	wg.Wait()
	rel()
	if a.PostgresWaiting() != 0 || a.Tenants() != 0 {
		t.Errorf("waiting %d, tenants %d after everything ended", a.PostgresWaiting(), a.Tenants())
	}
}

// A wait for a slot ends at Wait with ErrAnalyticsBusy even when the caller's context has no deadline, as a turn's wait does.
func TestAnalyticsPostgresWaitEnds(t *testing.T) {
	a := admission.NewAnalytics(admission.AnalyticsConfig{ProcessPG: 1, Wait: 40 * time.Millisecond})
	rel, err := a.Postgres(context.Background(), "a")
	if err != nil {
		t.Fatal(err)
	}
	defer rel()
	start := time.Now()
	if _, err := a.Postgres(context.Background(), "b"); !errors.Is(err, admission.ErrAnalyticsBusy) {
		t.Fatalf("a wait past Wait: %v, want ErrAnalyticsBusy", err)
	}
	if d := time.Since(start); d < 30*time.Millisecond || d > 3*time.Second {
		t.Errorf("the wait lasted %v", d)
	}
	if a.PostgresWaiting() != 0 {
		t.Error("the timed-out waiter stayed in the queue")
	}
}
