package admission_test

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/admission"
)

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *fakeClock) add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

func newClock() *fakeClock { return &fakeClock{t: time.Unix(1_800_000_000, 0)} }

// A tenant holds at most its own turns whatever the number of requests, and the rest wait in its own line.
func TestAnalyticsTenantTurnsAreBounded(t *testing.T) {
	a := admission.NewAnalytics(admission.AnalyticsConfig{TenantTurns: 2, ProcessTurns: 8, Wait: 50 * time.Millisecond})
	var rel []func()
	for i := 0; i < 2; i++ {
		r, err := a.Turn(context.Background(), "t1")
		if err != nil {
			t.Fatal(err)
		}
		rel = append(rel, r)
	}
	if _, err := a.Turn(context.Background(), "t1"); !errors.Is(err, admission.ErrAnalyticsBusy) {
		t.Fatalf("the third turn of one tenant: %v, want ErrAnalyticsBusy after its wait", err)
	}
	// Another tenant is not held back by the first.
	r, err := a.Turn(context.Background(), "t2")
	if err != nil {
		t.Fatalf("another tenant: %v", err)
	}
	r()
	for _, r := range rel {
		r()
		r() // safe twice
	}
	if p, of := a.Held("t1"); p != 0 || of != 0 {
		t.Fatalf("held after release: %d %d", p, of)
	}
}

// A freed process turn goes to the waiting tenant that holds the fewest, not to the one that asked first.
func TestAnalyticsFreedTurnGoesToTheTenantThatHoldsNone(t *testing.T) {
	a := admission.NewAnalytics(admission.AnalyticsConfig{TenantTurns: 4, ProcessTurns: 3, Wait: 5 * time.Second})
	var hogs []func()
	for i := 0; i < 3; i++ {
		r, err := a.Turn(context.Background(), "hog")
		if err != nil {
			t.Fatal(err)
		}
		hogs = append(hogs, r)
	}
	order := make(chan string, 2)
	start := func(tenant string) {
		go func() {
			r, err := a.Turn(context.Background(), tenant)
			if err != nil {
				order <- "err:" + err.Error()
				return
			}
			order <- tenant
			_ = r
		}()
	}
	start("hog")                      // asks first
	time.Sleep(20 * time.Millisecond) // the hog request is in its line
	start("honest")
	time.Sleep(20 * time.Millisecond)
	hogs[0]()
	select {
	case got := <-order:
		if got != "honest" {
			t.Fatalf("the freed turn went to %q, want the tenant that holds none", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("no turn was handed out")
	}
}

// queued is a crude probe: the hog's second request is in line once a request beyond its three turns is refused at once
// by a full line of length 0 is not possible, so the test only gives the goroutine time to enqueue.
func queued(_ *admission.Analytics, _ string) bool { time.Sleep(20 * time.Millisecond); return true }

func waitFor(t *testing.T, f func() bool) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for !f() {
		if time.Now().After(deadline) {
			t.Fatal("condition not reached")
		}
	}
}

// The wall time of the turns is the budget, and it slides out of the window.
func TestAnalyticsBudgetIsWallTime(t *testing.T) {
	clk := newClock()
	a := admission.NewAnalytics(admission.AnalyticsConfig{Budget: 10 * time.Second, Window: time.Minute, Now: clk.now})
	r, err := a.Turn(context.Background(), "t1")
	if err != nil {
		t.Fatal(err)
	}
	clk.add(11 * time.Second)
	r() // ended in a timeout or a cancel: the caller defers the release
	if _, err := a.Turn(context.Background(), "t1"); !errors.Is(err, admission.ErrAnalyticsBudget) {
		t.Fatalf("after 11 s of a 10 s budget: %v, want ErrAnalyticsBudget", err)
	}
	if _, err := a.Turn(context.Background(), "t2"); err != nil {
		t.Fatalf("another tenant's budget is its own: %v", err)
	}
	clk.add(61 * time.Second)
	r2, err := a.Turn(context.Background(), "t1")
	if err != nil {
		t.Fatalf("after the window: %v", err)
	}
	r2()
}

func TestAnalyticsStreamPlaces(t *testing.T) {
	a := admission.NewAnalytics(admission.AnalyticsConfig{ProcessStreams: 3})
	r1, err := a.Stream("t1", 2)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.Stream("t1", 2); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Stream("t1", 2); !errors.Is(err, admission.ErrStreams) {
		t.Fatalf("third stream of a tenant with 2: %v", err)
	}
	if _, err := a.Stream("t2", 2); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Stream("t3", 2); !errors.Is(err, admission.ErrStreams) {
		t.Fatalf("fourth stream of the process with 3: %v", err)
	}
	r1()
	if _, err := a.Stream("t3", 2); err != nil {
		t.Fatalf("after a release: %v", err)
	}
}

func TestAnalyticsPostgresSlots(t *testing.T) {
	a := admission.NewAnalytics(admission.AnalyticsConfig{ProcessPG: 1})
	r, err := a.Postgres(context.Background(), "t1")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	if _, err := a.Postgres(ctx, "t1"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("second slot of a tenant: %v", err)
	}
	got := make(chan error, 1)
	go func() {
		r2, err := a.Postgres(context.Background(), "t2")
		if err == nil {
			r2()
		}
		got <- err
	}()
	time.Sleep(20 * time.Millisecond)
	r()
	select {
	case err := <-got:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the waiting tenant was not given the slot")
	}
}
