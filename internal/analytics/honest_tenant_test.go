package analytics

// P5 11.2 A8, the honest tenant: three tenants hold the reader with statements that take the whole ten seconds, each with its line full, and
// a fourth tenant's page is still answered. No ClickHouse is needed: what decides is who gets a freed turn (internal/admission), and the
// reader's `begin` is the one way from a turn to a statement, so a connection that holds each statement until the test lets it end is all
// the server there is.
//
// The ten seconds are not slept. A busy tenant's statement ends when the test releases it, and that it ends within ten real seconds is
// read off the statement's own deadline, which must lie inside the time a request waits for a turn. Mutations (mutants.yaml): a freed turn
// goes to the request that asked first; the reader gives a statement 30 seconds.

import (
	"context"
	"sync"
	"testing"
	"time"

	chdriver "github.com/ClickHouse/clickhouse-go/v2/lib/driver"
	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/admission"
	"github.com/Kup1ng/CtrlZ-Panel/internal/testwait"
)

// busyAsker marks the context of a tenant whose statements take long; a statement with no mark is answered at once.
type busyAsker struct{}

// holdingConn is the server: it keeps each busy statement until it is released or its context ends.
type holdingConn struct {
	mu      sync.Mutex
	running []chan struct{}
	// longest is the most time any statement was given; unbounded counts those given no end.
	longest   time.Duration
	unbounded int
}

func (c *holdingConn) Query(ctx context.Context, _ string, _ ...any) (chdriver.Rows, error) {
	c.mu.Lock()
	if end, ok := ctx.Deadline(); !ok {
		c.unbounded++
	} else if left := time.Until(end); left > c.longest {
		c.longest = left
	}
	if ctx.Value(busyAsker{}) == nil {
		c.mu.Unlock()
		return &fakeRows{}, nil
	}
	release := make(chan struct{})
	c.running = append(c.running, release)
	c.mu.Unlock()
	select {
	case <-release:
		return &fakeRows{}, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// take returns the statements running now and forgets them.
func (c *holdingConn) take() []chan struct{} {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := c.running
	c.running = nil
	return out
}

func (c *holdingConn) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.running)
}

// steppedClock is the time the admission point charges the tenants' budgets by. It moves only when the test says so.
type steppedClock struct {
	mu sync.Mutex
	at time.Time
}

func (c *steppedClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.at
}

func (c *steppedClock) step(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.at = c.at.Add(d)
}

func TestAnHonestTenantIsAnsweredWhileThreeTenantsHoldEveryTurn(t *testing.T) {
	// The process's turns of the three profiles (6.2); every other number is the one the code ships with.
	for _, profile := range []struct {
		name  string
		turns int
	}{{"standard", admission.AnalyticsProcessTurns}, {"small", admission.AnalyticsProcessTurnsSmall}, {"mini", 4}} {
		t.Run(profile.name, func(t *testing.T) { honestAmongThree(t, profile.turns) })
	}
}

func honestAmongThree(t *testing.T, turns int) {
	const (
		statementLimit = 10 * time.Second // 6.3
		pageRequests   = 20               // the widgets of one page (8.1)
	)
	clock := &steppedClock{at: time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)}
	adm := admission.NewAnalytics(admission.AnalyticsConfig{ProcessTurns: turns, Now: clock.now})
	conn := &holdingConn{}
	reader, err := New(Config{Conn: conn, Dir: &fakeDir{}, Adm: adm, Now: clock.now})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	defer func() {
		cancel()
		done := make(chan struct{})
		go func() { defer close(done); wg.Wait() }()
		testwait.Receive(t, done, 30*time.Second, "every request to end")
	}()

	// Each of three tenants asks again as soon as it is answered, from as many sessions as it has turns and places in its line.
	busy := context.WithValue(ctx, busyAsker{}, true)
	for range 3 {
		tenant := uuid.New()
		scope := reader.Open(ctx, tenant, Access{Now: clock.now()})
		for range admission.AnalyticsTenantTurns + admission.AnalyticsLine {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for ctx.Err() == nil {
					if _, err := scope.TailHead(busy); err != nil {
						return // no place in its own line, or the test is over
					}
				}
			}()
		}
		testwait.Until(t, 30*time.Second, "a busy tenant's line to fill", func() bool { return adm.Waiting(tenant.String()) == admission.AnalyticsLine })
	}
	testwait.Until(t, 30*time.Second, "every turn of the process to be at work", func() bool { return conn.count() == turns })

	honest := uuid.New()
	page := reader.Open(ctx, honest, Access{Now: clock.now()})
	answers := make(chan error, pageRequests)
	for range pageRequests {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := page.TailHead(ctx)
			answers <- err
		}()
	}
	testwait.Until(t, 30*time.Second, "the page to stand in the honest tenant's line", func() bool { return adm.Waiting(honest.String()) == pageRequests })

	// Ten seconds pass: every statement that was running ends, and no other one does. The whole page must be answered from the turns
	// that frees, though nearly a hundred requests were in line before it.
	clock.step(statementLimit)
	for _, release := range conn.take() {
		close(release)
	}
	for i := range pageRequests {
		// Longer than the admission wait, so a request that is never served comes back with its own refusal (the page's 503).
		if err := testwait.Receive(t, answers, admission.AnalyticsWait+10*time.Second, "an answer of the honest tenant's page"); err != nil {
			t.Fatalf("request %d of the honest tenant's page: %v", i+1, err)
		}
	}

	conn.mu.Lock()
	defer conn.mu.Unlock()
	// A statement that may outlast the wait would leave the honest tenant with nothing but that refusal.
	if conn.unbounded != 0 || conn.longest > statementLimit || statementLimit >= admission.AnalyticsWait {
		t.Fatalf("statements were given up to %s (%d with no end); a turn must end within %s, inside the %s a request waits",
			conn.longest, conn.unbounded, statementLimit, admission.AnalyticsWait)
	}
}
