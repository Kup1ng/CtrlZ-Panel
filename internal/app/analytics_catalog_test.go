package app

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/testwait"
)

type catalogClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *catalogClock) now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *catalogClock) add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

// settle waits until the background load of the loader has ended, by its condition and not by a time.
func settle(t *testing.T, c *catalogNames) {
	t.Helper()
	testwait.UntilEvery(t, 20*time.Second, time.Millisecond, "the catalog load to end", func() bool { return !c.loader.Loading() })
}

// C12-r1-8: the reader had no Catalog, so a top filter and a log row's reason had no name. The snapshot answers the names the
// reader asks for, renews itself in the transaction of the tenant of the request that finds it stale, and keeps the old names when
// a renewal fails. C12-r2-3 and -5: a renewal is one load whoever asks, and a failed one is not retried by every request.
func TestCatalogNamesAreLoadedForTheReaderAndRenewed(t *testing.T) {
	tenA, tenB := uuid.New(), uuid.New()
	clock := &catalogClock{t: time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)}
	var mu sync.Mutex
	var seen []uuid.UUID
	var fail atomic.Bool
	name := atomic.Value{}
	name.Store("Malware")
	c := newCatalogNamesFrom(func(_ context.Context, tenant uuid.UUID) (map[uint16]string, map[uint32]string, error) {
		mu.Lock()
		seen = append(seen, tenant)
		mu.Unlock()
		if fail.Load() {
			return nil, nil, errors.New("down")
		}
		return map[uint16]string{12: name.Load().(string)}, map[uint32]string{7: "YouTube"}, nil
	}, clock.now, slog.New(slog.DiscardHandler))
	loads := func() int { mu.Lock(); defer mu.Unlock(); return len(seen) }

	if _, ok := c.FilterName(12); ok {
		t.Fatal("a name before the first load")
	}
	c.renew(context.Background(), tenA)
	if n, ok := c.FilterName(12); !ok || n != "Malware" {
		t.Errorf("filter 12: %q %v", n, ok)
	}
	if n, ok := c.ServiceName(7); !ok || n != "YouTube" {
		t.Errorf("service 7: %q %v", n, ok)
	}
	if _, ok := c.FilterName(99); ok {
		t.Error("a name for a wire id the catalog does not have")
	}
	// Fresh: no second load, whoever asks.
	c.renew(context.Background(), tenB)
	if loads() != 1 || seen[0] != tenA {
		t.Errorf("loads %v, want one, for tenant A", seen)
	}
	// Stale and failing: twenty requests of one page start one load, the next ones within the pause start none, and the names stay.
	clock.add(catalogNamesTTL + time.Second)
	fail.Store(true)
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); c.renew(context.Background(), tenB) }()
	}
	wg.Wait()
	settle(t, c)
	if loads() != 2 || seen[1] != tenB {
		t.Errorf("loads %v, want one more, for tenant B", seen)
	}
	c.renew(context.Background(), tenB)
	settle(t, c)
	if loads() != 2 {
		t.Errorf("a failed load was retried inside the pause: %d loads", loads())
	}
	if n, ok := c.FilterName(12); !ok || n != "Malware" {
		t.Errorf("a failed renewal dropped the names: %q %v", n, ok)
	}
	// After the pause the next request loads again and the new name arrives.
	fail.Store(false)
	name.Store("Phishing")
	clock.add(catalogRetryAfter + time.Second)
	c.renew(context.Background(), tenB)
	settle(t, c)
	if n, _ := c.FilterName(12); n != "Phishing" {
		t.Errorf("the renewed name is %q", n)
	}
}

// A cold start with a Postgres that is down answers nothing for a name and does not wait for one beyond catalogColdWait.
func TestCatalogNamesColdFailureHasNoLabel(t *testing.T) {
	clock := &catalogClock{t: time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)}
	c := newCatalogNamesFrom(func(context.Context, uuid.UUID) (map[uint16]string, map[uint32]string, error) {
		return nil, nil, errors.New("down")
	}, clock.now, slog.New(slog.DiscardHandler))
	c.renew(context.Background(), uuid.New())
	if _, ok := c.FilterName(12); ok {
		t.Error("a name from a failed load")
	}
}
