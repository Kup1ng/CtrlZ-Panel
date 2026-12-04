package app

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
)

// C12-r1-8: the reader had no Catalog, so a top filter and a log row's reason had no name. The snapshot answers the names the
// reader asks for, renews itself in the transaction of the tenant of the request that finds it stale, and keeps the old names when
// a renewal fails.
func TestCatalogNamesAreLoadedForTheReaderAndRenewed(t *testing.T) {
	tenA, tenB := uuid.New(), uuid.New()
	clock := time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)
	var seen []uuid.UUID
	var fail bool
	name := "Malware"
	c := &catalogNames{now: func() time.Time { return clock }}
	c.load = func(_ context.Context, tenant uuid.UUID) (map[uint16]string, map[uint32]string, error) {
		seen = append(seen, tenant)
		if fail {
			return nil, nil, errors.New("down")
		}
		return map[uint16]string{12: name}, map[uint32]string{7: "YouTube"}, nil
	}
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
	if len(seen) != 1 || seen[0] != tenA {
		t.Errorf("loads %v, want one, for tenant A", seen)
	}
	// Stale: the next request's tenant loads, and a failed load keeps what was there.
	clock = clock.Add(catalogNamesTTL + time.Second)
	fail = true
	c.renew(context.Background(), tenB)
	if len(seen) != 2 || seen[1] != tenB {
		t.Errorf("loads %v, want a second one, for tenant B", seen)
	}
	if n, ok := c.FilterName(12); !ok || n != "Malware" {
		t.Errorf("a failed renewal dropped the names: %q %v", n, ok)
	}
	fail, name = false, "Phishing"
	c.renew(context.Background(), tenB)
	if n, _ := c.FilterName(12); n != "Phishing" {
		t.Errorf("the renewed name is %q", n)
	}
}
