package growth_test

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/store/catalogtest"
	"github.com/Kup1ng/CtrlZ-Panel/internal/testpg"
)

var cluster *testpg.Cluster

func TestMain(m *testing.M) {
	os.Exit(testpg.RunMain(m, func(c *testpg.Cluster) { cluster = c }))
}

// newDB is a migrated database of the shared cluster and a context that ends with the test or after limit.
func newDB(t *testing.T, limit time.Duration) (context.Context, *testpg.DB) {
	t.Helper()
	c := testpg.Need(t, cluster)
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	t.Cleanup(cancel)
	return ctx, c.NewDB(ctx, t)
}

// seeded is a migrated database with the two tenants of the catalog harness: exactly one row of A and one of B in
// every tenant table, which is what lets a count of one mean "the other tenant's row was hidden".
type seeded struct {
	ctx  context.Context
	db   *testpg.DB
	A, B catalogtest.SeedIDs
}

// newBare is the database with the two tenants chosen and nothing written yet; seed writes them.
func newBare(t *testing.T, limit time.Duration) *seeded {
	t.Helper()
	ctx, db := newDB(t, limit)
	return &seeded{ctx: ctx, db: db, A: catalogtest.NewSeedIDs(1), B: catalogtest.NewSeedIDs(2)}
}

func newSeeded(t *testing.T, limit time.Duration) *seeded {
	t.Helper()
	s := newBare(t, limit)
	s.seed(t)
	return s
}

func (s *seeded) seed(t *testing.T) {
	t.Helper()
	super, err := s.db.Super(s.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer super.Close(context.Background())
	if err := catalogtest.SeedGlobal(s.ctx, super); err != nil {
		t.Fatalf("seed global: %v", err)
	}
	for _, ids := range []catalogtest.SeedIDs{s.A, s.B} {
		if err := catalogtest.SeedTenant(s.ctx, super, ids); err != nil {
			t.Fatalf("seed tenant %d: %v", ids.Index, err)
		}
	}
}
