package catalogtest_test

import (
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/catalog"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/restore"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
	"github.com/Kup1ng/CtrlZ-Panel/internal/testpg"
)

// TestRestoreMarksTheHoursAClickHouseSetLacks runs the statement of restore step 9 as the superuser on a migrated database: every 5-minute bucket from
// an hour before the set to the stop of the services is marked once, under no node's id, a bucket the hub had marked already is left as it is, and a
// second run adds nothing. Then the stolen-server guide goes on: every node is revoked and the two statements that drop a revoked node's marks run.
// The restore's marks stay, and both tenants read them as their own. It runs on GitHub (D69). Mutations: dropping ON CONFLICT fails the second run on
// the primary key; writing the marks under the ids of the active nodes loses them at the revoke; a series in another step than 5 minutes gives
// buckets coverage does not know.
func TestRestoreMarksTheHoursAClickHouseSetLacks(t *testing.T) {
	c := testpg.Need(t, cluster)
	h := newHarness(t, c)
	h.exec("DELETE FROM ctrlz.analytics_gaps")
	// The reader looks 35 days back, so the times are relative to now.
	base := time.Now().UTC().Truncate(time.Hour).Add(-6 * time.Hour)
	stamp := func(d time.Duration) string { return base.Add(d).Format(catalog.TimeLayout) }
	// One bucket of a node is marked already, as the hub marks a lost window.
	h.exec("INSERT INTO ctrlz.analytics_gaps (node_id, bucket) VALUES ('00000000-0000-7000-8000-0000000000c1', $1)", base)

	set := catalog.Line{Kind: catalog.KindClickHouse, Time: stamp(time.Hour + 2*time.Minute)}
	sql, err := restore.AnalyticsGapSQL(set, stamp(2*time.Hour+11*time.Minute+40*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	// From base to base+2h10m is 27 buckets.
	const buckets = 27
	for run := 1; run <= 2; run++ {
		if _, err := h.super.Exec(h.ctx, sql); err != nil {
			t.Fatalf("run %d failed on the real schema: %v", run, err)
		}
		var rows, nodes int
		var first, last time.Time
		if err := h.super.QueryRow(h.ctx, "SELECT count(*), count(DISTINCT node_id), min(bucket), max(bucket) FROM ctrlz.analytics_gaps").Scan(&rows, &nodes, &first, &last); err != nil {
			t.Fatal(err)
		}
		if rows != buckets+1 || nodes != 2 || !first.Equal(base) || !last.Equal(base.Add(2*time.Hour+10*time.Minute)) {
			t.Fatalf("run %d: %d rows of %d nodes, %s to %s", run, rows, nodes, first, last)
		}
	}

	var revoked []uuid.UUID
	ids, err := h.super.Query(h.ctx, "UPDATE ctrlz.nodes SET status = 'revoked' WHERE status = 'active' RETURNING id")
	if err != nil {
		t.Fatal(err)
	}
	for ids.Next() {
		var id uuid.UUID
		if err := ids.Scan(&id); err != nil {
			t.Fatal(err)
		}
		revoked = append(revoked, id)
	}
	if err := ids.Err(); err != nil || len(revoked) == 0 {
		t.Fatalf("no node was revoked: %v %v", revoked, err)
	}
	worker := h.db.Store(h.ctx, t, store.RoleWorker)
	if err := worker.WithGlobal(h.ctx, store.TxOpts{}, func(g store.GlobalTx) error {
		if _, err := g.NodeGapsDeleteBatch(revoked, 1000); err != nil {
			return err
		}
		_, err := g.AnalyticsBookkeepingSweep(1000)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	for name, tenant := range map[string]uuid.UUID{"A": h.A.Tenant, "B": h.B.Tenant} {
		if err := h.tenantStore().WithTenant(h.ctx, tenant, store.TxOpts{ReadOnly: true}, func(tx store.Tx) error {
			a, err := tx.AnalyticsAccess()
			if err != nil {
				return err
			}
			if len(a.Gaps) != buckets || len(a.OwnGaps) != buckets {
				t.Errorf("tenant %s reads %d marked buckets, %d of them its own, want %d and %d", name, len(a.Gaps), len(a.OwnGaps), buckets, buckets)
			}
			return nil
		}); err != nil {
			t.Fatalf("tenant %s: %v", name, err)
		}
	}
}
