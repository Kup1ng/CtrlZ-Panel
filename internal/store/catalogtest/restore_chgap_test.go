package catalogtest_test

import (
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/catalog"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/restore"
	"github.com/Kup1ng/CtrlZ-Panel/internal/testpg"
)

// TestRestoreMarksTheHoursAClickHouseSetLacks runs the statement of restore step 9 as the superuser on a migrated database: every 5-minute bucket from
// an hour before the set to the stop of the services is marked for each active node and for no other, a bucket the hub had marked already is left as
// it is, and a second run adds nothing. It runs on GitHub (D69). Mutations: dropping ON CONFLICT fails on the primary key; dropping the status test
// marks the pending node; a series in another step than 5 minutes gives buckets coverage does not know.
func TestRestoreMarksTheHoursAClickHouseSetLacks(t *testing.T) {
	c := testpg.Need(t, cluster)
	h := newHarness(t, c)
	h.exec("DELETE FROM ctrlz.analytics_gaps")
	h.exec("INSERT INTO ctrlz.nodes (slot, name, dns_advertised_ip) VALUES (3, 'never enrolled', '192.0.2.33')")
	// The seed's two nodes are the active ones. One of their buckets is marked already, as the hub marks a lost window.
	h.exec("INSERT INTO ctrlz.analytics_gaps (node_id, bucket) VALUES ('00000000-0000-7000-8000-0000000000c1', '2026-12-01T02:00:00Z')")

	set := catalog.Line{Kind: catalog.KindClickHouse, Time: "2026-12-01T03:02:00Z"}
	sql, err := restore.AnalyticsGapSQL(set, "2026-12-01T04:11:40Z")
	if err != nil {
		t.Fatal(err)
	}
	for run := 1; run <= 2; run++ {
		if _, err := h.super.Exec(h.ctx, sql); err != nil {
			t.Fatalf("run %d failed on the real schema: %v", run, err)
		}
		var rows, nodes int
		var first, last time.Time
		if err := h.super.QueryRow(h.ctx, "SELECT count(*), count(DISTINCT node_id), min(bucket), max(bucket) FROM ctrlz.analytics_gaps").Scan(&rows, &nodes, &first, &last); err != nil {
			t.Fatal(err)
		}
		// 02:00 to 04:10 is 27 buckets, for two nodes.
		if rows != 54 || nodes != 2 || !first.Equal(time.Date(2026, 12, 1, 2, 0, 0, 0, time.UTC)) || !last.Equal(time.Date(2026, 12, 1, 4, 10, 0, 0, time.UTC)) {
			t.Fatalf("run %d: %d rows of %d nodes, %s to %s", run, rows, nodes, first, last)
		}
	}
}
