package hubingest

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/testwait"
)

// TestARealClickHouseRestartedAfterItsMigrationsStillStoresAResentBlockOnce: a view's output is deduplicated under an id that holds the
// view's id, and on the pinned server that is the view's name after a CREATE or a server start and its UUID after an ALTER, until the next
// start. So the blocks are stored on a server that has run since its migrations, which is how an upgrade leaves it, and sent again after a
// clean restart. Unlike the kill test, nothing here depends on when a signal lands. Two tenants share each block. (GitHub only, D69.)
//
// Mutation: a ClickHouse migration that changes a view by ALTER (MODIFY QUERY): after the restart its rollup holds the block twice.
func TestARealClickHouseRestartedAfterItsMigrationsStillStoresAResentBlockOnce(t *testing.T) {
	lab := startCHLab(t)
	sink := lab.sink()
	conn := lab.reader()

	ts := time.Now().UTC().Unix() - 60
	raw := bigRawBlock(tenA, epA, ts, 30, 1)
	raw.raw = append(raw.raw, bigRawBlock(tenB, epB, ts, 20, 1).raw...)
	counts := &block{tbl: tableCounts, seq: 2}
	cats := &block{tbl: tableCats, seq: 3}
	for _, c := range []struct {
		tenant, endpoint uuid.UUID
		counted, sorted  uint64
	}{{tenA, epA, 7, 5}, {tenB, epB, 3, 2}} {
		counts.counts = append(counts.counts, countRow{tenant: c.tenant, endpoint: c.endpoint, ts: ts, protocol: 3, action: 1, ttlMonths: 12, queries: c.counted})
		cats.cats = append(cats.cats, catRow{tenant: c.tenant, endpoint: c.endpoint, bucket: ts - ts%1800, action: 1, trafficCat: 5, ttlMonths: 12, queries: c.sorted})
	}
	blocks := []*block{raw, counts, cats}
	tokens := []string{token("logs", 1, []byte("restart-raw")), token("counters", 2, []byte("restart-counts")), token("counters", 3, []byte("restart-cats"))}
	insert := func(i int, tk string) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		if err := sink.Insert(ctx, blocks[i], tk); err != nil {
			t.Fatalf("block %d: %v", i, err)
		}
	}

	// dns_raw and the four rollups of its views, counts_5m and the rollup of its view, and the rollup the hub writes itself.
	raws := []string{
		"SELECT count() FROM ctrlz.dns_raw",
		"SELECT sum(queries) FROM ctrlz.agg_reason",
		"SELECT sumIf(queries, dir = 'src') FROM ctrlz.agg_geo",
		"SELECT sumIf(queries, dir = 'dst') FROM ctrlz.agg_geo",
		"SELECT sum(queries) FROM ctrlz.agg_domain",
	}
	check := func(when string, wantRaw map[uuid.UUID]uint64) {
		t.Helper()
		for tenant, other := range map[uuid.UUID][2]uint64{tenA: {7, 5}, tenB: {3, 2}} {
			want := map[string]uint64{
				"SELECT sum(queries) FROM ctrlz.counts_5m":    other[0],
				"SELECT sum(queries) FROM ctrlz.agg_counts":   other[0],
				"SELECT sum(queries) FROM ctrlz.agg_category": other[1],
			}
			for _, q := range raws {
				want[q] = wantRaw[tenant]
			}
			for q, n := range want {
				if got := lab.count(conn, q+fmt.Sprintf(" WHERE tenant_id = '%s'", tenant)); got != n {
					t.Errorf("%s: %q of tenant %s is %d, want %d", when, q, tenant, got, n)
				}
			}
		}
	}

	for i := range blocks {
		insert(i, tokens[i])
	}
	check("stored", map[uuid.UUID]uint64{tenA: 30, tenB: 20})

	lab.stop()
	lab.start()
	// The first try after a restart may meet a connection of the old process; it goes again under the same token.
	for i := range blocks {
		testwait.UntilEvery(t, 3*time.Minute, time.Second, fmt.Sprintf("block %d under its token", i), func() bool {
			ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
			defer cancel()
			return sink.Insert(ctx, blocks[i], tokens[i]) == nil
		})
	}
	check("sent again after a restart", map[uuid.UUID]uint64{tenA: 30, tenB: 20})

	// A block under a new token is stored, and every view of the raw log still feeds: the resend above was not ignored by a server that
	// stores nothing.
	insert(0, tokens[0]+"-new")
	check("a new block after the restart", map[uuid.UUID]uint64{tenA: 60, tenB: 40})
}
