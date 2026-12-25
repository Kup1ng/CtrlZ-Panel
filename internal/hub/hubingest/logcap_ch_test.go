package hubingest

import (
	"context"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	telemetryv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/telemetry/v1"
)

// P5 5.6 against a real ClickHouse (GitHub only, D69). The fake sink proves what the writer sends; only the server proves what its raw
// table and its rollups hold afterwards. A and B are on different ceilings, A's is raised during the day, and then the disk reads low.

// lowDisk is the real sink with a set answer to the disk question: a lab cannot fill its disk to a fifth, and a runner's own disk may
// already be under it, which would cut the first steps for a reason they do not test.
type lowDisk struct {
	Sink
	pct atomic.Int32
}

func (s *lowDisk) DiskFreePct(context.Context) (int, error) { return int(s.pct.Load()), nil }

// Mutations: one ceiling for both accounts; a change of plan that needs a restart; the low disk ignored, or held against the counters;
// a cut account's counter block left out of counts_5m.
func TestClickHouseHoldsEachAccountToItsCeilingAndItsCountersWhole(t *testing.T) {
	lab := startCHLab(t)
	disk := &lowDisk{Sink: lab.sink()}
	w := newWorldAt(t, time.Now().UTC(), func(c *Config) { c.Sink = disk })
	cost, set := plansOf(t, w)
	conn := lab.reader()
	stored := func(when string, wantA, wantB uint64) {
		t.Helper()
		a := lab.count(conn, fmt.Sprintf("SELECT count() FROM ctrlz.dns_raw WHERE tenant_id = '%s'", tenA))
		b := lab.count(conn, fmt.Sprintf("SELECT count() FROM ctrlz.dns_raw WHERE tenant_id = '%s'", tenB))
		if a != wantA || b != wantB {
			t.Fatalf("%s: dns_raw holds A %d and B %d, want %d and %d", when, a, b, wantA, wantB)
		}
	}

	disk.pct.Store(80)
	w.in.stateOnce(context.Background())
	set(2*cost, 3*cost)
	w.logs(epA, 5)
	w.logs(epB, 5)
	stored("on their plans", 2, 3)

	set(5*cost, 3*cost)
	w.logs(epA, 5)
	w.logs(epB, 2)
	stored("after A's plan was raised during the day", 5, 3)

	disk.pct.Store(15)
	w.in.stateOnce(context.Background())
	set(40*cost, 60*cost) // a tenth of these: A has spent more than its 4 rows already, B has 3 of its 6
	w.logs(epA, 2)
	w.logs(epB, 8)
	stored("while the disk is low", 5, 6)

	start := (w.clk.now().Unix() - 900) / 300 * 300
	w.sendCounters(node1, w.counterBatch(1, start, 300, counterRows(epA)))
	w.sendCounters(node1, w.counterBatch(2, start, 300, counterRows(epB)))
	w.step(streamCounters)
	for _, tenant := range []any{tenA, tenB} {
		if n := lab.count(conn, fmt.Sprintf("SELECT sum(queries) FROM ctrlz.counts_5m WHERE tenant_id = '%s'", tenant)); n != 7 {
			t.Errorf("counts_5m of %s holds %d, the file held 7: a cut account lost counters", tenant, n)
		}
	}
}

// The split budget on the real views (migration 0004): A sends twelve rows, every one with a client, a network and a rule of its own,
// past a budget of four; B stays under its own. The raw log keeps all of A; the rollups hold no more keys than the budget allows and no
// fewer queries than were sent.
//
// Mutations: a view that still writes the client, the source or answer network or the rule of a marked row (A's keys grow with its rows);
// a view that leaves a marked row out of agg_reason, agg_geo src or agg_domain (the totals fall); the budget of one account spent by
// another (B loses its clients).
func TestClickHouseRollupKeysStayUnderTheSplitBudget(t *testing.T) {
	lab := startCHLab(t)
	disk := &lowDisk{Sink: lab.sink()}
	disk.pct.Store(80)
	w := newWorldAt(t, time.Now().UTC(), func(c *Config) { c.Sink = disk })
	cost, set := plansOf(t, w)
	conn := lab.reader()
	w.in.stateOnce(context.Background())
	set(1_000*cost, 1_000*cost)
	w.in.caps.split = 4 * cost
	var a []*telemetryv1.LogRow
	for n := 1; n <= 12; n++ {
		a = append(a, w.ownRow(epA, n, false))
	}
	b := []*telemetryv1.LogRow{w.ownRow(epB, 21, false), w.ownRow(epB, 22, false), w.ownRow(epB, 23, false)}
	for _, rows := range [][]*telemetryv1.LogRow{a, b} {
		planBatch++
		if ack := w.sendLogs(node1, w.logBatch(planBatch, rows...)); !ack.Durable {
			t.Fatalf("ack %+v", ack)
		}
		w.step(streamLogs)
	}
	for _, c := range []struct {
		what, query string
		a, b        uint64
	}{
		{"raw clients", "SELECT uniqExact(client_id) FROM ctrlz.dns_raw WHERE tenant_id = '%s'", 12, 3},
		{"raw rules", "SELECT uniqExact(decision_ref) FROM ctrlz.dns_raw WHERE tenant_id = '%s'", 12, 3},
		// Four split keys and the one folded key.
		{"agg_reason clients", "SELECT uniqExact(client_id) FROM ctrlz.agg_reason WHERE tenant_id = '%s'", 5, 3},
		{"agg_reason rules", "SELECT uniqExact(decision_ref) FROM ctrlz.agg_reason WHERE tenant_id = '%s'", 5, 3},
		{"agg_reason queries", "SELECT sum(queries) FROM ctrlz.agg_reason WHERE tenant_id = '%s'", 12, 3},
		{"agg_geo source keys", "SELECT uniqExact(client_id, country, asn) FROM ctrlz.agg_geo WHERE tenant_id = '%s' AND dir = 'src'", 5, 3},
		{"agg_geo source queries", "SELECT sum(queries) FROM ctrlz.agg_geo WHERE tenant_id = '%s' AND dir = 'src'", 12, 3},
		{"agg_geo destination keys", "SELECT uniqExact(client_id, country, asn) FROM ctrlz.agg_geo WHERE tenant_id = '%s' AND dir = 'dst'", 4, 3},
		{"agg_geo destination queries", "SELECT sum(queries) FROM ctrlz.agg_geo WHERE tenant_id = '%s' AND dir = 'dst'", 4, 3},
		{"agg_domain clients", "SELECT uniqExact(client_id) FROM ctrlz.agg_domain WHERE tenant_id = '%s'", 5, 3},
		{"agg_domain queries", "SELECT sum(queries) FROM ctrlz.agg_domain WHERE tenant_id = '%s'", 12, 3},
		{"agg_domain named queries", "SELECT sum(queries) FROM ctrlz.agg_domain WHERE tenant_id = '%s' AND name != ''", 4, 3},
	} {
		for tenant, want := range map[uuid.UUID]uint64{tenA: c.a, tenB: c.b} {
			if n := lab.count(conn, fmt.Sprintf(c.query, tenant)); n != want {
				t.Errorf("%s of %v: %d, want %d", c.what, tenant, n, want)
			}
		}
	}
}
