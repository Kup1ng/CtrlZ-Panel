package tracetest

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2"
	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/authtest"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
	wa "github.com/Kup1ng/CtrlZ-Panel/internal/worker/analytics"
)

// T-405-read-3 on a real database and a real ClickHouse. The floor is written through the tenant's own store, so the trigger of
// analytics_read_floors stamps set_at, which is what tells the night that a floor was written after its last pass: a fake cannot show
// that. Then the night removes the rows below the stored floor inside its own day partition, where the partition's start never reaches.
//
// A raised retention again after a pass; B changed nothing and has rows at the same instant.
//
// Mutations: the bound is the start of the floor's partition (A's hidden row stays); the last pass is worked out from tonight's floors
// without looking at set_at (nothing is removed); the trigger no longer stamps set_at on a raise (the same); A's bound given to B.
func TestARaisedRetentionIsRemovedUpToTheStoredFloor(t *testing.T) {
	lab := startCHLab(t)
	env := authtest.New(t, cluster)
	ctx := env.Ctx
	a, b := env.A, env.B

	// The seed's own purges and floors would take part in the night; these tenants start with none.
	env.Exec(t, `DELETE FROM ctrlz.analytics_purges WHERE tenant_id = ANY ($1)`, []uuid.UUID{a.Tenant, b.Tenant})
	env.Exec(t, `DELETE FROM ctrlz.analytics_read_floors WHERE tenant_id = ANY ($1)`, []uuid.UUID{a.Tenant, b.Tenant})
	env.Exec(t, `UPDATE ctrlz.tenants SET raw_retention_days = 30 WHERE id = ANY ($1)`, []uuid.UUID{a.Tenant, b.Tenant})

	now := time.Now().UTC().Truncate(time.Second)
	floor := now.Add(-2 * time.Hour)
	// The floor as the decrease wrote it, two days ago, and the purge's last pass a day ago.
	env.Exec(t, `INSERT INTO ctrlz.analytics_read_floors (tenant_id, scope, cleared_at, set_at) VALUES ($1, 'raw', $2, $3)`,
		a.Tenant, now.Add(-72*time.Hour), now.Add(-48*time.Hour))
	for _, tenant := range []uuid.UUID{a.Tenant, b.Tenant} {
		env.Exec(t, `INSERT INTO ctrlz.analytics_purges (tenant_id, scope, before_ts, reason, redo_until, raised_at, applied_ts) VALUES ($1, 'raw', $2, 'retention', $3, $4, $5)`,
			tenant, now.Add(-72*time.Hour), now.Add(20*24*time.Hour), now.Add(-48*time.Hour), now.Add(-24*time.Hour))
	}
	// The increase: the floor moves up to where the lower value hid up to.
	err := env.Tenant(t).WithTenant(ctx, a.Tenant, store.TxOpts{}, func(tx store.Tx) error {
		return tx.FloorRaise(uuid.Nil, store.FloorScopeRaw, floor)
	})
	if err != nil {
		t.Fatal(err)
	}

	// One row just below the floor, in the floor's own day partition, and one above it, for each tenant.
	conn := lab.connAs("ingest")
	batch, err := conn.PrepareBatch(context.Background(), insertRaw)
	if err != nil {
		t.Fatal(err)
	}
	row := uint64(100)
	for _, ids := range []struct{ tenant, endpoint, profile, profile2 uuid.UUID }{
		{a.Tenant, a.Endpoint, a.Profile, a.Profile2}, {b.Tenant, b.Endpoint, b.Profile, b.Profile2},
	} {
		for _, ts := range []time.Time{floor.Add(-time.Second), floor.Add(time.Minute)} {
			row++
			if err := batch.Append(ids.tenant, ts, row, ids.endpoint, uuid.Nil, ids.profile, ids.profile2, uuid.Nil, "example.test", uint16(1), uint16(0),
				"block", "filter", "filter", "ads", uint16(1), "doh", netip.MustParseAddr("2001:db8::1"), "IR", uint32(44244), "DE", uint32(24940), []string{},
				uint64(1), uint64(1), uint16(1), uint32(100), uuid.New(), row, uint8(1), uint8(30), uint8(3)); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := batch.Send(); err != nil {
		t.Fatal(err)
	}
	count := func(tenant uuid.UUID) uint64 {
		var n uint64
		qctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if err := lab.connAs("migrator").QueryRow(qctx, "SELECT count() FROM ctrlz.dns_raw WHERE tenant_id = {t:UUID}", clickhouse.Named("t", tenant.String())).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if count(a.Tenant) != 2 || count(b.Tenant) != 2 {
		t.Fatalf("the rows before the night: A %d, B %d, want 2 and 2", count(a.Tenant), count(b.Tenant))
	}

	ch, err := wa.Connect(lab.addr, "ctrlz_janitor", lab.pw["janitor"], nil)
	if err != nil {
		t.Fatal(err)
	}
	jan, err := wa.New(wa.Config{Store: wa.NewStore(env.Worker(t)), CH: ch, Log: quiet(), Holder: "t405", Poll: 100 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	if err := jan.Night(ctx); err != nil {
		t.Fatalf("the night: %v", err)
	}
	if got := count(a.Tenant); got != 1 {
		t.Errorf("A holds %d rows after the night, want the one above its floor", got)
	}
	if got := count(b.Tenant); got != 2 {
		t.Errorf("B holds %d rows after the night, want both: it changed nothing", got)
	}
}
