package catalogtest_test

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/migrate"
	"github.com/Kup1ng/CtrlZ-Panel/internal/testpg"
)

// TestMigration0139GivesADeletingTenantItsErasureRow (P7B1-r1-2). The backfill of account_erasures reads ctrlz.tenants, which has FORCE row
// level security and no policy for the migration role, so run as that role it inserted nothing and said nothing: a tenant already deleting when
// 0139 applied had no open row, worker_purge_tenant (which now needs one) raised CZ003 on it for good, and the account was never purged.
// Every other test migrates an empty database; this one takes a database to 0138, plants tenants that are deleting, and applies the rest.
func TestMigration0139GivesADeletingTenantItsErasureRow(t *testing.T) {
	c := testpg.Need(t, cluster)
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	d := c.NewEmptyDB(ctx, t)
	db, err := d.MigratorDB()
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	super, err := d.Super(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer super.Close(context.Background())

	if _, err := migrate.UpTo(ctx, db, 138); err != nil {
		t.Fatal(err)
	}
	keep, drop, live := uuid.New(), uuid.New(), uuid.New()
	for _, row := range []struct {
		id        uuid.UUID
		status    string
		analytics bool
	}{{keep, "deleting", false}, {drop, "deleting", true}, {live, "active", false}} {
		deletedAt := "NULL"
		if row.status == "deleting" {
			deletedAt = "now() - interval '3 hours'"
		}
		if _, err := super.Exec(ctx, `INSERT INTO ctrlz.tenants (id, plan_id, status, deleted_at, delete_analytics) SELECT $1, p.id, $2, `+deletedAt+`, $3 FROM ctrlz.plans p WHERE p.is_default`,
			row.id, row.status, row.analytics); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := migrate.Up(ctx, db); err != nil {
		t.Fatalf("0139 on a database that holds deleting tenants: %v", err)
	}

	type erasure struct {
		by     string
		keep   bool
		recent bool
	}
	got := map[uuid.UUID]erasure{}
	rows, err := super.Query(ctx, `SELECT a.tenant_id, a.requested_by, a.keep_analytics, a.requested_at = t.deleted_at
		FROM ctrlz.account_erasures a JOIN ctrlz.tenants t ON t.id = a.tenant_id WHERE a.undone_at IS NULL AND a.done_at IS NULL`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var id uuid.UUID
		var e erasure
		if err := rows.Scan(&id, &e.by, &e.keep, &e.recent); err != nil {
			t.Fatal(err)
		}
		got[id] = e
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	want := map[uuid.UUID]erasure{keep: {"user", true, true}, drop: {"user", false, true}}
	if len(got) != len(want) {
		t.Errorf("%d open erasure rows after 0139, want %d: %+v", len(got), len(want), got)
	}
	for id, w := range want {
		if got[id] != w {
			t.Errorf("tenant %s: %+v, want %+v (requested_at is the tenant's deleted_at)", id, got[id], w)
		}
	}
	if _, ok := got[live]; ok {
		t.Error("an active tenant got an erasure row")
	}

	// The two grants the backfill needed are taken back.
	var insert, column bool
	if err := super.QueryRow(ctx, `SELECT has_table_privilege('ctrlz_auth', 'ctrlz.account_erasures', 'INSERT'),
		has_column_privilege('ctrlz_auth', 'ctrlz.tenants', 'delete_analytics', 'SELECT')`).Scan(&insert, &column); err != nil {
		t.Fatal(err)
	}
	if insert || column {
		t.Errorf("ctrlz_auth still holds INSERT on account_erasures (%v) or SELECT on tenants.delete_analytics (%v)", insert, column)
	}
}

// TestMigration0165ClosesTheErasuresOfPurgedAccountsAndLeavesLiveOnesAlone (P7B2F-r2-1, r2-2). The data step of 0165 chooses the erasures to close
// by a NOT EXISTS over ctrlz.tenants, which only holds if ctrlz_auth sees every deleting tenant through FORCE row level security (the class of bug
// 0139 had). The test takes a database to 0164, plants two accounts that are still deleting (one that keeps its analytics, one that does not,
// each with an open erasure) and four open erasures whose tenant row is gone (keep and drop, the drop ones with and without an account purge row),
// and applies the rest. Only the tenant-less rows may change: kept analytics end the record at once, an account that did not keep them gets the
// purge the worker pass follows, and a live account's record is not touched.
func TestMigration0165ClosesTheErasuresOfPurgedAccountsAndLeavesLiveOnesAlone(t *testing.T) {
	c := testpg.Need(t, cluster)
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	d := c.NewEmptyDB(ctx, t)
	db, err := d.MigratorDB()
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	super, err := d.Super(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer super.Close(context.Background())

	if _, err := migrate.UpTo(ctx, db, 164); err != nil {
		t.Fatal(err)
	}
	liveKeep, liveDrop := uuid.New(), uuid.New()
	goneKeep, goneDrop, goneDropPurged := uuid.New(), uuid.New(), uuid.New()
	for _, id := range []uuid.UUID{liveKeep, liveDrop} {
		if _, err := super.Exec(ctx, `INSERT INTO ctrlz.tenants (id, plan_id, status) SELECT $1, p.id, 'active' FROM ctrlz.plans p WHERE p.is_default`, id); err != nil {
			t.Fatal(err)
		}
		// Two statements: the trigger that stamps a status moving into 'deleting' sets deleted_at to now().
		if _, err := super.Exec(ctx, `UPDATE ctrlz.tenants SET status = 'deleting' WHERE id = $1`, id); err != nil {
			t.Fatal(err)
		}
	}
	for _, e := range []struct {
		id   uuid.UUID
		keep bool
	}{{liveKeep, true}, {liveDrop, false}, {goneKeep, true}, {goneDrop, false}, {goneDropPurged, false}} {
		if _, err := super.Exec(ctx, `INSERT INTO ctrlz.account_erasures (tenant_id, requested_by, keep_analytics) VALUES ($1, 'user', $2)`, e.id, e.keep); err != nil {
			t.Fatal(err)
		}
	}
	// One purged account still has its account purge row: the migration must not add a second.
	if _, err := super.Exec(ctx, `INSERT INTO ctrlz.analytics_purges (tenant_id, scope, before_ts, reason, raised_at, masked_at)
		VALUES ($1, 'all', now(), 'account', now(), now())`, goneDropPurged); err != nil {
		t.Fatal(err)
	}
	if _, err := migrate.Up(ctx, db); err != nil {
		t.Fatalf("0165 on a database that holds open erasures: %v", err)
	}

	stamps := func(id uuid.UUID) (nodes, purged, masked, done bool) {
		if err := super.QueryRow(ctx, `SELECT nodes_cleared_at IS NOT NULL, purged_at IS NOT NULL, analytics_masked_at IS NOT NULL, done_at IS NOT NULL
			FROM ctrlz.account_erasures WHERE tenant_id = $1`, id).Scan(&nodes, &purged, &masked, &done); err != nil {
			t.Fatal(err)
		}
		return
	}
	purges := func(id uuid.UUID) (n int) {
		if err := super.QueryRow(ctx, `SELECT count(*) FROM ctrlz.analytics_purges WHERE tenant_id = $1 AND reason = 'account' AND scope = 'all'`, id).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return
	}
	type want struct {
		nodes, purged, masked, done bool
		purges                      int
	}
	for name, c := range map[string]struct {
		id uuid.UUID
		want
	}{
		"a live account that keeps its analytics":        {liveKeep, want{}},
		"a live account that does not":                   {liveDrop, want{}},
		"a purged account that kept its analytics":       {goneKeep, want{true, true, true, true, 0}},
		"a purged account, no analytics, no purge row":   {goneDrop, want{true, true, false, false, 1}},
		"a purged account, no analytics, with its purge": {goneDropPurged, want{true, true, false, false, 1}},
	} {
		var got want
		got.nodes, got.purged, got.masked, got.done = stamps(c.id)
		got.purges = purges(c.id)
		if got != c.want {
			t.Errorf("%s: %+v, want %+v", name, got, c.want)
		}
	}

	// The two things the step needed are taken back: the policy that let ctrlz_auth write a purge row, and the grants.
	var policies int
	var read, write bool
	if err := super.QueryRow(ctx, `SELECT (SELECT count(*) FROM pg_policies WHERE schemaname = 'ctrlz' AND tablename = 'analytics_purges' AND 'ctrlz_auth' = ANY (roles)),
		has_any_column_privilege('ctrlz_auth', 'ctrlz.analytics_purges', 'SELECT'), has_any_column_privilege('ctrlz_auth', 'ctrlz.analytics_purges', 'INSERT')`).Scan(&policies, &read, &write); err != nil {
		t.Fatal(err)
	}
	if policies != 0 || read || write {
		t.Errorf("after 0165 ctrlz_auth has %d policies on analytics_purges, SELECT %v, INSERT %v; want none", policies, read, write)
	}
}
