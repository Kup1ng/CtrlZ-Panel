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
