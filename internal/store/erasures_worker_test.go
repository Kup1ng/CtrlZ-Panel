package store_test

import (
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// The worker's stamps of an erasure (p7-admin-ops 5.5, package B2F). Two tenants each hold an open erasure; every stamp reaches the row of the
// tenant it names and no other, never stamps a row twice, and never touches a row that is done or undone.
func TestErasureStampsReachOneTenantAndOnlyOnce(t *testing.T) {
	f := newFixture(t)
	worker := f.db.Store(f.ctx, t, store.RoleWorker)
	super := f.superConn(t)
	if _, err := super.Exec(f.ctx, `DELETE FROM ctrlz.account_erasures WHERE tenant_id IN ($1, $2)`, f.A.Tenant, f.B.Tenant); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		tenant uuid.UUID
		keep   bool
	}{{f.A.Tenant, true}, {f.B.Tenant, false}} {
		if _, err := super.Exec(f.ctx, `INSERT INTO ctrlz.account_erasures (tenant_id, requested_by, keep_analytics) VALUES ($1, 'user', $2)`, c.tenant, c.keep); err != nil {
			t.Fatal(err)
		}
	}
	col := func(tenant uuid.UUID, column string) int {
		return f.count(t, `SELECT count(*) FROM ctrlz.account_erasures WHERE tenant_id = $1 AND `+column+` IS NOT NULL`, tenant)
	}
	first := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	f.global(t, worker, func(g store.GlobalTx) {
		if ok, err := g.ErasureNodesCleared(f.A.Tenant, first); err != nil || !ok {
			t.Fatalf("the nodes step of A: %v %v", ok, err)
		}
		// Asked again an hour later (a held account is asked every ten minutes): the first time stays and nothing is touched.
		if ok, err := g.ErasureNodesCleared(f.A.Tenant, first.Add(time.Hour)); err != nil || ok {
			t.Fatalf("a second stamp of the nodes step: %v %v", ok, err)
		}
	})
	if col(f.A.Tenant, "nodes_cleared_at") != 1 || col(f.B.Tenant, "nodes_cleared_at") != 0 {
		t.Fatal("the nodes step of A reached B, or did not reach A")
	}
	var at time.Time
	if err := f.db.Scan(f.ctx, `SELECT nodes_cleared_at FROM ctrlz.account_erasures WHERE tenant_id = $1`, []any{f.A.Tenant}, &at); err != nil || !at.Equal(first) {
		t.Fatalf("the nodes step holds %v (%v), want the first time", at, err)
	}

	// The purge of A, which kept its analytics, ends the whole record at once; B's stays open.
	f.global(t, worker, func(g store.GlobalTx) {
		if ok, err := g.ErasurePurged(f.A.Tenant, first.Add(2*time.Hour)); err != nil || !ok {
			t.Fatalf("the purge stamp of A: %v %v", ok, err)
		}
		if ok, err := g.ErasurePurged(f.A.Tenant, first.Add(3*time.Hour)); err != nil || ok {
			t.Fatalf("a purge stamp of a row that is done: %v %v", ok, err)
		}
	})
	for _, c := range []string{"purged_at", "analytics_masked_at", "done_at"} {
		if col(f.A.Tenant, c) != 1 {
			t.Errorf("A kept its analytics, so %s is stamped with the purge, and it is not", c)
		}
		if col(f.B.Tenant, c) != 0 {
			t.Errorf("the purge of A stamped %s of B", c)
		}
	}

	// B did not keep its analytics: its purge stamp leaves the analytics steps to the pass that reads the purge rows.
	f.global(t, worker, func(g store.GlobalTx) {
		if ok, err := g.ErasurePurged(f.B.Tenant, first.Add(4*time.Hour)); err != nil || !ok {
			t.Fatalf("the purge stamp of B: %v %v", ok, err)
		}
		if n, err := g.ErasuresAnalyticsStamp(first.Add(5*time.Hour), 10); err != nil || n != 0 {
			t.Fatalf("the analytics pass touched %d rows (%v) before any purge masked", n, err)
		}
	})
	if col(f.B.Tenant, "purged_at") != 1 || col(f.B.Tenant, "done_at") != 0 || col(f.B.Tenant, "nodes_cleared_at") != 1 {
		t.Fatal("B after its purge: purged_at and the nodes step are stamped, done_at is not")
	}
	// The account purge masks (a row with another reason does not count), then ends.
	if _, err := super.Exec(f.ctx, `INSERT INTO ctrlz.analytics_purges (tenant_id, scope, before_ts, reason, raised_at, masked_at)
		VALUES ($1, 'all', now(), 'clear', now(), now())`, f.B.Tenant); err != nil {
		t.Fatal(err)
	}
	f.global(t, worker, func(g store.GlobalTx) {
		if n, err := g.ErasuresAnalyticsStamp(first.Add(5*time.Hour), 10); err != nil || n != 0 {
			t.Fatalf("a purge of another reason counted: %d %v", n, err)
		}
	})
	if _, err := super.Exec(f.ctx, `INSERT INTO ctrlz.analytics_purges (tenant_id, scope, before_ts, reason, raised_at, masked_at)
		VALUES ($1, 'all', now(), 'account', now(), now())`, f.B.Tenant); err != nil {
		t.Fatal(err)
	}
	f.global(t, worker, func(g store.GlobalTx) {
		if n, err := g.ErasuresAnalyticsStamp(first.Add(6*time.Hour), 10); err != nil || n != 1 {
			t.Fatalf("the pass over a masked purge touched %d rows (%v), want 1", n, err)
		}
	})
	if col(f.B.Tenant, "analytics_masked_at") != 1 || col(f.B.Tenant, "done_at") != 0 {
		t.Fatal("a masked purge that is not done yet: the masked step is stamped and the record is not done")
	}
	if _, err := super.Exec(f.ctx, `UPDATE ctrlz.analytics_purges SET done_at = now() WHERE tenant_id = $1 AND reason = 'account'`, f.B.Tenant); err != nil {
		t.Fatal(err)
	}
	f.global(t, worker, func(g store.GlobalTx) {
		if n, err := g.ErasuresAnalyticsStamp(first.Add(7*time.Hour), 10); err != nil || n != 1 {
			t.Fatalf("the pass over a done purge touched %d rows (%v), want 1", n, err)
		}
	})
	if col(f.B.Tenant, "done_at") != 1 {
		t.Fatal("the purge is off the disk and the record is not done")
	}
}

// An open erasure past 47 days is listed, one that is done or undone or younger is not, and the sweep removes only the ended rows older than
// its cutoff: an open one stays however old it is.
func TestErasuresOverdueAndSweep(t *testing.T) {
	f := newFixture(t)
	worker := f.db.Store(f.ctx, t, store.RoleWorker)
	super := f.superConn(t)
	if _, err := super.Exec(f.ctx, `DELETE FROM ctrlz.account_erasures`); err != nil {
		t.Fatal(err)
	}
	row := func(requested, done, undone string) uuid.UUID {
		var id uuid.UUID
		if err := f.db.Scan(f.ctx, `INSERT INTO ctrlz.account_erasures (tenant_id, requested_by, keep_analytics, requested_at, done_at, undone_at)
			VALUES (uuidv7(), 'user', true, now() - $1::interval, now() - NULLIF($2, '')::interval, now() - NULLIF($3, '')::interval) RETURNING id`,
			[]any{requested, done, undone}, &id); err != nil {
			t.Fatal(err)
		}
		return id
	}
	late := row("48 days", "", "")
	row("46 days", "", "")         // young
	row("100 days", "50 days", "") // done
	row("100 days", "", "50 days") // undone
	var got []uuid.UUID
	f.global(t, worker, func(g store.GlobalTx) {
		var err error
		if got, err = g.ErasuresOverdue(uuid.Nil, 10); err != nil {
			t.Fatal(err)
		}
	})
	if len(got) != 1 || got[0] != late {
		t.Fatalf("overdue = %v, want only %s", got, late)
	}
	f.global(t, worker, func(g store.GlobalTx) {
		after, err := g.ErasuresOverdue(late, 10)
		if err != nil || len(after) != 0 {
			t.Fatalf("after the last id: %v %v", after, err)
		}
	})
	cutoff := time.Now().Add(-60 * 24 * time.Hour)
	var n int
	f.global(t, worker, func(g store.GlobalTx) {
		var err error
		if n, err = g.ErasuresSweep(cutoff, 10); err != nil {
			t.Fatal(err)
		}
	})
	// Done and undone 50 days ago are younger than the cutoff of 60 days: nothing goes, and the open row stays however old.
	if n != 0 || f.count(t, `SELECT count(*) FROM ctrlz.account_erasures`) != 4 {
		t.Fatalf("the sweep removed %d rows younger than its cutoff", n)
	}
	f.global(t, worker, func(g store.GlobalTx) {
		var err error
		if n, err = g.ErasuresSweep(time.Now().Add(-40*24*time.Hour), 10); err != nil {
			t.Fatal(err)
		}
	})
	if n != 2 || f.count(t, `SELECT count(*) FROM ctrlz.account_erasures WHERE done_at IS NULL AND undone_at IS NULL`) != 2 {
		t.Fatalf("the sweep removed %d rows, want the two ended ones and neither open row", n)
	}
}

// P7B2F-r1-1: the erasure remembers its alert. The worker cannot read alerts and an acknowledgement closes the alert, so once the stamp is
// written the erasure leaves the overdue list for good, and a second stamp says it was there already.
func TestAnAlertedErasureLeavesTheOverdueListForGood(t *testing.T) {
	f := newFixture(t)
	worker := f.db.Store(f.ctx, t, store.RoleWorker)
	super := f.superConn(t)
	if _, err := super.Exec(f.ctx, `DELETE FROM ctrlz.account_erasures`); err != nil {
		t.Fatal(err)
	}
	var late uuid.UUID
	if err := f.db.Scan(f.ctx, `INSERT INTO ctrlz.account_erasures (tenant_id, requested_by, keep_analytics, requested_at)
		VALUES (uuidv7(), 'user', true, now() - interval '48 days') RETURNING id`, nil, &late); err != nil {
		t.Fatal(err)
	}
	// 46 days is inside the bound: seven days of grace and then the time the analytics may take to leave the disk (catches: 40 days left).
	if _, err := super.Exec(f.ctx, `INSERT INTO ctrlz.account_erasures (tenant_id, requested_by, keep_analytics, requested_at)
		VALUES (uuidv7(), 'user', true, now() - interval '46 days')`); err != nil {
		t.Fatal(err)
	}
	list := func() (got []uuid.UUID) {
		f.global(t, worker, func(g store.GlobalTx) {
			var err error
			if got, err = g.ErasuresOverdue(uuid.Nil, 10); err != nil {
				t.Fatal(err)
			}
		})
		return got
	}
	if got := list(); len(got) != 1 || got[0] != late {
		t.Fatalf("overdue = %v, want the late erasure", got)
	}
	f.global(t, worker, func(g store.GlobalTx) {
		if ok, err := g.ErasureOverdueAlerted(late, time.Now()); err != nil || !ok {
			t.Fatalf("the first stamp: %v %v", ok, err)
		}
		if ok, err := g.ErasureOverdueAlerted(late, time.Now()); err != nil || ok {
			t.Fatalf("a second stamp: %v %v", ok, err)
		}
	})
	if got := list(); len(got) != 0 {
		t.Fatalf("overdue = %v after the alert, want nothing: an acknowledged alert would be raised again", got)
	}
}

// P7B2F-r1-4: a row whose analytics are masked but not yet off the disk waits out of the batch, so the rows behind it are reached. With a
// batch of two and two such rows in front, the pass must still stamp the third.
func TestTheAnalyticsPassIsNotHeldByRowsThatAreMaskedAndWaiting(t *testing.T) {
	f := newFixture(t)
	worker := f.db.Store(f.ctx, t, store.RoleWorker)
	super := f.superConn(t)
	if _, err := super.Exec(f.ctx, `DELETE FROM ctrlz.account_erasures`); err != nil {
		t.Fatal(err)
	}
	if _, err := super.Exec(f.ctx, `DELETE FROM ctrlz.analytics_purges`); err != nil {
		t.Fatal(err)
	}
	var ids []uuid.UUID
	for i := 0; i < 3; i++ {
		var tenant, id uuid.UUID
		if err := f.db.Scan(f.ctx, `INSERT INTO ctrlz.account_erasures (tenant_id, requested_by, keep_analytics, nodes_cleared_at, purged_at, analytics_masked_at)
			VALUES (uuidv7(), 'user', false, now(), now(), CASE WHEN $1::int < 2 THEN now() END) RETURNING id, tenant_id`, []any{i}, &id, &tenant); err != nil {
			t.Fatal(err)
		}
		// Every account purge has masked and none is off the disk yet.
		if _, err := super.Exec(f.ctx, `INSERT INTO ctrlz.analytics_purges (tenant_id, scope, before_ts, reason, raised_at, masked_at)
			VALUES ($1, 'all', now(), 'account', now(), now())`, tenant); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}
	f.global(t, worker, func(g store.GlobalTx) {
		if n, err := g.ErasuresAnalyticsStamp(time.Now(), 2); err != nil || n != 1 {
			t.Fatalf("the pass touched %d rows (%v), want only the third, the one not yet masked", n, err)
		}
	})
	if f.count(t, `SELECT count(*) FROM ctrlz.account_erasures WHERE id = $1 AND analytics_masked_at IS NOT NULL`, ids[2]) != 1 {
		t.Fatal("the third erasure was not stamped: the two in front of it held the batch")
	}
}

// The account purge is opened once for each ending of an account, and opened again when the 30-day sweep removed it during a hold that
// lasted longer (P7B2F-r2-2): the erasure record finishes only by reading the purge row, so a tenant purged with no purge row left would
// keep its record open for good. Two tenants: the purge row of B never counts for A.
func TestAccountPurgeOpensOncePerEndingAndAgainAfterTheSweep(t *testing.T) {
	f := newFixture(t)
	worker := f.db.Store(f.ctx, t, store.RoleWorker)
	super := f.superConn(t)
	for _, tenant := range []uuid.UUID{f.A.Tenant, f.B.Tenant} {
		// Two statements: the trigger that stamps a status moving into 'deleting' sets deleted_at to now().
		if _, err := super.Exec(f.ctx, `UPDATE ctrlz.tenants SET status = 'deleting' WHERE id = $1`, tenant); err != nil {
			t.Fatal(err)
		}
		if _, err := super.Exec(f.ctx, `UPDATE ctrlz.tenants SET deleted_at = now() - interval '40 days' WHERE id = $1`, tenant); err != nil {
			t.Fatal(err)
		}
	}
	open := func(tenant uuid.UUID) {
		f.global(t, worker, func(g store.GlobalTx) {
			now := time.Now()
			if err := g.AccountPurgeOpen(tenant, now.Add(24*time.Hour), now); err != nil {
				t.Fatal(err)
			}
		})
	}
	rows := func(tenant uuid.UUID) int {
		return f.count(t, `SELECT count(*) FROM ctrlz.analytics_purges WHERE tenant_id = $1 AND reason = 'account'`, tenant)
	}
	// A held account asks at every run and gets one row.
	open(f.A.Tenant)
	open(f.A.Tenant)
	if rows(f.A.Tenant) != 1 || rows(f.B.Tenant) != 0 {
		t.Fatalf("after two asks: A has %d purge rows (want 1), B has %d (want 0)", rows(f.A.Tenant), rows(f.B.Tenant))
	}
	// The purge masked and finished: the row still counts, so the next run opens nothing.
	if _, err := super.Exec(f.ctx, `UPDATE ctrlz.analytics_purges SET masked_at = now(), done_at = now() WHERE tenant_id = $1`, f.A.Tenant); err != nil {
		t.Fatal(err)
	}
	open(f.A.Tenant)
	if rows(f.A.Tenant) != 1 {
		t.Fatalf("a done purge of this ending was followed by another: %d rows", rows(f.A.Tenant))
	}
	// The sweep removed it during the hold: the next ask opens one, and B's own purge is not taken for A's.
	if _, err := super.Exec(f.ctx, `DELETE FROM ctrlz.analytics_purges WHERE tenant_id = $1`, f.A.Tenant); err != nil {
		t.Fatal(err)
	}
	open(f.B.Tenant)
	open(f.A.Tenant)
	if rows(f.A.Tenant) != 1 || rows(f.B.Tenant) != 1 {
		t.Fatalf("after the sweep: A has %d purge rows and B has %d, want 1 and 1", rows(f.A.Tenant), rows(f.B.Tenant))
	}
	// A purge of an earlier ending (raised before this one began) does not count: a restored account that ends again gets its own.
	if _, err := super.Exec(f.ctx, `UPDATE ctrlz.analytics_purges SET raised_at = now() - interval '60 days', masked_at = now(), done_at = now() WHERE tenant_id = $1`, f.A.Tenant); err != nil {
		t.Fatal(err)
	}
	open(f.A.Tenant)
	if rows(f.A.Tenant) != 2 {
		t.Fatalf("a purge of an earlier ending stood in for this one: %d rows, want 2", rows(f.A.Tenant))
	}
	// An account brought back after the worker read its list gets no purge (catches: the condition on 'deleting' removed from the insert,
	// which would erase the analytics of an account that is active again).
	if _, err := super.Exec(f.ctx, `DELETE FROM ctrlz.analytics_purges WHERE tenant_id = $1`, f.A.Tenant); err != nil {
		t.Fatal(err)
	}
	if _, err := super.Exec(f.ctx, `UPDATE ctrlz.tenants SET status = 'active', deleted_at = NULL WHERE id = $1`, f.A.Tenant); err != nil {
		t.Fatal(err)
	}
	open(f.A.Tenant)
	if rows(f.A.Tenant) != 0 || rows(f.B.Tenant) != 1 {
		t.Fatalf("after A was brought back: A has %d purge rows (want 0), B has %d (want 1)", rows(f.A.Tenant), rows(f.B.Tenant))
	}
}

// The pass reads only the purges raised since the erasure was requested (P7B2F-r3-1). Tenant A was ended before, its account purge is done
// and the 30-day sweep has not removed it, and an admin restore and a second ending gave it a new erasure: the old row is not the new
// record's evidence. Tenant B has the same new erasure and a purge raised after it, which counts, and A's old row never reaches B.
func TestTheAnalyticsPassIgnoresThePurgeOfAnEarlierEnding(t *testing.T) {
	f := newFixture(t)
	worker := f.db.Store(f.ctx, t, store.RoleWorker)
	super := f.superConn(t)
	if _, err := super.Exec(f.ctx, `DELETE FROM ctrlz.account_erasures WHERE tenant_id IN ($1, $2)`, f.A.Tenant, f.B.Tenant); err != nil {
		t.Fatal(err)
	}
	if _, err := super.Exec(f.ctx, `DELETE FROM ctrlz.analytics_purges WHERE tenant_id IN ($1, $2)`, f.A.Tenant, f.B.Tenant); err != nil {
		t.Fatal(err)
	}
	if _, err := super.Exec(f.ctx, `INSERT INTO ctrlz.analytics_purges (tenant_id, scope, before_ts, reason, raised_at, masked_at, done_at)
		VALUES ($1, 'all', now(), 'account', now() - interval '10 days', now() - interval '9 days', now() - interval '9 days')`, f.A.Tenant); err != nil {
		t.Fatal(err)
	}
	for _, tenant := range []uuid.UUID{f.A.Tenant, f.B.Tenant} {
		if _, err := super.Exec(f.ctx, `INSERT INTO ctrlz.account_erasures (tenant_id, requested_by, keep_analytics, nodes_cleared_at, purged_at)
			VALUES ($1, 'user', false, now(), now())`, tenant); err != nil {
			t.Fatal(err)
		}
	}
	stamped := func(tenant uuid.UUID, column string) int {
		return f.count(t, `SELECT count(*) FROM ctrlz.account_erasures WHERE tenant_id = $1 AND `+column+` IS NOT NULL`, tenant)
	}
	pass := func(want int) {
		t.Helper()
		f.global(t, worker, func(g store.GlobalTx) {
			if n, err := g.ErasuresAnalyticsStamp(time.Now(), 10); err != nil || n != want {
				t.Fatalf("the pass touched %d rows (%v), want %d", n, err, want)
			}
		})
	}
	pass(0)
	if stamped(f.A.Tenant, "analytics_masked_at") != 0 || stamped(f.A.Tenant, "done_at") != 0 {
		t.Fatal("the done purge of an earlier ending stamped the new erasure of A")
	}
	// B's purge of this ending masks: B moves, A still does not.
	if _, err := super.Exec(f.ctx, `INSERT INTO ctrlz.analytics_purges (tenant_id, scope, before_ts, reason, raised_at, masked_at)
		VALUES ($1, 'all', now(), 'account', now(), now())`, f.B.Tenant); err != nil {
		t.Fatal(err)
	}
	pass(1)
	if stamped(f.B.Tenant, "analytics_masked_at") != 1 || stamped(f.B.Tenant, "done_at") != 0 || stamped(f.A.Tenant, "analytics_masked_at") != 0 {
		t.Fatal("B's purge of this ending was not read, or A was stamped by it")
	}
	// A's own purge of this ending masks and finishes: now A moves, and the old row does not make it finish early or late.
	if _, err := super.Exec(f.ctx, `INSERT INTO ctrlz.analytics_purges (tenant_id, scope, before_ts, reason, raised_at, masked_at)
		VALUES ($1, 'all', now(), 'account', now(), now())`, f.A.Tenant); err != nil {
		t.Fatal(err)
	}
	pass(1)
	if stamped(f.A.Tenant, "analytics_masked_at") != 1 || stamped(f.A.Tenant, "done_at") != 0 {
		t.Fatal("A's purge of this ending masked, so A is masked and not done")
	}
}
