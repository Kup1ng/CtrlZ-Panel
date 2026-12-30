package catalogtest_test

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/Kup1ng/CtrlZ-Panel/internal/auth/audit"
	"github.com/Kup1ng/CtrlZ-Panel/internal/migrate"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
	"github.com/Kup1ng/CtrlZ-Panel/internal/testpg"
)

// chainSink writes an audit event the way the previous release left it in audit_log: the action, the target and the params of the product's own
// writer, so that the key names the migration reads are not a second copy made by this test. The chain hashes play no part in the backfill.
type chainSink struct {
	ctx   context.Context
	super *pgx.Conn
}

func (s chainSink) AuditAppend(e store.AuditEntry) (int64, error) {
	_, err := s.super.Exec(s.ctx, `INSERT INTO ctrlz.audit_log (at, action, target, params, entry_hash)
		VALUES ($1, $2, $3, $4::jsonb, sha256(convert_to(gen_random_uuid()::text, 'UTF8')))`, e.At, e.Action, e.Target, string(e.Params))
	return 0, err
}

// TestMigration0211GivesAWaitingAdminDeletionWhatItEnded (reviews ACCOUNT-S5-1, C5-5 and ACCJ-S2-2): the previous release also deleted suspended and held
// accounts, ended the holds and wrote nothing of it on the erasure row, and 0211 gives such a row 168 hours in which it can be taken back. The
// facts come from the audit log of that release. The database is taken to the state before 0211, the accounts are deleted as the previous
// release did, the rest is applied and the undo is asked. An erasure that release already finished gets the facts too, since the host's undo of
// it reads nothing else. Catches: the backfill dropped; a finished erasure left out; an older row of an account given the facts of its newest
// deletion; the status written as active for a suspended account;
// stop_dns ignored in either direction; a released Endpoint hold, a lifted suspension or a lifted claim taken as standing; what an earlier
// deletion had already ended put back; a user's own deletion rewritten; the rows of one account read for another.
func TestMigration0211GivesAWaitingAdminDeletionWhatItEnded(t *testing.T) {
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
	if _, err := migrate.UpTo(ctx, db, 210); err != nil {
		t.Fatal(err)
	}

	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := super.Exec(ctx, sql, args...); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
	act := func(ev audit.AdminEvent) {
		t.Helper()
		if _, err := audit.Admin(chainSink{ctx, super}, time.Now(), uuid.Nil, netip.Addr{}, ev); err != nil {
			t.Fatal(err)
		}
	}
	const why = audit.AdminReason("abuse")
	suspend := func(tn uuid.UUID, stop bool) { act(audit.TenantSuspend{Tenant: tn, Reason: why, StopDNS: stop}) }
	activate := func(tn uuid.UUID) { act(audit.TenantActivate{Tenant: tn, Reason: why}) }
	hold := func(tn, ep uuid.UUID, held bool) {
		act(audit.EndpointHold{Tenant: tn, EndpointID: ep, Held: held, Reason: why})
	}
	deleteAct := func(tn uuid.UUID) { act(audit.TenantDelete{Tenant: tn, Reason: why}) }

	account := func() uuid.UUID {
		id := uuid.New()
		exec(`INSERT INTO ctrlz.tenants (id, plan_id, status) SELECT $1, p.id, 'active' FROM ctrlz.plans p WHERE p.is_default`, id)
		return id
	}
	// waiting is the account as the previous release left it two hours after a deletion: the status, and an erasure row with none of the facts.
	waiting := func(tn uuid.UUID, by string) {
		t.Helper()
		// Two statements: the trigger that stamps a status moving into 'deleting' sets deleted_at to now().
		exec(`UPDATE ctrlz.tenants SET status = 'deleting' WHERE id = $1`, tn)
		exec(`UPDATE ctrlz.tenants SET deleted_at = now() - interval '2 hours', delete_analytics = false WHERE id = $1`, tn)
		exec(`INSERT INTO ctrlz.account_erasures (tenant_id, requested_by, keep_analytics) VALUES ($1, $2, true)`, tn, by)
	}

	held, running, lifted, again, own := account(), account(), account(), account(), account()
	kept, released, older := uuid.New(), uuid.New(), uuid.New()
	claim, liftedClaim, olderClaim := uuid.New(), uuid.New(), uuid.New()

	// Suspended with the DNS stopped, one Endpoint held, one held and released again, one claim suspended.
	suspend(held, true)
	hold(held, kept, true)
	hold(held, released, true)
	hold(held, released, false)
	act(audit.ClaimSuspend{Claim: claim, Tenant: held, Reason: why})
	// Suspended with the DNS left running.
	suspend(running, false)
	// Everything was lifted before the deletion.
	suspend(lifted, true)
	activate(lifted)
	act(audit.ClaimSuspend{Claim: liftedClaim, Tenant: lifted, Reason: why})
	act(audit.ClaimLift{Claim: liftedClaim, Tenant: lifted, Reason: why})
	// Deleted with every sanction, taken back by the previous release, which restored none, and deleted again.
	suspend(again, true)
	hold(again, older, true)
	act(audit.ClaimSuspend{Claim: olderClaim, Tenant: again, Reason: why})
	deleteAct(again)
	act(audit.TenantUndelete{Tenant: again, Reason: why})
	// The same history, and then the user's own deletion, which starts from an active account with no hold.
	suspend(own, true)
	deleteAct(own)
	act(audit.TenantUndelete{Tenant: own, Reason: why})

	for _, tn := range []uuid.UUID{held, running, lifted, again} {
		deleteAct(tn)
		waiting(tn, "admin")
	}
	waiting(own, "user")

	// Suspended, held, deleted and erased before the upgrade: the tenant row is gone and its erasure is done.
	purged, purgedEp := account(), uuid.New()
	suspend(purged, true)
	hold(purged, purgedEp, true)
	deleteAct(purged)
	exec(`INSERT INTO ctrlz.account_erasures (tenant_id, requested_by, keep_analytics, purged_at, done_at) VALUES ($1, 'admin', true, now(), now())`, purged)
	exec(`DELETE FROM ctrlz.tenants WHERE id = $1`, purged)
	// An account with an older finished row beside its waiting one: the audit log's newest deletion is the waiting row's alone.
	twice := account()
	exec(`INSERT INTO ctrlz.account_erasures (tenant_id, requested_by, keep_analytics, requested_at, purged_at, done_at)
		VALUES ($1, 'admin', true, now() - interval '30 days', now() - interval '29 days', now() - interval '29 days')`, twice)
	suspend(twice, true)
	deleteAct(twice)
	waiting(twice, "admin")

	if _, err := migrate.Up(ctx, db); err != nil {
		t.Fatalf("0211 on a database that holds waiting deletions: %v", err)
	}

	factsOf := func(where string, tn uuid.UUID) string {
		t.Helper()
		var facts string
		if err := super.QueryRow(ctx, `SELECT was_suspended::text || ',' || was_held::text || ',' || held_endpoint_ids::text || ',' || had_suspended_claim::text
			FROM ctrlz.account_erasures WHERE tenant_id = $1 AND `+where, tn).Scan(&facts); err != nil {
			t.Fatal(err)
		}
		return facts
	}
	for _, tc := range []struct {
		name, where, want string
		id                uuid.UUID
	}{
		{"erased before the upgrade", "done_at IS NOT NULL", "true,true,{" + purgedEp.String() + "},false", purged},
		{"an older row of an account deleted again", "done_at IS NOT NULL", "false,false,{},false", twice},
		{"its newest row", "done_at IS NULL", "true,true,{},false", twice},
	} {
		if got := factsOf(tc.where, tc.id); got != tc.want {
			t.Errorf("%s: the erasure row holds %q, want %q", tc.name, got, tc.want)
		}
	}

	for _, tc := range []struct {
		name  string
		id    uuid.UUID
		facts string
		after string
	}{
		{"suspended and held", held, "true,true,{" + kept.String() + "},true", "suspended/true"},
		{"suspended, DNS running", running, "true,false,{},false", "suspended/false"},
		{"lifted before the deletion", lifted, "false,false,{},false", "active/false"},
		{"ended by an earlier deletion", again, "false,false,{},false", "active/false"},
		{"the user's own", own, "false,false,{},false", "active/false"},
	} {
		if facts := factsOf("true", tc.id); facts != tc.facts {
			t.Errorf("%s: the erasure row holds %q, want %q", tc.name, facts, tc.facts)
		}
		tx, err := super.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		var outcome, after string
		if _, err := tx.Exec(ctx, `SELECT pg_catalog.set_config('ctrlz.tenant_id', $1, true)`, tc.id.String()); err != nil {
			t.Fatal(err)
		}
		if err := tx.QueryRow(ctx, `SELECT ctrlz_fn.admin_undo_delete()`).Scan(&outcome); err != nil {
			t.Fatal(err)
		}
		if err := tx.QueryRow(ctx, `SELECT status || '/' || admin_hold::text FROM ctrlz.tenants WHERE id = $1`, tc.id).Scan(&after); err != nil {
			t.Fatal(err)
		}
		if outcome != "ok" || after != tc.after {
			t.Errorf("%s: the undo answered %q and left %q, want ok and %q", tc.name, outcome, after, tc.after)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
	}
}
