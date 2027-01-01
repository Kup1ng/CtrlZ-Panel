package tracetest

import (
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/authtest"
	wa "github.com/Kup1ng/CtrlZ-Panel/internal/worker/analytics"
)

// TestPurgeTakesTheAnnouncementsOfTheErasedAccountOnly (p7-admin-ops 5.5, ADMIN-API-1) runs the worker's TenantPurge over Postgres, as the
// worker's role and under the lock-order guard of the store, with two tenants. A purge that a hold refuses keeps every announcement; the
// purge that deletes the tenant takes the ones written to it, in the same transaction, and nothing else. It needs no ClickHouse.
//
// It fails when the delete is taken out of TenantPurge (the erased account's rows stay), when it runs before the hold is known (the held
// account loses them), when both of its statements lose the tenant (the other account's row goes), and when announcements rank below
// what the purge holds again (the guard refuses the statement and the purge answers an error). The audience clause beside the tenant has
// no mutation of its own: the check constraint announcements_audience_tenant gives a tenant_id to the 'tenant' audience alone.
func TestPurgeTakesTheAnnouncementsOfTheErasedAccountOnly(t *testing.T) {
	env := authtest.New(t, cluster)
	ctx := env.Ctx
	gone, kept := env.A, env.B
	st := wa.NewStore(env.Worker(t))

	// Two to the account that goes (one of them read by its user, so the delete has a child to reach), one to the other account, one to
	// everyone and one to a plan.
	env.Exec(t, `INSERT INTO ctrlz.announcements (audience, tenant_id, body) VALUES ('tenant', $1, 'perase-gone'), ('tenant', $1, 'perase-gone'), ('tenant', $2, 'perase-kept')`,
		gone.Tenant, kept.Tenant)
	env.Exec(t, `INSERT INTO ctrlz.announcements (audience, plan_id, body) SELECT 'plan', id, 'perase-plan' FROM ctrlz.plans WHERE is_default`)
	env.Exec(t, `INSERT INTO ctrlz.announcements (audience, body) VALUES ('all', 'perase-all')`)
	env.Exec(t, `INSERT INTO ctrlz.announcement_reads (tenant_id, announcement_id, user_id)
		SELECT $1::uuid, id, $2::uuid FROM ctrlz.announcements WHERE tenant_id = $1::uuid ORDER BY id LIMIT 1`, gone.Tenant, gone.User)
	left := func() (ofGone, others int) {
		env.Scan(t, `SELECT count(*) FILTER (WHERE body = 'perase-gone'), count(*) FILTER (WHERE body IN ('perase-kept', 'perase-plan', 'perase-all'))
			FROM ctrlz.announcements`, nil, &ofGone, &others)
		return ofGone, others
	}

	// The end of the account as far as worker_purge_tenant asks: deleting for eight days, past the grace of seven, past its sequence, with an
	// open erasure record.
	env.Exec(t, `UPDATE ctrlz.tenants SET status = 'deleting' WHERE id = $1`, gone.Tenant)
	env.Exec(t, `UPDATE ctrlz.tenants SET deleted_at = now() - interval '8 days', purge_seq = 1, admin_hold = true WHERE id = $1`, gone.Tenant)
	env.Exec(t, `INSERT INTO ctrlz.account_erasures (tenant_id, requested_by, keep_analytics) VALUES ($1, 'user', true)`, gone.Tenant)

	deleted, held, err := st.TenantPurge(ctx, gone.Tenant)
	if err != nil || deleted || !held {
		t.Fatalf("the purge of a held account: deleted=%v held=%v err=%v, want held and nothing deleted", deleted, held, err)
	}
	if g, o := left(); g != 2 || o != 3 {
		t.Fatalf("after a refused purge %d announcements of the held account and %d others are there, want 2 and 3", g, o)
	}

	env.Exec(t, `UPDATE ctrlz.tenants SET admin_hold = false WHERE id = $1`, gone.Tenant)
	deleted, held, err = st.TenantPurge(ctx, gone.Tenant)
	if err != nil || !deleted || held {
		t.Fatalf("the purge: deleted=%v held=%v err=%v", deleted, held, err)
	}
	if g, o := left(); g != 0 || o != 3 {
		t.Errorf("after the purge %d announcements of the erased account and %d others are there, want 0 and 3", g, o)
	}
	// The seed gives the account an older ending that is done (catalogtest/seed.go), so the row asked for is the one of this ending.
	var stamped bool
	env.Scan(t, `SELECT purged_at IS NOT NULL FROM ctrlz.account_erasures WHERE tenant_id = $1 ORDER BY requested_at DESC, id DESC LIMIT 1`, []any{gone.Tenant}, &stamped)
	if !stamped {
		t.Error("the erasure is not stamped as purged")
	}
}

// TestPurgeIsRolledBackWhenTheTracesRunDidNothing (p5-analytics 7.4, PERASE-S1-2): TenantPurge runs the traces purge and the purge of the
// tenant in two transactions. When an admin lifts a hold between them the purge must not commit: the traces run did nothing, the numbers
// of the account go with its users, and no later run could delete an invite by them. The lift is made to happen at that very point by a
// stand-in under the function's name, which calls the real function (it answers for the held account) and only then lifts the hold.
//
// It fails when pgStore.TenantPurge goes on although the traces run did not run (the tenant is gone and the invite stays for good), when
// the function answers 0 again for a tenant that is not ready (the same), and when the rolled back purge is reported as done.
func TestPurgeIsRolledBackWhenTheTracesRunDidNothing(t *testing.T) {
	env := authtest.New(t, cluster)
	ctx := env.Ctx
	gone := env.A
	st := wa.NewStore(env.Worker(t))

	env.Exec(t, `INSERT INTO ctrlz.invites (token_hash, phone_e164, expires_at)
		SELECT sha256('perase-lifted'::bytea), phone_e164, now() + interval '1 day' FROM ctrlz.users WHERE tenant_id = $1 ORDER BY id LIMIT 1`, gone.Tenant)
	env.Exec(t, `UPDATE ctrlz.tenants SET status = 'deleting' WHERE id = $1`, gone.Tenant)
	env.Exec(t, `UPDATE ctrlz.tenants SET deleted_at = now() - interval '8 days', purge_seq = 1, admin_hold = true WHERE id = $1`, gone.Tenant)
	env.Exec(t, `INSERT INTO ctrlz.account_erasures (tenant_id, requested_by, keep_analytics) VALUES ($1, 'user', true)`, gone.Tenant)

	env.Exec(t, `ALTER FUNCTION ctrlz_fn.worker_purge_tenant_traces(uuid) RENAME TO perase_real_traces`)
	env.Exec(t, `CREATE FUNCTION ctrlz_fn.worker_purge_tenant_traces(p_id uuid) RETURNS integer
		LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
		DECLARE n integer;
		BEGIN
		  n := ctrlz_fn.perase_real_traces(p_id);
		  UPDATE ctrlz.tenants SET admin_hold = false WHERE id = p_id AND admin_hold;
		  RETURN n;
		END $$`)
	env.Exec(t, `GRANT EXECUTE ON FUNCTION ctrlz_fn.worker_purge_tenant_traces(uuid) TO ctrlz_worker`)

	left := func() (tenants, invites int) {
		env.Scan(t, `SELECT (SELECT count(*) FROM ctrlz.tenants WHERE id = $1),
			(SELECT count(*) FROM ctrlz.invites WHERE token_hash = sha256('perase-lifted'::bytea))`, []any{gone.Tenant}, &tenants, &invites)
		return tenants, invites
	}

	deleted, held, err := st.TenantPurge(ctx, gone.Tenant)
	if err == nil || deleted || held {
		t.Fatalf("a purge whose traces run did nothing: deleted=%v held=%v err=%v, want an error and nothing deleted", deleted, held, err)
	}
	if n, inv := left(); n != 1 || inv != 1 {
		t.Fatalf("after the rolled back purge there are %d tenants and %d invites, want 1 and 1", n, inv)
	}
	// The next run does both steps: the hold is off before its first transaction.
	deleted, held, err = st.TenantPurge(ctx, gone.Tenant)
	if err != nil || !deleted || held {
		t.Fatalf("the next run: deleted=%v held=%v err=%v", deleted, held, err)
	}
	if n, inv := left(); n != 0 || inv != 0 {
		t.Errorf("after the next run there are %d tenants and %d invites, want 0 and 0", n, inv)
	}
}
