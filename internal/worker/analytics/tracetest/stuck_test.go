package tracetest

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/authtest"
	wa "github.com/Kup1ng/CtrlZ-Panel/internal/worker/analytics"
)

// TestAMutationThatNeverEndsOnTheRealServer (T-405; p5-analytics 7.3, 11.5 item 10) stops the merges of one rollup on the real
// server, so its mutations stay unfinished and give no reason, which is the state no fake can vouch for: whether a stopped table
// shows in system.mutations to the janitor's user at all, and whether the DELETE itself returns, are the server's to say. Tenant
// `gone` ends its account without keeping its analytics, `kept` clears the raw log of one Endpoint.
//
// What has to hold while the mutation hangs: the night ends, the six other tables lose gone's rows, kept's Clear (which has no work on
// the stuck table) is closed, the erasure does not say that the data is removed, and the admin gets purge_backlog and, past 47 days,
// erasure_overdue. After the merges run again the next night closes the purge and the erasure is stamped, with nothing done by hand.
//
// It fails when waitFree has no bound of its own (the night runs until the test's context ends), when the janitor's user does not see
// the mutation (the purge is closed although the rows are there), when a purge with a stuck table is closed, and when the backlog is
// not asked after a night that gave a table up.
func TestAMutationThatNeverEndsOnTheRealServer(t *testing.T) {
	env := authtest.New(t, cluster)
	lab := startCHLab(t)
	ctx, cancel := context.WithTimeout(env.Ctx, 5*time.Minute)
	defer cancel()
	gone, kept := env.A, env.B
	st := wa.NewStore(env.Worker(t))
	const stuck = "agg_category"

	lab.seed(gone.Tenant, gone.Endpoint, gone.Profile, gone.Profile2, 1)
	lab.seed(kept.Tenant, kept.Endpoint, kept.Profile, kept.Profile2, 2)
	goneBefore, keptBefore := lab.readable(gone.Tenant), lab.readable(kept.Tenant)
	for _, tb := range chTables() {
		if goneBefore[tb] == 0 || keptBefore[tb] == 0 {
			t.Fatalf("ClickHouse %s holds no row of a tenant: the check of its removal would be blind", tb)
		}
	}

	// The open purges of the seed would name rows of the same half hour as the ones above.
	env.Exec(t, `UPDATE ctrlz.analytics_purges SET before_ts = now() - interval '400 days'`)
	// The end of gone's account, asked for 48 days ago and its purge raised 36 days ago, which is past both alerts' ages.
	env.Exec(t, `UPDATE ctrlz.tenants SET status = 'deleting' WHERE id = $1`, gone.Tenant)
	env.Exec(t, `UPDATE ctrlz.tenants SET deleted_at = now() - interval '8 days', purge_seq = 1 WHERE id = $1`, gone.Tenant)
	env.Exec(t, `INSERT INTO ctrlz.account_erasures (tenant_id, requested_at, requested_by, keep_analytics) VALUES ($1, now() - interval '48 days', 'user', false)`, gone.Tenant)
	if err := st.AccountPurgeOpen(ctx, gone.Tenant, time.Now().Add(24*time.Hour), time.Now().Add(-36*24*time.Hour)); err != nil {
		t.Fatalf("open the account purge: %v", err)
	}
	if deleted, held, err := st.TenantPurge(ctx, gone.Tenant); err != nil || !deleted || held {
		t.Fatalf("the purge of the account: deleted=%v held=%v err=%v", deleted, held, err)
	}
	env.Exec(t, `INSERT INTO ctrlz.analytics_purges (tenant_id, endpoint_id, scope, before_ts, reason) VALUES ($1, $2, 'raw', now() + interval '1 minute', 'clear')`,
		kept.Tenant, kept.Endpoint)

	chJan, err := wa.Connect(lab.addr, "ctrlz_janitor", lab.pw["janitor"], nil)
	if err != nil {
		t.Fatal(err)
	}
	jan, err := wa.New(wa.Config{Store: st, CH: chJan, Log: quiet(), Holder: "t405", Poll: 100 * time.Millisecond, StuckAfter: 20 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	// The mask pass takes a rewrite out of its count only on this answer, so the real server's refusal must read as one.
	if err := chJan.Exec(ctx, "ALTER TABLE ctrlz.no_such_table APPLY DELETED MASK"); !errors.Is(err, wa.ErrRefused) {
		t.Fatalf("a statement the server refuses ended with %v, want ErrRefused", err)
	}
	migrator := lab.connAs("migrator")
	if err := migrator.Exec(ctx, "SYSTEM STOP MERGES ctrlz."+stuck); err != nil {
		t.Fatalf("stop merges: %v", err)
	}

	closed := func() (account, raw bool) {
		env.Scan(t, `SELECT (SELECT masked_at IS NOT NULL FROM ctrlz.analytics_purges WHERE tenant_id = $1 AND reason = 'account'),
			(SELECT masked_at IS NOT NULL FROM ctrlz.analytics_purges WHERE tenant_id = $2 AND reason = 'clear' AND scope = 'raw')`,
			[]any{gone.Tenant, kept.Tenant}, &account, &raw)
		return account, raw
	}
	// The seed holds an older ending of the account that is done, so the open one is this test's.
	stamped := func() (analytics bool) {
		env.Scan(t, `SELECT analytics_masked_at IS NOT NULL FROM ctrlz.account_erasures WHERE tenant_id = $1 AND purged_at IS NOT NULL AND done_at IS NULL`,
			[]any{gone.Tenant}, &analytics)
		return analytics
	}

	if err := jan.Night(ctx); err == nil || ctx.Err() != nil {
		t.Fatalf("the night with a stuck table ended with %v (test context: %v), want an error well inside the test's time", err, ctx.Err())
	}
	after := lab.readable(gone.Tenant)
	for _, tb := range chTables() {
		if tb != stuck && after[tb] != 0 {
			t.Errorf("ClickHouse %s still shows %d rows of the deleted tenant: the stuck %s held another table", tb, after[tb], stuck)
		}
	}
	if account, raw := closed(); account || !raw {
		t.Errorf("after the stuck night the account purge closed=%v (want false) and the other tenant's raw Clear closed=%v (want true)", account, raw)
	}
	if err := jan.ErasureStep(ctx); err != nil {
		t.Fatalf("the erasure step: %v", err)
	}
	if stamped() {
		t.Error("the erasure says the analytics are removed while a mutation of them has not run")
	}
	for _, kind := range []wa.AlertKind{wa.AlertPurgeBacklog, wa.AlertErasureOverdue} {
		var n int
		env.Scan(t, `SELECT count(*) FROM ctrlz.alerts WHERE kind = $1`, []any{string(kind)}, &n)
		if n != 1 {
			t.Errorf("%d alerts of kind %s after the stuck night, want 1", n, kind)
		}
	}
	keptAfter := lab.readable(kept.Tenant)
	for _, tb := range chTables() {
		want := keptBefore[tb]
		if tb == "dns_raw" {
			want = 0
		}
		if keptAfter[tb] != want {
			t.Errorf("ClickHouse %s of the other tenant: %d rows, want %d", tb, keptAfter[tb], want)
		}
	}

	if err := migrator.Exec(ctx, "SYSTEM START MERGES ctrlz."+stuck); err != nil {
		t.Fatalf("start merges: %v", err)
	}
	if err := jan.Night(ctx); err != nil {
		t.Fatalf("the night after the merges run again: %v", err)
	}
	if n := lab.readable(gone.Tenant)[stuck]; n != 0 {
		t.Errorf("ClickHouse %s still shows %d rows of the deleted tenant after the merges ran again", stuck, n)
	}
	if account, _ := closed(); !account {
		t.Error("the account purge is not closed by the next night")
	}
	if err := jan.ErasureStep(ctx); err != nil {
		t.Fatalf("the erasure step: %v", err)
	}
	if !stamped() {
		t.Error("the erasure is not stamped once the purge is closed")
	}
}
