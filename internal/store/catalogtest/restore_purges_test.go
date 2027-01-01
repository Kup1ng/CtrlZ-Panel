package catalogtest_test

import (
	"fmt"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/restore"
	"github.com/Kup1ng/CtrlZ-Panel/internal/testpg"
)

// TestReopenPurgesOnTheRealSchema is the database case of the purge cutoff (p7-admin-ops 9.6 step 9, 13.4 item 3, 9.13 item 18): the statement of the restore runs
// as the superuser on a migrated database, against the partial unique index analytics_purges_open_uq. A purge masked after the cutoff is reopened, one masked
// before it and one masked at the cutoff are left, two rows of one key are reopened one at a time (the unique index raises nothing), a key that already has an
// open row is not reopened, tenants judge their rows alone (the same key in both is no conflict), and an erased tenant without keep_analytics whose masking is
// NULL or after the cutoff gets one `account` purge. It runs on GitHub (D69). Mutations: dropping the NOT EXISTS tie-break makes the two same-key rows fail on the
// unique index; testing `>=` for `>` reopens the row at the cutoff; dropping the INSERT leaves the erased tenants without a purge.
func TestReopenPurgesOnTheRealSchema(t *testing.T) {
	c := testpg.Need(t, cluster)
	h := newHarness(t, c)
	cut := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	before, after := cut.Add(-time.Hour), cut.Add(time.Hour)
	h.exec("DELETE FROM ctrlz.analytics_purges")
	h.exec("DELETE FROM ctrlz.account_erasures")

	ep := uuid.New()
	type row struct {
		id            string
		tenant        any
		endpoint      any
		scope, reason string
		masked, done  any
		wantReopened  bool
		wantOpenAfter bool // the row ends open (masked_at NULL)
		applied       any
		name          string
		// wantUnsettled is a row that stays masked and loses applied_ts all the same: its 31 days have to start again (7.3).
		wantUnsettled bool
	}
	idOf := func(n int) string { return fmt.Sprintf("00000000-0000-7000-8000-%012d", n) }
	rows := []row{
		{name: "A masked before the cut", id: idOf(1), tenant: h.A.Tenant, scope: "all", reason: "clear", masked: before, done: before, wantReopened: false},
		{name: "A masked after the cut, with an endpoint", id: idOf(2), tenant: h.A.Tenant, endpoint: ep, scope: "raw", reason: "clear", masked: after, done: after, wantReopened: true},
		{name: "A masked exactly at the cut", id: idOf(3), tenant: h.A.Tenant, scope: "raw", reason: "retention", masked: cut, done: cut, wantReopened: false},
		{name: "A masked before and not done", id: idOf(4), tenant: h.A.Tenant, scope: "all", reason: "retention", masked: before, done: nil, wantReopened: true},
		{name: "A same key, higher id, masked after", id: idOf(5), tenant: h.A.Tenant, scope: "all", reason: "retention", masked: after, done: after, wantReopened: false},
		{name: "A key with an open row already", id: idOf(6), tenant: h.A.Tenant, scope: "all", reason: "account", masked: after, done: after, wantReopened: false},
		{name: "A the open row of that key", id: idOf(7), tenant: h.A.Tenant, scope: "all", reason: "account", masked: nil, done: nil, applied: after, wantReopened: false, wantOpenAfter: true},
		// Open retention rows that the janitor has applied, after the cut and before it: a restored set may hold what either pass removed.
		{name: "A an open retention purge applied after the cut", id: idOf(10), tenant: h.A.Tenant, endpoint: uuid.New(), scope: "raw", reason: "retention", applied: after, wantOpenAfter: true},
		{name: "B an open retention purge applied before the cut", id: idOf(11), tenant: h.B.Tenant, scope: "all", reason: "retention", applied: before, wantOpenAfter: true},
		// Tenant B holds the same key as A's row 2: the tenants are judged alone, so B's row reopens as well, and B's row before the cut stays.
		{name: "B same key as A row 2, masked after", id: idOf(8), tenant: h.B.Tenant, endpoint: ep, scope: "raw", reason: "clear", masked: after, done: after, wantReopened: true},
		{name: "B masked before the cut", id: idOf(9), tenant: h.B.Tenant, scope: "all", reason: "clear", masked: before, done: before, wantReopened: false},
		// A Clear that waits out its 31 days behind a newer open one of its key: it can not reopen, and what it recorded of the old disk goes.
		{name: "B masked and not done behind an open row", id: idOf(12), tenant: h.B.Tenant, scope: "raw", reason: "clear", masked: before, applied: before, wantUnsettled: true},
		{name: "B the newer open row of that key", id: idOf(13), tenant: h.B.Tenant, scope: "raw", reason: "clear", wantOpenAfter: true},
	}
	for _, r := range rows {
		applied := r.applied
		if applied == nil {
			applied = r.masked // a masked row was applied when it was masked
		}
		h.exec(`INSERT INTO ctrlz.analytics_purges (tenant_id, id, endpoint_id, scope, before_ts, reason, masked_at, done_at, applied_ts)
		            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`, r.tenant, r.id, r.endpoint, r.scope, before, r.reason, r.masked, r.done, applied)
	}
	// Erased accounts: no keep_analytics and never masked, no keep and masked after the cut, no keep and masked before, keep_analytics, and an undone one.
	gone := map[string]uuid.UUID{"never masked": uuid.New(), "masked after": uuid.New(), "masked before": uuid.New(), "kept": uuid.New(), "undone": uuid.New()}
	ins := `INSERT INTO ctrlz.account_erasures (tenant_id, requested_by, keep_analytics, analytics_masked_at, undone_at) VALUES ($1, 'admin', $2, $3, $4)`
	h.exec(ins, gone["never masked"], false, nil, nil)
	h.exec(ins, gone["masked after"], false, after, nil)
	h.exec(ins, gone["masked before"], false, before, nil)
	h.exec(ins, gone["kept"], true, nil, nil)
	h.exec(ins, gone["undone"], false, nil, after)

	if _, err := h.super.Exec(h.ctx, restore.ReopenPurgesSQL(cut)); err != nil {
		t.Fatalf("the statement failed on the real schema: %v", err)
	}
	for _, r := range rows {
		var masked, done, applied *time.Time
		if err := h.super.QueryRow(h.ctx, "SELECT masked_at, done_at, applied_ts FROM ctrlz.analytics_purges WHERE id = $1", r.id).Scan(&masked, &done, &applied); err != nil {
			t.Fatalf("%s: %v", r.name, err)
		}
		reopened := masked == nil && done == nil && applied == nil
		switch {
		case r.wantOpenAfter:
			if masked != nil {
				t.Errorf("%s: an open row was changed", r.name)
			}
			if applied != nil {
				t.Errorf("%s: an open row keeps applied_ts, so the janitor would not remove again what the restored set holds", r.name)
			}
		case reopened != r.wantReopened:
			t.Errorf("%s: reopened=%v, want %v", r.name, reopened, r.wantReopened)
		}
		if !r.wantReopened && !r.wantOpenAfter && masked == nil {
			t.Errorf("%s: a row that should stay was changed", r.name)
		}
		if r.wantUnsettled && applied != nil {
			t.Errorf("%s: it keeps applied_ts, so it would be done 31 days after a night that judged another disk", r.name)
		}
	}
	// The unique index holds: one open row per key and tenant.
	var dup int
	if err := h.super.QueryRow(h.ctx, `SELECT count(*) FROM (SELECT 1 FROM ctrlz.analytics_purges WHERE masked_at IS NULL
	    GROUP BY tenant_id, endpoint_id, scope, reason HAVING count(*) > 1) d`).Scan(&dup); err != nil || dup != 0 {
		t.Errorf("a key has more than one open row: %d %v", dup, err)
	}
	// The erased accounts: a purge of reason account for the two that qualify, none for the others, and none twice.
	count := func(id uuid.UUID) int {
		var n int
		if err := h.super.QueryRow(h.ctx, "SELECT count(*) FROM ctrlz.analytics_purges WHERE tenant_id = $1 AND reason = 'account' AND scope = 'all' AND endpoint_id IS NULL AND masked_at IS NULL", id).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	for name, id := range gone {
		want := 0
		if name == "never masked" || name == "masked after" {
			want = 1
		}
		if got := count(id); got != want {
			t.Errorf("erased tenant %q: %d account purges, want %d", name, got, want)
		}
	}
	// A second run changes nothing and raises nothing.
	if _, err := h.super.Exec(h.ctx, restore.ReopenPurgesSQL(cut)); err != nil {
		t.Fatalf("the repeat failed: %v", err)
	}
	if got := count(gone["never masked"]); got != 1 {
		t.Errorf("the repeat made %d account purges for one erased tenant", got)
	}
}
