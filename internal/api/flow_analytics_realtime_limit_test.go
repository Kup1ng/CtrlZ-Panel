package api

import "testing"

// T-336 and T-564 (p5-analytics 8.3, p7-admin-ops 7.2): a tenant's own max_realtime_sessions decides its Real-Time places, through the
// reader the api really runs. The store proves the own value reaches AnalyticsAccessRow.MaxRealtime (TestAnOwnRealtimeLimitDecides
// AnalyticsAccessMaxRealtime), and the stream tests prove the 409 through the route, but those install a fake reader whose LoadAccess returns a
// hand-built Access, so analytics.StoreDirectory.Access (MaxRealtime: row.MaxRealtime) and Reader.LoadAccess never ran with an own value.
// This test leaves the default port in place (newFrig with no analytics and no ClickHouse), so the value goes Postgres -> tenant_plan() ->
// StoreDirectory -> Reader.LoadAccess -> the route, for two tenants on one plan.
//
// Without ClickHouse a stream that is admitted ends at its first statement: TailHead runs before the headers and answers 503
// analytics_unavailable, and the place is given back on that way out. So "admitted" is that 503 and "refused" is the 409 realtime_limit, which
// the route returns before it reads anything. The two codes tell the cases apart because admission (Stream) comes first in
// StreamAnalyticsLogs, right after LoadAccess.
func TestAnOwnRealtimeLimitDecidesTheStatusMaxAndTheStreamAdmission(t *testing.T) {
	f := newFrig(t, frigOpts{})
	A, B := f.env.A, f.env.B

	var plan, planB int
	var samePlan bool
	f.env.Scan(t, `SELECT p.max_realtime_sessions FROM ctrlz.plans p JOIN ctrlz.tenants t ON t.plan_id = p.id WHERE t.id = $1`, []any{A.Tenant}, &plan)
	f.env.Scan(t, `SELECT p.max_realtime_sessions FROM ctrlz.plans p JOIN ctrlz.tenants t ON t.plan_id = p.id WHERE t.id = $1`, []any{B.Tenant}, &planB)
	f.env.Scan(t, `SELECT (SELECT plan_id FROM ctrlz.tenants WHERE id = $1) = (SELECT plan_id FROM ctrlz.tenants WHERE id = $2)`, []any{A.Tenant, B.Tenant}, &samePlan)
	// An own value below the plan's and above 0, so that the own value, 0 and the plan's number are three different answers.
	if !samePlan || plan != planB || plan < 2 || plan+2 > 20 {
		t.Fatalf("the seed gives plan limits %d and %d (same plan %v): the test needs one shared plan with 2 to 18 Real-Time places (the own column allows up to 20 and a step sets plan+2)", plan, planB, samePlan)
	}
	own := plan - 1
	setOwnNull := func() {
		t.Helper()
		f.env.Exec(t, `UPDATE ctrlz.tenant_entitlements SET max_realtime_sessions = NULL WHERE tenant_id = $1`, A.Tenant)
	}

	a := f.makeSession(A.Tenant, A.User)
	b := f.makeSession(B.Tenant, B.User)
	status := func(c *client) (used, max int) {
		t.Helper()
		var st struct {
			Realtime struct {
				Used int `json:"used"`
				Max  int `json:"max"`
			} `json:"realtime"`
		}
		c.get("/analytics/status").want(200, "").json(&st)
		return st.Realtime.Used, st.Realtime.Max
	}
	// check reads the status of both tenants at one step. B never has an own value here, so it keeps the plan's number whatever is done to A,
	// and nobody holds a place: a refused or failed stream gives nothing to count.
	check := func(step string, wantA int) {
		t.Helper()
		if used, max := status(a); max != wantA || used != 0 {
			t.Errorf("%s: A's status realtime is used %d max %d, want used 0 max %d", step, used, max, wantA)
		}
		if used, max := status(b); max != plan || used != 0 {
			t.Errorf("%s: B's status realtime is used %d max %d, want used 0 max %d (its plan's)", step, used, max, plan)
		}
	}
	// admitted says whether the stream of c got past admission (the 503 of the missing ClickHouse) or met the 409 of a place that is not there.
	admitted := func(step, who string, c *client, want bool) {
		t.Helper()
		r := c.get("/analytics/logs/stream")
		wantStatus, wantCode := 409, "realtime_limit"
		if want {
			wantStatus, wantCode = 503, "analytics_unavailable"
		}
		if r.Code != wantStatus || r.code() != wantCode {
			t.Errorf("%s: %s's stream got %d %s, want %d %s", step, who, r.Code, r.code(), wantStatus, wantCode)
		}
	}

	// No own value: the plan decides for both.
	check("no own value", plan)
	admitted("no own value", "A", a, true)
	admitted("no own value", "B", b, true)

	// An own value below the plan's decides for A alone. It fails when StoreDirectory.Access drops MaxRealtime (A and B read 0), when
	// tenant_plan() reads the plan column first (A reads the plan's), and when A's value leaks to B (B reads own).
	// Only check(...), the status max, tells own from plan-1 here: a single stream takes one place and is admitted at either limit, so
	// the admitted(...) calls in this step add nothing beyond the no-own-value step. A held stream at own would need ClickHouse.
	setOwnLimit(f, "max_realtime_sessions", A.Tenant, own)
	check("own value below the plan", own)
	admitted("own value below the plan", "A", a, true)
	admitted("own value below the plan", "B", b, true)

	// An own value ABOVE the plan's still decides for A (COALESCE(own, plan), not a cap by the plan; the column allows 0 to 20, see 0003 and
	// 0139 in migrations/postgres/src). It fails when tenant_plan() takes LEAST(own, plan) for this column (A reads the plan's number), and
	// when A's value leaks to B (B reads plan+2). A's stream is admitted at the larger limit as at the others.
	setOwnLimit(f, "max_realtime_sessions", A.Tenant, plan+2)
	check("own value above the plan", plan+2)
	admitted("own value above the plan", "A", a, true)
	admitted("own value above the plan", "B", b, true)

	// An own 0 is a limit of 0 and closes Real-Time for A: 409 for A, B is served as before. It fails when 0 is treated as unset (the
	// status says the plan's number and the stream is admitted), and when the zero reaches B (its stream is a 409).
	setOwnLimit(f, "max_realtime_sessions", A.Tenant, 0)
	check("own 0", 0)
	admitted("own 0", "A", a, false)
	admitted("own 0", "B", b, true)
	// The refusal holds nothing: another try is the same answer and the status still counts no place.
	admitted("own 0, again", "A", a, false)
	check("own 0, after the refusals", 0)

	// NULL gives the plan back: A is admitted again and is as B.
	setOwnNull()
	check("own cleared to NULL", plan)
	admitted("own cleared to NULL", "A", a, true)
	admitted("own cleared to NULL", "B", b, true)

	// The same in the other direction for tenant B, so that the test does not pass by luck of which tenant is first: B's own 0 closes B, A is
	// served with its plan.
	setOwnLimit(f, "max_realtime_sessions", B.Tenant, 0)
	admitted("B own 0", "B", b, false)
	admitted("B own 0", "A", a, true)
	if _, max := status(b); max != 0 {
		t.Errorf("B own 0: B's status max %d, want 0", max)
	}
	if _, max := status(a); max != plan {
		t.Errorf("B own 0: A's status max %d, want the plan's %d", max, plan)
	}
}
