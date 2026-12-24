package api

import (
	"strings"
	"testing"

	"github.com/google/uuid"
)

type planLimitDoc struct {
	Key    string  `json:"key"`
	Limit  int     `json:"limit"`
	Custom bool    `json:"custom"`
	Used   *int    `json:"used"`
	Per    *string `json:"per"`
}

type accountPlanDoc struct {
	Plan struct {
		Name        string `json:"name"`
		Description string `json:"description"`
	} `json:"plan"`
	Limits []planLimitDoc `json:"limits"`
}

// TestAccountPlan covers GET /account/plan (p7-admin-ops 7.4, T-564) with two tenants on two plans, each with a limit of its own: every answer
// holds the caller's plan, limits and counts and nothing of the other's.
func TestAccountPlan(t *testing.T) {
	f := newFrig(t, frigOpts{})
	A, B := f.env.A, f.env.B
	f.env.Exec(t, `INSERT INTO ctrlz.plans (name, description, is_default, max_profiles, max_endpoints, max_clients_per_endpoint, max_authorized_ips, max_api_tokens,
  max_rules_per_request, max_rules_per_profile, max_wildcards_per_profile, max_realtime_sessions, max_publishes_per_hour, max_ip_claims)
SELECT n, d, false, max_profiles, max_endpoints, max_clients_per_endpoint, max_authorized_ips, max_api_tokens, max_rules_per_request, max_rules_per_profile,
  max_wildcards_per_profile, max_realtime_sessions, max_publishes_per_hour, max_ip_claims
FROM ctrlz.plans, (VALUES ('Alpha plan', 'Alpha words'), ('Beta plan', 'Beta words')) v(n, d) WHERE is_default`)
	f.env.Exec(t, `UPDATE ctrlz.tenants SET plan_id = (SELECT id FROM ctrlz.plans WHERE name = 'Alpha plan') WHERE id = $1`, A.Tenant)
	f.env.Exec(t, `UPDATE ctrlz.tenants SET plan_id = (SELECT id FROM ctrlz.plans WHERE name = 'Beta plan') WHERE id = $1`, B.Tenant)
	f.env.Exec(t, `INSERT INTO ctrlz.tenant_entitlements (tenant_id, max_profiles) VALUES ($1, 3) ON CONFLICT (tenant_id) DO UPDATE SET max_profiles = 3`, A.Tenant)
	f.env.Exec(t, `INSERT INTO ctrlz.tenant_entitlements (tenant_id, max_endpoints) VALUES ($1, 2) ON CONFLICT (tenant_id) DO UPDATE SET max_endpoints = 2`, B.Tenant)
	// A's own publish limit (T-336), below the plan's 120: the number and the custom mark can only come from the own value, and B keeps its plan's.
	f.env.Exec(t, `UPDATE ctrlz.tenant_entitlements SET max_publishes_per_hour = 7 WHERE tenant_id = $1`, A.Tenant)

	a, b := f.client(), f.client()
	a.mustLogin(A.Phone, pwA)
	b.mustLogin(B.Phone, pwB)

	order := []string{"max_profiles", "max_endpoints", "max_clients_per_endpoint", "max_authorized_ips", "max_api_tokens", "max_rules_per_request",
		"max_rules_per_profile", "max_wildcards_per_profile", "max_realtime_sessions", "max_publishes_per_hour", "max_ip_claims", "max_log_rows_per_day"}
	read := func(c *client) (accountPlanDoc, string) {
		t.Helper()
		var doc accountPlanDoc
		r := c.get("/account/plan").want(200, "")
		r.json(&doc)
		return doc, string(r.Body)
	}
	da, rawA := read(a)
	db, rawB := read(b)

	if da.Plan.Name != "Alpha plan" || da.Plan.Description != "Alpha words" || db.Plan.Name != "Beta plan" || db.Plan.Description != "Beta words" {
		t.Fatalf("plans: %+v and %+v", da.Plan, db.Plan)
	}
	if strings.Contains(rawA, "Beta") || strings.Contains(rawB, "Alpha") {
		t.Fatal("an answer holds the other tenant's plan")
	}
	for who, d := range map[string]accountPlanDoc{"A": da, "B": db} {
		if len(d.Limits) != len(order) {
			t.Fatalf("%s: %d limits, want %d", who, len(d.Limits), len(order))
		}
		for i, l := range d.Limits {
			if l.Key != order[i] {
				t.Errorf("%s: limit %d is %s, want %s", who, i, l.Key, order[i])
			}
		}
	}
	byKey := func(d accountPlanDoc) map[string]planLimitDoc {
		m := map[string]planLimitDoc{}
		for _, l := range d.Limits {
			m[l.Key] = l
		}
		return m
	}
	ka, kb := byKey(da), byKey(db)
	if ka["max_profiles"].Limit != 3 || !ka["max_profiles"].Custom || kb["max_profiles"].Custom {
		t.Fatalf("max_profiles: A %+v, B %+v", ka["max_profiles"], kb["max_profiles"])
	}
	if kb["max_endpoints"].Limit != 2 || !kb["max_endpoints"].Custom || ka["max_endpoints"].Custom {
		t.Fatalf("max_endpoints: A %+v, B %+v", ka["max_endpoints"], kb["max_endpoints"])
	}
	if p := ka["max_publishes_per_hour"]; p.Limit != 7 || !p.Custom || kb["max_publishes_per_hour"].Custom || kb["max_publishes_per_hour"].Limit == 7 {
		t.Fatalf("max_publishes_per_hour: A %+v, B %+v", p, kb["max_publishes_per_hour"])
	}
	// The own publish limit read in three more states (T-336), each re-read through GET /account/plan, with B on its plan's number and not custom at
	// every step. The plan's number comes from the plan row, which the steps need apart from 0, 7 and 500.
	var planPublishes int
	f.env.Scan(t, `SELECT p.max_publishes_per_hour FROM ctrlz.plans p JOIN ctrlz.tenants t ON t.plan_id = p.id WHERE t.id = $1`, []any{A.Tenant}, &planPublishes)
	if planPublishes != 120 {
		t.Fatalf("the plan's publish limit is %d, want the seeded 120", planPublishes)
	}
	for _, step := range []struct {
		name       string
		sql        string
		limit      int
		wantCustom bool
	}{
		// Fails when 0 is treated as unset (Limit 120, not custom).
		{"own 0", `UPDATE ctrlz.tenant_entitlements SET max_publishes_per_hour = 0 WHERE tenant_id = $1`, 0, true},
		// Fails when NULL does not fall back to the plan (Limit stays 0), or the custom mark stays.
		{"own NULL", `UPDATE ctrlz.tenant_entitlements SET max_publishes_per_hour = NULL WHERE tenant_id = $1`, planPublishes, false},
		// Above the plan, inside the column's CHECK of 3600 (0139). Fails when tenant_plan() takes LEAST(own, plan) (Limit 120).
		{"own above the plan", `UPDATE ctrlz.tenant_entitlements SET max_publishes_per_hour = 500 WHERE tenant_id = $1`, 500, true},
	} {
		f.env.Exec(t, step.sql, A.Tenant)
		da2, _ := read(a)
		db2, _ := read(b)
		pa, pb := byKey(da2)["max_publishes_per_hour"], byKey(db2)["max_publishes_per_hour"]
		if pa.Limit != step.limit || pa.Custom != step.wantCustom {
			t.Errorf("%s: A's max_publishes_per_hour is %+v, want Limit %d Custom %v", step.name, pa, step.limit, step.wantCustom)
		}
		// Fails when A's own value leaks to B (B reads 0 or 500) or marks B custom.
		if pb.Limit != planPublishes || pb.Custom {
			t.Errorf("%s: B's max_publishes_per_hour is %+v, want Limit %d and not custom", step.name, pb, planPublishes)
		}
	}
	// The counts are the caller's own rows, counted as the caps count them.
	wantProfiles := f.count(`SELECT count(*) FROM ctrlz.profiles WHERE tenant_id = $1`, A.Tenant)
	wantEndpoints := f.count(`SELECT count(*) FROM ctrlz.endpoints WHERE tenant_id = $1`, A.Tenant)
	if ka["max_profiles"].Used == nil || *ka["max_profiles"].Used != wantProfiles || ka["max_endpoints"].Used == nil || *ka["max_endpoints"].Used != wantEndpoints {
		t.Fatalf("used: profiles %v endpoints %v, want %d and %d", ka["max_profiles"].Used, ka["max_endpoints"].Used, wantProfiles, wantEndpoints)
	}
	// A request is not stored, nothing enforces the publish limit and the hub counts log rows for each node, so none of the three has a
	// count; Real-Time counts the process's open streams.
	for _, k := range []string{"max_rules_per_request", "max_publishes_per_hour", "max_log_rows_per_day"} {
		if ka[k].Used != nil {
			t.Errorf("%s has a count", k)
		}
	}
	if ka["max_realtime_sessions"].Used == nil || *ka["max_realtime_sessions"].Used != 0 {
		t.Errorf("max_realtime_sessions used = %v", ka["max_realtime_sessions"].Used)
	}
	// A per-parent limit names the parent that holds the most; with no rule there is none.
	if p := ka["max_rules_per_profile"]; p.Used == nil || (*p.Used == 0) != (p.Per == nil) {
		t.Errorf("max_rules_per_profile: %+v", p)
	}
	// The route stores nothing and answers the same twice.
	if again, _ := read(a); len(again.Limits) != len(da.Limits) {
		t.Fatal("the second answer differs")
	}
	// No session is no answer.
	f.client().get("/account/plan").want(401, "session_expired")
}

// TestAccountPlanUsedIsEachLimitsOwnCount is 7.4 (T-564) for the number beside every limit: each count is read from rows this test makes, so a count
// that drifts from what its cap compares fails here. It runs through GET /account/plan with two tenants: A gets rows of every kind, B none, and B's
// numbers are the ones it had, in the same answer shape.
//
// What each cap counts (qAccountUsage, written in the terms of the statement that enforces the cap):
//   - max_authorized_ips: the manual addresses only, not the ones secure DNS or a DDNS host learned;
//   - max_api_tokens: every token row, a revoked one included, since the cap compares the table;
//   - max_ip_claims: every claim that is not released, a suspended one included;
//   - max_clients_per_endpoint: the manual clients of the one Endpoint that holds the most, named by `per`;
//   - max_rules_per_profile and max_wildcards_per_profile: of the one profile that holds the most, named by `per`; a wildcard is a subdomains or glob rule.
func TestAccountPlanUsedIsEachLimitsOwnCount(t *testing.T) {
	f := newFrig(t, frigOpts{})
	A, B := f.env.A, f.env.B
	a := f.makeSession(A.Tenant, A.User)
	b := f.makeSession(B.Tenant, B.User)
	read := func(c *client) map[string]planLimitDoc {
		t.Helper()
		var doc accountPlanDoc
		c.get("/account/plan").want(200, "").json(&doc)
		m := map[string]planLimitDoc{}
		for _, l := range doc.Limits {
			m[l.Key] = l
		}
		return m
	}
	b0 := read(b)

	// A second Endpoint with fewer manual clients than the seeded one, so `per` has to pick between two.
	quiet := f.newEndpoint(a, "quiet")
	exec := func(sql string, args ...any) { t.Helper(); f.env.Exec(t, sql, args...) }

	// Addresses: two manual and two learned by secure DNS. The seed holds one manual address.
	for i, src := range []string{"manual", "manual", "secure_dns", "secure_dns"} {
		exec(`INSERT INTO ctrlz.authorized_ips (tenant_id, endpoint_id, cidr, source) VALUES ($1, $2, $3::cidr, $4)`, A.Tenant, A.Endpoint, "192.0.2."+string(rune('1'+i))+"0/32", src)
	}
	// Tokens: two more rows, one of them revoked. The seed holds one.
	for i := 0; i < 2; i++ {
		exec(`INSERT INTO ctrlz.api_tokens (tenant_id, user_id, name, kind, token_hash, token_prefix, allowed_ips, expires_at, revoked_at)
		  VALUES ($1, $2, $3, 'read', sha256(convert_to(gen_random_uuid()::text, 'UTF8')), 'czt_u', '{}', now() + interval '30 days', CASE WHEN $4 THEN now() END)`,
			A.Tenant, A.User, "usage-"+string(rune('a'+i)), i == 1)
	}
	// Claims: a suspended one counts, a released one does not. The seed holds one active claim.
	for _, c := range []struct{ cidr, state string }{{"198.51.100.61/32", "suspended"}, {"198.51.100.62/32", "released"}} {
		exec(`INSERT INTO ctrlz.ip_claims (tenant_id, endpoint_id, cidr, state, proof_method, proven_at, source) VALUES ($1, $2, $3::cidr, $4, 'link', now(), 'link')`,
			A.Tenant, A.Endpoint, c.cidr, c.state)
	}
	// Clients: four manual and three automatic on the seeded Endpoint, two manual on the other one.
	for i := 1; i <= 4; i++ {
		exec(`INSERT INTO ctrlz.clients (tenant_id, endpoint_id, label, source) VALUES ($1, $2, $3, 'manual')`, A.Tenant, A.Endpoint, "m"+string(rune('0'+i)))
	}
	for i := 1; i <= 3; i++ {
		exec(`INSERT INTO ctrlz.clients (tenant_id, endpoint_id, label, source) VALUES ($1, $2, $3, 'auto')`, A.Tenant, A.Endpoint, "auto"+string(rune('0'+i)))
	}
	for i := 1; i <= 2; i++ {
		exec(`INSERT INTO ctrlz.clients (tenant_id, endpoint_id, label, source) VALUES ($1, $2, $3, 'manual')`, A.Tenant, uuid.MustParse(quiet), "q"+string(rune('0'+i)))
	}
	// Rules: profile "two" gets five, three of them wildcards; profile "one" keeps its one seeded rule and gets
	// two plain ones. "two" holds the most of both.
	for _, r := range []struct {
		profile   uuid.UUID
		key, kind string
	}{
		{A.Profile2, "p1.example.test", "domain"}, {A.Profile2, "s1.example.test", "subdomains"}, {A.Profile2, "s2.example.test", "subdomains"},
		{A.Profile2, "g*.example.test", "glob"}, {A.Profile2, "d2.example.test", "domain"},
		{A.Profile, "o1.example.test", "domain"}, {A.Profile, "o2.example.test", "domain"},
	} {
		exec(`INSERT INTO ctrlz.rules (tenant_id, profile_id, rule_key, match_kind, action) VALUES ($1, $2, $3, $4, 'block')`, A.Tenant, r.profile, r.key, r.kind)
	}

	got := read(a)
	want := []struct {
		key  string
		used int
		per  string
	}{
		{"max_profiles", 2, ""},
		{"max_endpoints", 2, ""}, // the seeded Endpoint and "quiet"
		{"max_authorized_ips", 3, ""},
		{"max_api_tokens", 3, ""},
		{"max_ip_claims", 2, ""},
		{"max_clients_per_endpoint", 4, "laptop"},
		{"max_rules_per_profile", 5, "two"},
		{"max_wildcards_per_profile", 3, "two"},
		{"max_realtime_sessions", 0, ""},
	}
	for _, w := range want {
		l := got[w.key]
		if l.Used == nil || *l.Used != w.used {
			t.Errorf("%s: used = %v, want %d", w.key, l.Used, w.used)
		}
		if (w.per == "") != (l.Per == nil) || (l.Per != nil && *l.Per != w.per) {
			t.Errorf("%s: per = %v, want %q", w.key, l.Per, w.per)
		}
	}
	// A request is not stored and nothing enforces the publish limit: neither has a count (7.3).
	for _, k := range []string{"max_rules_per_request", "max_publishes_per_hour"} {
		if got[k].Used != nil {
			t.Errorf("%s has a count of %d", k, *got[k].Used)
		}
	}
	// Two tenants: nothing A made reached B's numbers.
	b1 := read(b)
	for k, l := range b0 {
		if (l.Used == nil) != (b1[k].Used == nil) || (l.Used != nil && *l.Used != *b1[k].Used) {
			t.Errorf("B's %s moved from %v to %v with A's rows", k, l.Used, b1[k].Used)
		}
	}
}

// TestAccountPlanOwnLimitAboveThePlanForEveryLimit is T-336 for the one property the below-the-plan and zero cases cannot tell apart: an own value
// ABOVE the plan's decides, for each of the twelve limits. A and B sit on two copies of the default plan, so B's number is A's plan's number; A gets
// an own value of the plan's plus one, one limit at a time (so a crossed column shows too), and GET /account/plan answers for A that limit with the
// own value and the custom mark, every other limit on the plan's number and not custom, and for B everything on the plan's number, not custom.
//
// Mutations: a per-column LEAST(own, plan) in ctrlz_fn.tenant_plan() fails that column's step (A reads the plan's number, not custom-looking
// own+1); for max_ip_claims, which tenant_plan() also reads for this answer, the same. A's own value leaking to B (a join that drops the tenant,
// or a plan row shared) fails the B check of every step with plan+1.
func TestAccountPlanOwnLimitAboveThePlanForEveryLimit(t *testing.T) {
	f := newFrig(t, frigOpts{})
	A, B := f.env.A, f.env.B
	f.planFor(A.Tenant, "Alpha plan", nil)
	f.planFor(B.Tenant, "Beta plan", nil)

	order := []string{"max_profiles", "max_endpoints", "max_clients_per_endpoint", "max_authorized_ips", "max_api_tokens", "max_rules_per_request",
		"max_rules_per_profile", "max_wildcards_per_profile", "max_realtime_sessions", "max_publishes_per_hour", "max_ip_claims", "max_log_rows_per_day"}
	// The column's CHECK maximum (0003, 0139 and 0215; max_rules_per_profile since 0070 and 0074): an own value above the plan has to fit under it too.
	maxima := map[string]int{"max_profiles": 1000, "max_endpoints": 10000, "max_clients_per_endpoint": 10000, "max_authorized_ips": 800,
		"max_api_tokens": 100, "max_rules_per_request": 10000, "max_rules_per_profile": 10000, "max_wildcards_per_profile": 10000,
		"max_realtime_sessions": 20, "max_publishes_per_hour": 3600, "max_ip_claims": 256, "max_log_rows_per_day": 500_000_000}
	planOf := map[string]int{}
	for _, key := range order {
		// The columns are the twelve above, never input.
		v := f.count(`SELECT ` + key + ` FROM ctrlz.plans WHERE name = 'Alpha plan'`)
		if v+1 > maxima[key] {
			// The plan already sits at the maximum: lower it on both copies, so plan+1 is the largest own value the column takes.
			v = maxima[key] - 1
			f.env.Exec(t, `UPDATE ctrlz.plans SET `+key+` = $1 WHERE name IN ('Alpha plan', 'Beta plan')`, v)
		}
		planOf[key] = v
	}
	nulls := make([]string, len(order))
	for i, key := range order {
		nulls[i] = key + " = NULL"
	}
	clearOwn := func(tenant any) {
		f.env.Exec(t, `INSERT INTO ctrlz.tenant_entitlements (tenant_id) VALUES ($1) ON CONFLICT (tenant_id) DO UPDATE SET `+strings.Join(nulls, ", "), tenant)
	}
	a, b := f.client(), f.client()
	a.mustLogin(A.Phone, pwA)
	b.mustLogin(B.Phone, pwB)
	read := func(c *client) map[string]planLimitDoc {
		t.Helper()
		var doc accountPlanDoc
		c.get("/account/plan").want(200, "").json(&doc)
		m := map[string]planLimitDoc{}
		for _, l := range doc.Limits {
			m[l.Key] = l
		}
		return m
	}
	clearOwn(A.Tenant)
	clearOwn(B.Tenant)
	for _, key := range order {
		clearOwn(A.Tenant)
		own := planOf[key] + 1
		f.env.Exec(t, `UPDATE ctrlz.tenant_entitlements SET `+key+` = $1 WHERE tenant_id = $2`, own, A.Tenant)
		ka, kb := read(a), read(b)
		for _, k := range order {
			wantA, customA := planOf[k], false
			if k == key {
				wantA, customA = own, true
			}
			if l := ka[k]; l.Limit != wantA || l.Custom != customA {
				t.Errorf("own %s = %d (plan %d): A's %s is %+v, want Limit %d Custom %v", key, own, planOf[key], k, l, wantA, customA)
			}
			if l := kb[k]; l.Limit != planOf[k] || l.Custom {
				t.Errorf("own %s = %d on A: B's %s is %+v, want Limit %d and not custom", key, own, k, l, planOf[k])
			}
		}
	}
}
