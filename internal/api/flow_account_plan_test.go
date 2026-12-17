package api

import (
	"strings"
	"testing"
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

	a, b := f.client(), f.client()
	a.mustLogin(A.Phone, pwA)
	b.mustLogin(B.Phone, pwB)

	order := []string{"max_profiles", "max_endpoints", "max_clients_per_endpoint", "max_authorized_ips", "max_api_tokens", "max_rules_per_request",
		"max_rules_per_profile", "max_wildcards_per_profile", "max_realtime_sessions", "max_publishes_per_hour", "max_ip_claims"}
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
	// The counts are the caller's own rows, counted as the caps count them.
	wantProfiles := f.count(`SELECT count(*) FROM ctrlz.profiles WHERE tenant_id = $1`, A.Tenant)
	wantEndpoints := f.count(`SELECT count(*) FROM ctrlz.endpoints WHERE tenant_id = $1`, A.Tenant)
	if ka["max_profiles"].Used == nil || *ka["max_profiles"].Used != wantProfiles || ka["max_endpoints"].Used == nil || *ka["max_endpoints"].Used != wantEndpoints {
		t.Fatalf("used: profiles %v endpoints %v, want %d and %d", ka["max_profiles"].Used, ka["max_endpoints"].Used, wantProfiles, wantEndpoints)
	}
	// A request is not stored and nothing enforces the publish limit, so neither has a count; Real-Time counts the process's open streams.
	for _, k := range []string{"max_rules_per_request", "max_publishes_per_hour"} {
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
