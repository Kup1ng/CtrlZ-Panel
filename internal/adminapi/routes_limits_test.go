package adminapi

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

// T-336 and T-563 over all twelve limits (p7-admin-ops 7.1 to 7.3; the log ceiling of P5 5.6). The tests of the plan and caps routes move two of the limits; a route that
// dropped, swapped or truncated a ninth column would pass them. Here every limit is written at its maximum and at zero, read back from the
// plan, from the user's page and from the audit row, and refused one above its maximum, for a plan and for a user's own row, with a second
// tenant that must see none of it.

// elevenMaxima is the table of 7.3 (D31), in the order the pages show the limits.
func elevenMaxima() ([]string, map[string]int) {
	keys := []string{"max_profiles", "max_endpoints", "max_clients_per_endpoint", "max_authorized_ips", "max_api_tokens", "max_rules_per_request",
		"max_rules_per_profile", "max_wildcards_per_profile", "max_realtime_sessions", "max_publishes_per_hour", "max_ip_claims", "max_log_rows_per_day"}
	max := map[string]int{"max_profiles": 1000, "max_endpoints": 10000, "max_clients_per_endpoint": 10000, "max_authorized_ips": 800, "max_api_tokens": 100,
		"max_rules_per_request": 10000, "max_rules_per_profile": 10000, "max_wildcards_per_profile": 10000, "max_realtime_sessions": 20,
		"max_publishes_per_hour": 3600, "max_ip_claims": 256, "max_log_rows_per_day": 500_000_000}
	return keys, max
}

func TestElevenLimitsOfAPlanAndOfAUsersOwnRow(t *testing.T) {
	r := newRig(t)
	b, _ := r.admin(t)
	A, B := r.env.A.Tenant, r.env.B.Tenant
	keys, max := elevenMaxima()

	// A plan states every limit: all at the maximum, then all at zero, and each limit one above its maximum is refused with nothing stored.
	plans := r.count(t, `SELECT count(*) FROM ctrlz.plans`)
	planWith := func(name string, value func(k string) int) map[string]any {
		body := planBody(name)
		for _, k := range keys {
			body[k] = value(k)
		}
		return body
	}
	var top map[string]any
	b.post("/plans", planWith("eleven-top", func(k string) int { return max[k] })).want(201, "").json(&top)
	for _, k := range keys {
		if got, _ := top[k].(float64); int(got) != max[k] {
			t.Errorf("the plan made at the maximum answers %s = %v, want %d", k, top[k], max[k])
		}
	}
	var zero map[string]any
	b.post("/plans", planWith("eleven-zero", func(string) int { return 0 })).want(201, "").json(&zero)
	for _, k := range keys {
		if got, ok := zero[k].(float64); !ok || got != 0 {
			t.Errorf("a plan made with %s = 0 answers %v: a zero closes a feature and must be kept (D56)", k, zero[k])
		}
	}
	// What the database holds is what the answer says, for the plan of maxima.
	for _, k := range keys {
		var held int
		r.env.Scan(t, `SELECT `+k+` FROM ctrlz.plans WHERE id = $1`, []any{top["id"]}, &held)
		if held != max[k] {
			t.Errorf("plans.%s = %d, want %d", k, held, max[k])
		}
	}
	for i, k := range keys {
		over := planWith(fmt.Sprintf("eleven-over-%d", i), func(key string) int {
			if key == k {
				return max[k] + 1
			}
			return 1
		})
		b.post("/plans", over).want(400, "bad_request")
		b.put("/plans/"+top["id"].(string), over).want(400, "bad_request")
	}
	if n := r.count(t, `SELECT count(*) FROM ctrlz.plans`); n != plans+2 {
		t.Fatalf("%d plans, want %d: a refused plan was stored", n, plans+2)
	}
	if n := r.count(t, `SELECT count(*) FROM ctrlz.plans WHERE name LIKE 'eleven-over-%'`); n != 0 {
		t.Fatalf("%d refused plans were stored", n)
	}

	// A user's own row: every limit at the maximum is the user's limit, custom, in the support page; the audit row names all of them.
	type view struct {
		HasOverrides bool `json:"has_overrides"`
		Limits       []struct {
			Key    string `json:"key"`
			Limit  int    `json:"limit"`
			Custom bool   `json:"custom"`
		} `json:"limits"`
	}
	readLimits := func(tenant string) view {
		var v view
		b.get("/tenants/"+tenant).want(200, "").json(&v)
		return v
	}
	own := func(value func(k string) any) map[string]any {
		set := map[string]any{}
		for _, k := range keys {
			set[k] = value(k)
		}
		return entitlementsBody(set)
	}
	var v view
	b.put("/tenants/"+A.String()+"/entitlements", own(func(k string) any { return max[k] })).want(200, "").json(&v)
	if !v.HasOverrides || len(v.Limits) != len(keys) {
		t.Fatalf("after overriding every limit: %+v", v)
	}
	for i, l := range v.Limits {
		if l.Key != keys[i] || l.Limit != max[l.Key] || !l.Custom {
			t.Errorf("limit %d of A is %+v, want %s = %d, custom", i, l, keys[i], max[keys[i]])
		}
	}
	names, _ := json.Marshal(keys)
	if n := r.count(t, `SELECT count(*) FROM ctrlz.audit_log WHERE action = 'tenant.caps_change' AND params->'fields' @> $1::jsonb`, string(names)); n != 1 {
		t.Fatalf("%d caps audit rows name every limit, want 1", n)
	}
	for _, k := range keys {
		var held *int
		r.env.Scan(t, `SELECT `+k+` FROM ctrlz.tenant_entitlements WHERE tenant_id = $1`, []any{A}, &held)
		if held == nil || *held != max[k] {
			t.Errorf("tenant_entitlements.%s = %v, want %d", k, held, max[k])
		}
	}

	// Zero is an own limit too, not a missing one.
	b.put("/tenants/"+A.String()+"/entitlements", own(func(string) any { return 0 })).want(200, "").json(&v)
	for _, l := range v.Limits {
		if l.Limit != 0 || !l.Custom {
			t.Errorf("an own limit of zero reads %+v", l)
		}
	}

	// One above its maximum, for each limit in turn, is refused and leaves the zero row as it was; a negative one too.
	for _, k := range keys {
		b.put("/tenants/"+A.String()+"/entitlements", own(func(key string) any {
			if key == k {
				return max[k] + 1
			}
			return nil
		})).want(400, "bad_request")
	}
	b.put("/tenants/"+A.String()+"/entitlements", own(func(key string) any {
		if key == "max_profiles" {
			return -1
		}
		return nil
	})).want(400, "bad_request")
	for _, l := range readLimits(A.String()).Limits {
		if l.Limit != 0 || !l.Custom {
			t.Errorf("a refused row moved %+v", l)
		}
	}

	// B saw none of it: no own limit, and its limits are its plan's.
	if n := r.count(t, `SELECT count(*) FROM ctrlz.tenant_entitlements WHERE tenant_id = $1 AND (`+anyLimitSet(keys)+`)`, B); n != 0 {
		t.Fatal("B holds an own limit of A's")
	}
	vb := readLimits(B.String())
	if vb.HasOverrides {
		t.Fatal("B has overrides")
	}
	for _, l := range vb.Limits {
		if l.Custom {
			t.Errorf("B's limit %s is custom", l.Key)
		}
	}
	if n := r.count(t, `SELECT count(*) FROM ctrlz.audit_log WHERE action = 'tenant.caps_change' AND target = $1`, "tenant:"+B.String()); n != 0 {
		t.Fatal("an audit row of a caps change names B")
	}

	// All null: the plan's values are back.
	b.put("/tenants/"+A.String()+"/entitlements", own(func(string) any { return nil })).want(200, "").json(&v)
	if v.HasOverrides {
		t.Fatal("has_overrides after every override is cleared")
	}
}

// anyLimitSet is "col1 IS NOT NULL OR col2 IS NOT NULL ..." over the limits, built from the fixed list above and never from input.
func anyLimitSet(keys []string) string {
	parts := make([]string, len(keys))
	for i, k := range keys {
		parts[i] = k + " IS NOT NULL"
	}
	return strings.Join(parts, " OR ")
}

// TestANewDefaultPlanMovesNobodyAndTakesTheNextAccount is 7.2: "a new default plan changes no existing tenant", and D56: a person who
// registers or is made by an admin without a plan gets the default one as it is then. Both tenants of the harness stay on the plan they had.
func TestANewDefaultPlanMovesNobodyAndTakesTheNextAccount(t *testing.T) {
	r := newRig(t)
	b, _ := r.admin(t)
	var before struct{ a, b string }
	r.env.Scan(t, `SELECT (SELECT plan_id::text FROM ctrlz.tenants WHERE id = $1), (SELECT plan_id::text FROM ctrlz.tenants WHERE id = $2)`,
		[]any{r.env.A.Tenant, r.env.B.Tenant}, &before.a, &before.b)
	var made planDoc
	b.post("/plans", planWithCap("next-default", 9)).want(201, "").json(&made)
	b.post("/plans/"+made.ID+":make-default", nil).want(200, "")

	var after struct{ a, b string }
	r.env.Scan(t, `SELECT (SELECT plan_id::text FROM ctrlz.tenants WHERE id = $1), (SELECT plan_id::text FROM ctrlz.tenants WHERE id = $2)`,
		[]any{r.env.A.Tenant, r.env.B.Tenant}, &after.a, &after.b)
	if after != before {
		t.Fatalf("the plans of the two tenants moved with the default: %+v then %+v", before, after)
	}
	if n := r.count(t, `SELECT count(*) FROM ctrlz.tenants WHERE plan_id = $1`, made.ID); n != 0 {
		t.Fatalf("%d tenants are on the new default the moment it is made", n)
	}
	u := r.newOTUser(t, b)
	if n := r.count(t, `SELECT count(*) FROM ctrlz.tenants WHERE id = $1 AND plan_id = $2`, u.Tenant, made.ID); n != 1 {
		t.Fatal("a user made without a plan is not on the new default")
	}
}
