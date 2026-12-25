package api

import (
	"fmt"
	"testing"

	"github.com/google/uuid"
)

// T-336 over HTTP for the six limits whose own value above the plan no earlier test drove through the enforcing route (the seventh, max_profiles,
// is TestAnOwnProfileLimitAbovePlanAdmitsTheNextCreateOverHTTP, and max_ip_claims has its two: the press and the admin range).
//
// The shape is the one of that test. A and B are each on a plan copy (planFor) whose limit is what the tenant holds now, so the next add is one over
// the plan. A has an own value one above the plan: A's next add is admitted (201) and the one after is the 422 `exceeded` with the limit's column.
// B has no own value and is refused at once, and a refused add stores nothing.
//
// Each test fails under a `LEAST(own, plan)` clamp in the statement that decides it (A's first add is refused, 422 and not 201), under an own
// value that is read only when it is below the plan (the same), and under a leak of A's own value to B (B's add is admitted, 201 and not 422).
// The tenant_plan() function is the one place all six read their limit from, so a clamp there fails all six at once; one in a single statement
// fails that statement's test alone.

// aboveThePlan drives the shape for a limit whose add is one request. count is what the cap counts for the tenant, add makes the n-th add of the
// side ("a" or "b") and must be a 201 when the cap admits it.
func aboveThePlan(t *testing.T, f *frig, column string, count func(tenant any) int, add func(c *client, side string, n int) *resp) {
	t.Helper()
	A, B := f.env.A, f.env.B
	haveA, haveB := count(A.Tenant), count(B.Tenant)
	f.planFor(A.Tenant, "Above A "+column, map[string]int{column: haveA})
	f.planFor(B.Tenant, "Above B "+column, map[string]int{column: haveB})
	setOwnLimit(f, column, A.Tenant, haveA+1)
	sa, sb := f.fresh(A.Tenant, A.User), f.fresh(B.Tenant, B.User)

	refused := func(who string, r *resp) {
		t.Helper()
		var fl fieldList
		r.want(422, "validation_failed").json(&fl)
		if len(fl.Fields) != 1 || !fl.has(column, "exceeded") {
			t.Errorf("%s: fields %+v, want exactly %s exceeded", who, fl.Fields, column)
		}
	}
	// B first: at its plan, with A's own value in the table, it is refused and nothing is stored.
	refused("B at its plan", add(sb, "b", 1))
	if n := count(B.Tenant); n != haveB {
		t.Errorf("B's refused add left %d, had %d", n, haveB)
	}
	// A: the add above the plan is admitted, and the next one meets the own value.
	add(sa, "a", 1).want(201, "")
	refused("A at its own value", add(sa, "a", 2))
	if n := count(A.Tenant); n != haveA+1 {
		t.Errorf("A holds %d, want %d", n, haveA+1)
	}
	// B is still refused after A's success: A's value did not reach B.
	refused("B after A's add", add(sb, "b", 2))
	if n := count(B.Tenant); n != haveB {
		t.Errorf("B holds %d after A's add, had %d", n, haveB)
	}
}

func TestAnOwnEndpointLimitAbovePlanAdmitsTheNextCreateOverHTTP(t *testing.T) {
	f := newFrig(t, frigOpts{})
	A, B := f.env.A, f.env.B
	profile := map[string]string{"a": A.Profile.String(), "b": B.Profile.String()}
	aboveThePlan(t, f, "max_endpoints",
		func(tenant any) int {
			return f.count(`SELECT count(*) FROM ctrlz.endpoints WHERE tenant_id = $1`, tenant)
		},
		func(c *client, side string, n int) *resp {
			return c.do("POST", "/endpoints", map[string]any{"type": f.endpointType(), "names": []string{fmt.Sprintf("above-%s-%d", side, n)}, "profile_id": profile[side]},
				idem(fmt.Sprintf("above-ep-%s-%d", side, n)))
		})
}

func TestAnOwnClientLimitAbovePlanAdmitsTheNextAddOverHTTP(t *testing.T) {
	f := newFrig(t, frigOpts{})
	A, B := f.env.A, f.env.B
	ep := map[string]string{"a": A.Endpoint.String(), "b": B.Endpoint.String()}
	profile := map[string]string{"a": A.Profile.String(), "b": B.Profile.String()}
	aboveThePlan(t, f, "max_clients_per_endpoint",
		func(tenant any) int {
			// Only manual clients count (the hub's are bounded at the node), and the cap is per Endpoint: each tenant here has the one.
			return f.count(`SELECT count(*) FROM ctrlz.clients WHERE tenant_id = $1 AND source = 'manual'`, tenant)
		},
		func(c *client, side string, n int) *resp {
			return c.post("/endpoints/"+ep[side]+"/clients", map[string]any{"alias": fmt.Sprintf("above-%d", n), "profile_id": profile[side]})
		})
}

func TestAnOwnAuthorizedIPLimitAbovePlanAdmitsTheNextAddOverHTTP(t *testing.T) {
	f := newFrig(t, frigOpts{})
	A, B := f.env.A, f.env.B
	ep := map[string]string{"a": A.Endpoint.String(), "b": B.Endpoint.String()}
	aboveThePlan(t, f, "max_authorized_ips",
		func(tenant any) int {
			return f.count(`SELECT count(*) FROM ctrlz.authorized_ips WHERE tenant_id = $1 AND source = 'manual'`, tenant)
		},
		func(c *client, side string, n int) *resp {
			return c.post("/endpoints/"+ep[side]+"/authorized-ips", map[string]any{"cidrs": []string{fmt.Sprintf("198.%d.0.0/16", 18+n)}})
		})
}

// ruleProfile makes a custom profile for the tenant's session and puts the named patterns in it, before any plan copy is made, so the default
// plan's room is what lets them in.
func ruleProfile(f *frig, c *client, name string, patterns ...string) pProfile {
	f.t.Helper()
	p := c.mustProfile(name, "custom")
	if len(patterns) > 0 {
		c.post("/profiles/"+p.ID.String()+"/rules", map[string]any{"patterns": patterns, "action": "block"}).want(201, "")
	}
	return p
}

func TestAnOwnRuleLimitAbovePlanAdmitsTheNextRuleOverHTTP(t *testing.T) {
	f := newFrig(t, frigOpts{})
	A, B := f.env.A, f.env.B
	sa, sb := f.fresh(A.Tenant, A.User), f.fresh(B.Tenant, B.User)
	pa, pb := ruleProfile(f, sa, "Rules A", "first.example"), ruleProfile(f, sb, "Rules B", "first.example")
	profile := map[string]uuid.UUID{"a": pa.ID, "b": pb.ID}
	byTenant := map[any]uuid.UUID{A.Tenant: pa.ID, B.Tenant: pb.ID}
	aboveThePlan(t, f, "max_rules_per_profile",
		func(tenant any) int {
			return f.count(`SELECT count(*) FROM ctrlz.rules WHERE profile_id = $1`, byTenant[tenant])
		},
		func(c *client, side string, n int) *resp {
			return c.post("/profiles/"+profile[side].String()+"/rules", map[string]any{"patterns": []string{fmt.Sprintf("next%d.example", n)}, "action": "block"})
		})
}

func TestAnOwnWildcardLimitAbovePlanAdmitsTheNextWildcardOverHTTP(t *testing.T) {
	f := newFrig(t, frigOpts{})
	A, B := f.env.A, f.env.B
	sa, sb := f.fresh(A.Tenant, A.User), f.fresh(B.Tenant, B.User)
	// One wildcard each, so the plan copy is 1 and A's own value is 2. A plain rule is not a wildcard and does not move this count.
	pa, pb := ruleProfile(f, sa, "Wild A", "*.first.example"), ruleProfile(f, sb, "Wild B", "*.first.example")
	profile := map[string]uuid.UUID{"a": pa.ID, "b": pb.ID}
	byTenant := map[any]uuid.UUID{A.Tenant: pa.ID, B.Tenant: pb.ID}
	aboveThePlan(t, f, "max_wildcards_per_profile",
		func(tenant any) int {
			return f.count(`SELECT count(*) FROM ctrlz.rules WHERE profile_id = $1 AND match_kind IN ('subdomains', 'glob')`, byTenant[tenant])
		},
		func(c *client, side string, n int) *resp {
			return c.post("/profiles/"+profile[side].String()+"/rules", map[string]any{"patterns": []string{fmt.Sprintf("*.next%d.example", n)}, "action": "block"})
		})
}

// TestAnOwnRulesPerRequestLimitAbovePlanAdmitsTheLargerBatchOverHTTP is the one limit that bounds a request and not a count, through
// POST /profiles/{id}/rules:batch: both tenants are on a plan of 2 per request, A has an own value of 3. A batch of three ids is 2xx for A and a
// batch of four is the 422 `exceeded` with the column; B is refused its batch of three, and the refused batches change no rule.
func TestAnOwnRulesPerRequestLimitAbovePlanAdmitsTheLargerBatchOverHTTP(t *testing.T) {
	f := newFrig(t, frigOpts{})
	A, B := f.env.A, f.env.B
	sa, sb := f.fresh(A.Tenant, A.User), f.fresh(B.Tenant, B.User)
	pats := []string{"r1.example", "r2.example", "r3.example", "r4.example"}
	pa, pb := ruleProfile(f, sa, "Batch A", pats...), ruleProfile(f, sb, "Batch B", pats...)
	idsOf := func(p uuid.UUID, n int) []string {
		t.Helper()
		var out []string
		for _, key := range pats[:n] {
			var id string
			f.env.Scan(t, `SELECT id::text FROM ctrlz.rules WHERE profile_id = $1 AND rule_key = $2`, []any{p, key}, &id)
			out = append(out, id)
		}
		return out
	}
	disabled := func(p uuid.UUID) int {
		return f.count(`SELECT count(*) FROM ctrlz.rules WHERE profile_id = $1 AND NOT enabled`, p)
	}
	f.planFor(A.Tenant, "Batch plan A", map[string]int{"max_rules_per_request": 2})
	f.planFor(B.Tenant, "Batch plan B", map[string]int{"max_rules_per_request": 2})
	setOwnLimit(f, "max_rules_per_request", A.Tenant, 3)

	batch := func(c *client, p uuid.UUID, n int, key string) *resp {
		return c.do("POST", "/profiles/"+p.String()+"/rules:batch", map[string]any{"op": "disable", "ids": idsOf(p, n)}, idem(key))
	}
	refused := func(who string, r *resp) {
		t.Helper()
		var fl fieldList
		r.want(422, "validation_failed").json(&fl)
		if len(fl.Fields) != 1 || !fl.has("max_rules_per_request", "exceeded") {
			t.Errorf("%s: fields %+v, want exactly max_rules_per_request exceeded", who, fl.Fields)
		}
	}
	refused("B's batch of three", batch(sb, pb.ID, 3, "above-batch-b1"))
	if n := disabled(pb.ID); n != 0 {
		t.Errorf("B's refused batch disabled %d rules", n)
	}
	batch(sa, pa.ID, 3, "above-batch-a3").want(200, "")
	if n := disabled(pa.ID); n != 3 {
		t.Errorf("A's batch of three disabled %d rules, want 3", n)
	}
	refused("A's batch of four", batch(sa, pa.ID, 4, "above-batch-a4"))
	if n := disabled(pa.ID); n != 3 {
		t.Errorf("A's refused batch of four moved the count to %d", n)
	}
	// B is still refused after A's success, and B's own rules are all as they were.
	refused("B after A", batch(sb, pb.ID, 3, "above-batch-b2"))
	if n := disabled(pb.ID); n != 0 {
		t.Errorf("B has %d disabled rules", n)
	}
}
