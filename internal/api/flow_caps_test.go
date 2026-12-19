package api

import (
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/api/gen"
)

// T-564, the API half (p7-admin-ops 7.4; p2 spec 3.4): a limit that is full is the one 422 `validation_failed` with the code `exceeded` and the
// name of the limit's column in `fields[].name`, and no code of its own. The panel's page links that answer to the plan section by the name, so
// a route that answered `validation_failed` with another name, or a 409, would show the user a message with no limit in it.
//
// The services and routes decide each limit in their own packages, and their tests read the field from the service. This is the same table
// through the HTTP routes, for the limits that a tenant can fill by a plain request: a limit of zero (D56: it closes the feature) is the
// cheapest way to fill one that has no room to count. Tenant B gets the limit of its own and the same request, and is served: the refusal is
// A's alone and nothing is stored for A. max_api_tokens, max_rules_per_request and max_ip_claims have their own tests with the same field
// (TestAPITokenQuota, TestARulesDocument..., claimguard_test); max_realtime_sessions and max_publishes_per_hour are not decided by a request
// that creates a row.

func setOwnLimit(f *frig, column string, tenant any, value int) {
	f.t.Helper()
	// The column is one of the eleven of the table below, never input.
	f.env.Exec(f.t, `INSERT INTO ctrlz.tenant_entitlements (tenant_id, `+column+`) VALUES ($1, $2) ON CONFLICT (tenant_id) DO UPDATE SET `+column+` = $2`, tenant, value)
}

func TestAFullLimitIsA422WithItsColumnForEveryLimitARequestFills(t *testing.T) {
	f := newFrig(t, frigOpts{})
	A, B := f.env.A, f.env.B
	sa := func() *client { return f.fresh(A.Tenant, A.User) }
	sb := func() *client { return f.fresh(B.Tenant, B.User) }

	type tenantSide struct {
		c       *client
		profile string
		ep      string
	}
	a := tenantSide{sa(), A.Profile.String(), A.Endpoint.String()}
	b := tenantSide{sb(), B.Profile.String(), B.Endpoint.String()}

	refused := func(what, column string, r *resp) {
		t.Helper()
		var fl fieldList
		r.want(422, "validation_failed").json(&fl)
		if len(fl.Fields) != 1 || !fl.has(column, "exceeded") {
			t.Errorf("%s: fields %+v, want exactly %s exceeded", what, fl.Fields, column)
		}
	}
	rows := func(sql string, args ...any) int { t.Helper(); return f.count(sql, args...) }

	// max_profiles: A has no room; a refused create stores nothing; B, with room, creates.
	setOwnLimit(f, "max_profiles", A.Tenant, 0)
	setOwnLimit(f, "max_profiles", B.Tenant, 1000)
	haveA := rows(`SELECT count(*) FROM ctrlz.profiles WHERE tenant_id = $1`, A.Tenant)
	refused("a profile over max_profiles", "max_profiles", sa().post("/profiles", map[string]any{"name": "Over", "kind": "custom"}))
	if n := rows(`SELECT count(*) FROM ctrlz.profiles WHERE tenant_id = $1`, A.Tenant); n != haveA {
		t.Errorf("a refused profile left %d rows, had %d", n, haveA)
	}
	sb().post("/profiles", map[string]any{"name": "Fits", "kind": "custom"}).want(201, "")

	// max_endpoints.
	setOwnLimit(f, "max_endpoints", A.Tenant, 0)
	setOwnLimit(f, "max_endpoints", B.Tenant, 1000)
	haveEP := rows(`SELECT count(*) FROM ctrlz.endpoints WHERE tenant_id = $1`, A.Tenant)
	refused("an Endpoint over max_endpoints", "max_endpoints", a.c.do("POST", "/endpoints",
		map[string]any{"type": f.endpointType(), "names": []string{"over"}, "profile_id": a.profile}, idem("cap-ep-a")))
	if n := rows(`SELECT count(*) FROM ctrlz.endpoints WHERE tenant_id = $1`, A.Tenant); n != haveEP {
		t.Errorf("a refused Endpoint left %d rows, had %d", n, haveEP)
	}
	b.c.do("POST", "/endpoints", map[string]any{"type": f.endpointType(), "names": []string{"fits"}, "profile_id": b.profile}, idem("cap-ep-b")).want(201, "")

	// max_clients_per_endpoint: a manual add to the Endpoint is refused for A, accepted for B.
	setOwnLimit(f, "max_clients_per_endpoint", A.Tenant, 0)
	setOwnLimit(f, "max_clients_per_endpoint", B.Tenant, 100)
	refused("a client over max_clients_per_endpoint", "max_clients_per_endpoint",
		sa().post("/endpoints/"+a.ep+"/clients", map[string]any{"alias": "laptop", "profile_id": a.profile}))
	sb().post("/endpoints/"+b.ep+"/clients", map[string]any{"alias": "laptop", "profile_id": b.profile}).want(201, "")

	// max_authorized_ips: the same, for a manual address.
	setOwnLimit(f, "max_authorized_ips", A.Tenant, 0)
	setOwnLimit(f, "max_authorized_ips", B.Tenant, 100)
	refused("an address over max_authorized_ips", "max_authorized_ips",
		sa().post("/endpoints/"+a.ep+"/authorized-ips", map[string]any{"cidrs": []string{"198.18.0.0/16"}}))
	sb().post("/endpoints/"+b.ep+"/authorized-ips", map[string]any{"cidrs": []string{"198.18.0.0/16"}}).want(201, "")

	// max_rules_per_profile, and max_wildcards_per_profile alone: a plain rule goes in where only wildcards are full.
	// A's max_profiles is still 0 from the first case: give it room before the profile the rule cases need is made.
	setOwnLimit(f, "max_profiles", A.Tenant, 1000)
	pa, pb := sa().mustProfile("Caps A", "custom"), sb().mustProfile("Caps B", "custom")
	ra, rb := "/profiles/"+pa.ID.String()+"/rules", "/profiles/"+pb.ID.String()+"/rules"
	setOwnLimit(f, "max_rules_per_profile", A.Tenant, 0)
	setOwnLimit(f, "max_rules_per_profile", B.Tenant, 100)
	refused("a rule over max_rules_per_profile", "max_rules_per_profile", sa().post(ra, map[string]any{"patterns": []string{"one.example"}, "action": "block"}))
	sb().post(rb, map[string]any{"patterns": []string{"one.example"}, "action": "block"}).want(201, "")

	setOwnLimit(f, "max_rules_per_profile", A.Tenant, 100)
	setOwnLimit(f, "max_wildcards_per_profile", A.Tenant, 0)
	setOwnLimit(f, "max_wildcards_per_profile", B.Tenant, 100)
	sa().post(ra, map[string]any{"patterns": []string{"plain.example"}, "action": "block"}).want(201, "")
	refused("a wildcard over max_wildcards_per_profile", "max_wildcards_per_profile",
		sa().post(ra, map[string]any{"patterns": []string{"*.wild.example"}, "action": "block"}))
	sb().post(rb, map[string]any{"patterns": []string{"*.wild.example"}, "action": "block"}).want(201, "")
	if n := rows(`SELECT count(*) FROM ctrlz.rules WHERE profile_id = $1`, pa.ID); n != 1 {
		t.Errorf("A's profile holds %d rules, want the one plain rule: a refused rule was stored", n)
	}

	// The names the table used are the contract's: each is a limit key the plan section knows.
	for _, k := range []string{"max_profiles", "max_endpoints", "max_clients_per_endpoint", "max_authorized_ips", "max_rules_per_profile", "max_wildcards_per_profile"} {
		if !gen.PlanLimitKey(k).Valid() {
			t.Errorf("%s is not a PlanLimitKey of the contract", k)
		}
	}
}

// TestAFullClaimLimitIsA422WithItsColumnOverHTTP is the max_ip_claims row of the table above (T-564), which the table leaves to its own test: a claim
// press at the limit, with nothing quiet to release, is the one 422 `validation_failed` with the code `exceeded` and `fields[].name` =
// `max_ip_claims`, writes nothing, and is A's alone: B, with room, presses the same kind of link and is served. The press is the public route of the
// claim host (P3 7.5), the only way a request makes a claim; the service-level test in internal/endpoints checks the kind and not the name.
func TestAFullClaimLimitIsA422WithItsColumnOverHTTP(t *testing.T) {
	f := newFrig(t, frigOpts{})
	A, B := f.env.A, f.env.B
	// The seeds hold one active claim each; a limit of two leaves room for exactly one press, and a claim that was queried a moment ago is
	// not quiet, so a full tenant has nothing to release (the release of a quiet claim is the other half of the rule, 4.6).
	setOwnLimit(f, "max_ip_claims", A.Tenant, 2)
	setOwnLimit(f, "max_ip_claims", B.Tenant, 100)
	a, b := f.makeSession(A.Tenant, A.User), f.makeSession(B.Tenant, B.User)
	aLink, bLink := f.linkOf(a, f.newEndpoint(a, "claims")), f.linkOf(b, B.Endpoint.String())
	liveOf := func(tenant any) int {
		return f.count(`SELECT count(*) FROM ctrlz.ip_claims WHERE tenant_id = $1 AND state <> 'released'`, tenant)
	}
	var p pPress
	f.press(a.ip, map[string]any{"link": aLink, "confirm": true}, nil).want(200, "").json(&p)
	if p.Outcome != "linked" || liveOf(A.Tenant) != 2 {
		t.Fatalf("the press that fills the limit: %+v, %d live claims", p, liveOf(A.Tenant))
	}
	f.env.Exec(t, `UPDATE ctrlz.ip_claims SET last_seen_at = now() WHERE tenant_id = $1`, A.Tenant)
	before := f.count(`SELECT count(*) FROM ctrlz.ip_claims`)

	// 198.51.100.0/24 is TEST-NET-2, a reserved range: a press from it is refused as /source reserved_range before the limit is read. The refused
	// source must be a public address, and freshIP is one (198.51.N.9, N never 100 for the few addresses this test takes).
	refusedIP := f.freshIP()
	var fl fieldList
	f.press(refusedIP, map[string]any{"link": aLink, "confirm": true}, nil).want(422, "validation_failed").json(&fl)
	if len(fl.Fields) != 1 || !fl.has("max_ip_claims", "exceeded") {
		t.Fatalf("fields %+v, want exactly max_ip_claims exceeded", fl.Fields)
	}
	if after := f.count(`SELECT count(*) FROM ctrlz.ip_claims`); after != before || liveOf(A.Tenant) != 2 {
		t.Fatalf("the refused press wrote: %d rows before, %d after", before, after)
	}
	if f.count(`SELECT count(*) FROM ctrlz.ip_claims WHERE tenant_id = $1 AND cidr = $2`, A.Tenant, refusedIP+"/32") != 0 {
		t.Fatal("the refused address is claimed")
	}
	// B has room and its own link: the same kind of press is served, and A's refusal moved nothing of B's.
	f.press(f.freshIP(), map[string]any{"link": bLink, "confirm": true}, nil).want(200, "").json(&p)
	if p.Outcome != "linked" {
		t.Fatalf("B's press: %+v", p)
	}
}
