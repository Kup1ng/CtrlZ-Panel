package adminapi

import (
	"context"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/auth/audit"
	"github.com/Kup1ng/CtrlZ-Panel/internal/closed"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
	"github.com/Kup1ng/CtrlZ-Panel/internal/testwait"
)

// The tests of the admin range route (p7-admin-ops 6.5, CLAIMROUTE, T-336). They need the database, so they run on GitHub (D69). Every case
// looks at both tenants: A is acted on and B's rows must be as they were, and every refusal must leave nothing behind at all.
//
// Addresses: the seeded claims of the two tenants sit in 10.x (a reserved block no range may cover), so each case plants public link /32s of its
// own in 93.184.201.0/24 (tenant A) and 93.184.202.0/24 (tenant B), proven now unless the case says otherwise.

func rangePath(tenant, endpoint any) string {
	return fmt.Sprintf("/tenants/%v/endpoints/%v/ip-claims", tenant, endpoint)
}

func rangeBody(cidr string) map[string]any {
	return map[string]any{"cidr": cidr, "reason": "support", "note": "range-note-4417"}
}

// rangeWorld is a fingerprint of every row a range may write, for every tenant at once: the claims, the notices, the admin events, the outbox and
// the number of audit rows. A refusal must leave it as it was.
func (r *rig) rangeWorld(t *testing.T) string {
	t.Helper()
	var s string
	r.env.Scan(t, `SELECT md5(concat_ws('|',
	  (SELECT coalesce(string_agg(x::text, ',' ORDER BY x::text), '') FROM ctrlz.ip_claims x),
	  (SELECT coalesce(string_agg(x::text, ',' ORDER BY x::text), '') FROM ctrlz.notifications x),
	  (SELECT coalesce(string_agg(x::text, ',' ORDER BY x::text), '') FROM ctrlz.tenant_admin_events x),
	  (SELECT coalesce(string_agg(x::text, ',' ORDER BY x::text), '') FROM ctrlz.policy_outbox x),
	  (SELECT count(*)::text FROM ctrlz.audit_log WHERE action = 'claim.admin_add')))`, nil, &s)
	return s
}

// fieldNames reads the `fields` of an error answer as name:code pairs.
func fieldNames(t *testing.T, a *aresp) []string {
	t.Helper()
	var body struct {
		Fields []struct {
			Name string `json:"name"`
			Code string `json:"code"`
		} `json:"fields"`
	}
	a.json(&body)
	var out []string
	for _, f := range body.Fields {
		out = append(out, f.Name+":"+f.Code)
	}
	return out
}

// refused calls the route and fails unless the answer is the one named and the whole world is as it was: no claim, event, notice, mark or audit
// row of either tenant. fields is the name:code pairs the answer must carry ("" for a body that has none).
func (r *rig) refused(t *testing.T, b *browser, what, path string, body any, status int, code, fields string) {
	t.Helper()
	before := r.rangeWorld(t)
	a := b.post(path, body).want(status, code)
	if got := strings.Join(fieldNames(t, a), ","); got != fields {
		t.Errorf("%s: fields %q, want %q (%s)", what, got, fields, a.Body)
	}
	if after := r.rangeWorld(t); after != before {
		t.Errorf("%s: a refusal wrote rows", what)
	}
}

// ageLink moves the proof of a link claim back, so a case can sit on either side of the 24 hours.
func (r *rig) ageLink(t *testing.T, claim string, age string) {
	t.Helper()
	r.env.Exec(t, `UPDATE ctrlz.ip_claims SET proven_at = now() - $2::interval WHERE id = $1`, claim, age)
}

// TestAddRangeOutcomesAndAudit is one case for each row of the outcome table of 6.5 that a request can reach, and the positive case. It fails
// when a refusal is let through (a mapping that answers 201 or another code), when a refusal leaves a row (the transaction does not end with the
// error), when the 24 hour proof is judged on the wrong side, when the audit row holds the cidr or the note, or when B's rows move.
func TestAddRangeOutcomesAndAudit(t *testing.T) {
	r := newRig(t)
	b, _ := r.admin(t)
	a, bb := r.env.A, r.env.B
	at := rangePath(a.Tenant, a.Endpoint)
	link := r.plantClaim(t, a.Tenant, a.Endpoint, "93.184.201.9/32", "link")
	bLink := r.plantClaim(t, bb.Tenant, bb.Endpoint, "93.184.202.9/32", "link")

	// The cidr itself: host bits, a width outside /24 to /32, a reserved block, and a family the schema does not admit.
	r.refused(t, b, "host bits", at, rangeBody("93.184.201.9/24"), 422, "validation_failed", "cidr:invalid")
	// The error-code lint (errorcodes_test.go) reads a code asserted on the request itself, not one inside the helper above, so each code the
	// route documents is also asserted here on a call of the route.
	b.post(rangePath(a.Tenant, a.Endpoint), rangeBody("93.184.201.9/24")).want(422, "validation_failed")
	r.refused(t, b, "a /23", at, rangeBody("93.184.200.0/23"), 422, "validation_failed", "cidr:out_of_range")
	r.refused(t, b, "a reserved block", at, rangeBody("10.9.0.0/24"), 422, "validation_failed", "cidr:reserved_range")
	// The schema stops these before the handler (the pattern admits dotted decimals only, and the body admits no other field): a 4xx, never a 500,
	// and no row. A reason outside the list is a bad request, as in the other admin routes.
	extra := rangeBody("93.184.201.0/24")
	extra["tenant_id"] = bb.Tenant.String()
	for what, body := range map[string]map[string]any{"an IPv6 cidr": rangeBody("2001:db8::/32"), "text that is no cidr": rangeBody("not-a-cidr"), "an extra field": extra} {
		before := r.rangeWorld(t)
		if got := b.post(at, body); got.Code < 400 || got.Code > 422 {
			t.Errorf("%s answered %d %s", what, got.Code, got.Body)
		}
		if r.rangeWorld(t) != before {
			t.Errorf("%s wrote rows", what)
		}
	}
	bad := rangeBody("93.184.201.0/24")
	bad["reason"] = "because"
	r.refused(t, b, "a bad reason", at, bad, 400, "bad_request", "")

	// not_found: an Endpoint nobody has, a tenant nobody has, and the nil tenant (404 before any transaction).
	r.refused(t, b, "no such endpoint", rangePath(a.Tenant, uuid.NewString()), rangeBody("93.184.201.0/24"), 404, "not_found", "")
	r.refused(t, b, "no such tenant", rangePath(uuid.NewString(), a.Endpoint), rangeBody("93.184.201.0/24"), 404, "not_found", "")
	r.refused(t, b, "the nil tenant", rangePath(uuid.Nil, a.Endpoint), rangeBody("93.184.201.0/24"), 404, "not_found", "")

	// not_proven: the press is 25 hours old, which is outside the window. 23 hours 59 minutes is inside it (the positive case below uses it).
	r.ageLink(t, link, "25 hours")
	r.refused(t, b, "a press 25 hours old", at, rangeBody("93.184.201.0/24"), 409, "ip_not_proven", "")
	b.post(rangePath(a.Tenant, a.Endpoint), rangeBody("93.184.201.0/24")).want(409, "ip_not_proven")
	// A /32 that no press of the link made (an admin's own, say) proves nothing, however fresh it is.
	r.env.Exec(t, `DELETE FROM ctrlz.ip_claims WHERE id = $1`, link)
	notAPress := r.plantClaim(t, a.Tenant, a.Endpoint, "93.184.201.9/32", "admin")
	r.refused(t, b, "a fresh /32 that is not a press", at, rangeBody("93.184.201.0/24"), 409, "ip_not_proven", "")
	r.env.Exec(t, `DELETE FROM ctrlz.ip_claims WHERE id = $1`, notAPress)
	link = r.plantClaim(t, a.Tenant, a.Endpoint, "93.184.201.9/32", "link")

	// unavailable: another tenant's /32 inside the range, and another tenant's range around it.
	bInside := r.plantClaim(t, bb.Tenant, bb.Endpoint, "93.184.201.77/32", "link")
	r.refused(t, b, "another tenant's /32 inside", at, rangeBody("93.184.201.0/24"), 409, "ip_unavailable", "")
	b.post(rangePath(a.Tenant, a.Endpoint), rangeBody("93.184.201.0/24")).want(409, "ip_unavailable")
	r.env.Exec(t, `DELETE FROM ctrlz.ip_claims WHERE id = $1`, bInside)
	bRange := r.plantClaim(t, bb.Tenant, bb.Endpoint, "93.184.201.128/25", "admin")
	r.refused(t, b, "another tenant's range", at, rangeBody("93.184.201.0/24"), 409, "ip_unavailable", "")
	r.env.Exec(t, `DELETE FROM ctrlz.ip_claims WHERE id = $1`, bRange)
	// A suspended claim of the same tenant holds its address too: the range may not cover it.
	susp := r.plantClaim(t, a.Tenant, a.Endpoint, "93.184.201.50/32", "link")
	r.env.Exec(t, `UPDATE ctrlz.ip_claims SET state = 'suspended' WHERE id = $1`, susp)
	r.refused(t, b, "a suspended claim inside", at, rangeBody("93.184.201.0/24"), 409, "ip_unavailable", "")
	// A suspended claim is not deleted while its tenant exists (CZ001), so the case ends it by releasing it.
	r.env.Exec(t, `UPDATE ctrlz.ip_claims SET state = 'released' WHERE id = $1`, susp)

	// quota_exceeded: A's claims are the seed's, the press and the range less the press, which is 2, so an own limit of 1 refuses it.
	b.put("/tenants/"+a.Tenant.String()+"/entitlements", entitlementsBody(map[string]any{"max_ip_claims": 1})).want(200, "")
	r.refused(t, b, "a full claim limit", at, rangeBody("93.184.201.0/24"), 422, "validation_failed", "max_ip_claims:exceeded")
	b.put("/tenants/"+a.Tenant.String()+"/entitlements", entitlementsBody(nil)).want(200, "")

	// The positive case. The press is 23 hours 59 minutes old, still inside the window.
	r.ageLink(t, link, "23 hours 59 minutes")
	r.env.Exec(t, `DELETE FROM ctrlz.policy_outbox`)
	bBefore := r.tenantRows(t, bb.Tenant)
	notices := r.count(t, `SELECT count(*) FROM ctrlz.notifications WHERE tenant_id = $1`, a.Tenant)
	var got struct {
		ID         string `json:"id"`
		TenantID   string `json:"tenant_id"`
		EndpointID string `json:"endpoint_id"`
		Cidr       string `json:"cidr"`
		State      string `json:"state"`
		Source     string `json:"source"`
	}
	b.post(at, rangeBody("93.184.201.0/24")).want(201, "").json(&got)
	if got.Cidr != "93.184.201.0/24" || got.Source != "admin" || got.State != "active" || got.TenantID != a.Tenant.String() || got.EndpointID != a.Endpoint.String() {
		t.Fatalf("the answer is %+v", got)
	}
	if s := r.claimState(t, got.ID); s != "active" {
		t.Fatalf("the range is %s", s)
	}
	if s := r.claimState(t, link); s != "released" {
		t.Fatalf("the absorbed /32 is %s, want released", s)
	}
	if n := r.count(t, `SELECT count(*) FROM ctrlz.policy_outbox WHERE tenant_id = $1 AND aggregate_type = 'endpoint_set'`, a.Tenant); n != 1 {
		t.Fatalf("%d endpoint_set marks of A, want 1", n)
	}
	if n := r.count(t, `SELECT count(*) FROM ctrlz.policy_outbox`); n != 1 {
		t.Fatalf("%d marks in all, want only A's", n)
	}
	var reason, note, admin string
	r.env.Scan(t, `SELECT reason, note, admin_id::text FROM ctrlz.tenant_admin_events WHERE tenant_id = $1 AND action = 'claim.admin_add'`, []any{a.Tenant}, &reason, &note, &admin)
	if reason != "support" || note != "range-note-4417" || admin != seedAdmin.String() {
		t.Fatalf("event = %q %q %q", reason, note, admin)
	}
	if n := r.count(t, `SELECT count(*) FROM ctrlz.tenant_admin_events WHERE action = 'claim.admin_add'`); n != 1 {
		t.Fatalf("%d events, want 1", n)
	}
	// The audit row names the claim and four closed values, and holds neither the cidr nor the note.
	var target, keys, params string
	r.env.Scan(t, `SELECT target, (SELECT string_agg(k, ',' ORDER BY k) FROM jsonb_object_keys(params) k), params::text FROM ctrlz.audit_log WHERE action = 'claim.admin_add'`, nil, &target, &keys, &params)
	if target != "claim:"+got.ID || keys != "endpoint_id,prefix_len,reason,tenant_id" {
		t.Fatalf("audit = %q keys %q", target, keys)
	}
	if strings.Contains(params, "93.184") || strings.Contains(params, "range-note") {
		t.Fatalf("the audit row holds the cidr or the note: %s", params)
	}
	var plen int
	r.env.Scan(t, `SELECT (params ->> 'prefix_len')::int FROM ctrlz.audit_log WHERE action = 'claim.admin_add'`, nil, &plen)
	if plen != 24 {
		t.Fatalf("prefix_len = %d", plen)
	}
	// No notice to the tenant, and B is as it was, claim included.
	if n := r.count(t, `SELECT count(*) FROM ctrlz.notifications WHERE tenant_id = $1`, a.Tenant); n != notices {
		t.Fatalf("the route wrote %d notices", n-notices)
	}
	if r.tenantRows(t, bb.Tenant) != bBefore {
		t.Fatal("B's rows moved when A's range was added")
	}
	if s := r.claimState(t, bLink); s != "active" {
		t.Fatalf("B's claim is %s", s)
	}
}

// TestAddRangeForAnotherTenantsEndpointIsNotFound is the cross-tenant case of the route: A's tenant id in the path with B's Endpoint id, over
// the very range where B holds a fresh link claim. It is 404 and nothing is written for either tenant, which a route that took the Endpoint
// without the tenant predicate (the function does not look it up for the lock) would turn into a range of A over B's address. The second case
// holds B's Endpoint row in another connection and still gets its 404 at once, which a route that locked B's row first would not.
func TestAddRangeForAnotherTenantsEndpointIsNotFound(t *testing.T) {
	r := newRig(t)
	b, _ := r.admin(t)
	a, bb := r.env.A, r.env.B
	r.plantClaim(t, a.Tenant, a.Endpoint, "93.184.201.9/32", "link")
	bLink := r.plantClaim(t, bb.Tenant, bb.Endpoint, "93.184.202.9/32", "link")
	path := rangePath(a.Tenant, bb.Endpoint)

	r.refused(t, b, "B's endpoint under A", path, rangeBody("93.184.202.0/24"), 404, "not_found", "")
	if s := r.claimState(t, bLink); s != "active" {
		t.Fatalf("B's claim is %s", s)
	}
	// The same call with A's range around B's address, so the claim of B is what the cidr would have taken.
	r.refused(t, b, "B's endpoint under A, A's range", path, rangeBody("93.184.201.0/24"), 404, "not_found", "")

	holder, err := r.env.DB.Super(r.env.Ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer holder.Close(r.env.Ctx)
	tx, err := holder.Begin(r.env.Ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.Background())
	if _, err := tx.Exec(r.env.Ctx, `SELECT 1 FROM ctrlz.endpoints WHERE id = $1 FOR UPDATE`, bb.Endpoint); err != nil {
		t.Fatal(err)
	}
	done := make(chan *aresp, 1)
	go func() { done <- b.post(path, rangeBody("93.184.202.0/24")) }()
	// A route that locked B's row first would wait on it and never answer; the wait is on the answer, with a limit.
	testwait.Receive(t, done, 5*time.Second, "the 404 of a route that must not lock an Endpoint that is not the tenant's").want(404, "not_found")
}

// TestAddRangeWithNoTenantSettingIsAnInternalError is the "no row" answer of the function (CLAIMOWN): the seam clears the tenant setting of the
// transaction and then makes the real call, which answers no row. The route must say 500 and write nothing. The empty outcome that comes with
// a missing row would also map to 500, so the guard itself is tested by TestAddRangeWithAnOutcomeButNoRowIsAnInternalError.
func TestAddRangeWithNoTenantSettingIsAnInternalError(t *testing.T) {
	r := newRig(t)
	r.h = r.handler(t, func(d *Deps) {
		d.rangeAdd = func(tx store.Tx, endpoint uuid.UUID, p netip.Prefix) (store.IPAdminAddResult, bool, error) {
			if _, err := tx.DB().Exec(tx.Context(), `SELECT pg_catalog.set_config('ctrlz.tenant_id', '', true)`); err != nil {
				return store.IPAdminAddResult{}, false, err
			}
			return store.Tx.IPClaimAdminAdd(tx, endpoint, p)
		}
	})
	b, _ := r.admin(t)
	a, bb := r.env.A, r.env.B
	r.plantClaim(t, a.Tenant, a.Endpoint, "93.184.201.9/32", "link")
	r.plantClaim(t, bb.Tenant, bb.Endpoint, "93.184.202.9/32", "link")
	r.refused(t, b, "no tenant setting", rangePath(a.Tenant, a.Endpoint), rangeBody("93.184.201.0/24"), 500, "internal", "")
	if n := r.count(t, `SELECT count(*) FROM ctrlz.ip_claims WHERE source = 'admin'`); n != 0 {
		t.Fatalf("%d admin ranges were written", n)
	}
}

// TestAnOwnClaimLimitAbovePlanAdmitsARangeThroughTheRoute is T-336 over HTTP for the range: A and B are on one plan whose max_ip_claims is 1,
// each holding a seeded claim outside the range and a fresh link /32 inside it, so the range needs 2 of 1. A's own limit is 2, so A's range is
// 201, which a LEAST(own, plan) clamp in the function would refuse; B has no own limit and is refused with nothing written, which a leak of
// A's own value to B would admit.
func TestAnOwnClaimLimitAbovePlanAdmitsARangeThroughTheRoute(t *testing.T) {
	r := newRig(t)
	b, _ := r.admin(t)
	a, bb := r.env.A, r.env.B
	pb := planBody("one-claim")
	pb["max_ip_claims"] = 1
	var plan planDoc
	b.post("/plans", pb).want(201, "").json(&plan)
	r.env.Exec(t, `UPDATE ctrlz.tenants SET plan_id = $1 WHERE id IN ($2, $3)`, plan.ID, a.Tenant, bb.Tenant)
	r.plantClaim(t, a.Tenant, a.Endpoint, "93.184.201.9/32", "link")
	r.plantClaim(t, bb.Tenant, bb.Endpoint, "93.184.202.9/32", "link")
	b.put("/tenants/"+a.Tenant.String()+"/entitlements", entitlementsBody(map[string]any{"max_ip_claims": 2})).want(200, "")

	// B first: on the plan's 1 it is refused, and nothing of either tenant moves.
	r.refused(t, b, "B on the plan's limit", rangePath(bb.Tenant, bb.Endpoint), rangeBody("93.184.202.0/24"), 422, "validation_failed", "max_ip_claims:exceeded")
	// A's own 2 admits the range.
	var got struct {
		Cidr   string `json:"cidr"`
		Source string `json:"source"`
	}
	b.post(rangePath(a.Tenant, a.Endpoint), rangeBody("93.184.201.0/24")).want(201, "").json(&got)
	if got.Cidr != "93.184.201.0/24" || got.Source != "admin" {
		t.Fatalf("the answer is %+v", got)
	}
	// And B is still refused after A's success: A's value did not reach B.
	r.refused(t, b, "B after A's range", rangePath(bb.Tenant, bb.Endpoint), rangeBody("93.184.202.0/24"), 422, "validation_failed", "max_ip_claims:exceeded")
	if n := r.count(t, `SELECT count(*) FROM ctrlz.ip_claims WHERE tenant_id = $1 AND source = 'admin'`, bb.Tenant); n != 0 {
		t.Fatalf("B holds %d admin ranges", n)
	}
}

// TestAddRangeNodeAddressIsIpUnavailableWithItsField: a node whose advertised DNS address lies inside the range is 409 ip_unavailable with the
// field cidr:node_address, and it is answered before not_proven (the press here is 25 hours old), so the answer does not tell an admin to ask for
// a press that could never make the range. It fails when the node check is dropped from the function's order or the field is lost on the way.
func TestAddRangeNodeAddressIsIpUnavailableWithItsField(t *testing.T) {
	r := newRig(t)
	b, _ := r.admin(t)
	a := r.env.A
	link := r.plantClaim(t, a.Tenant, a.Endpoint, "93.184.201.9/32", "link")
	r.ageLink(t, link, "25 hours")
	r.addNode(t, 3, "active", "93.184.201.200", "93.184.230.103", "range-node")
	r.refused(t, b, "a node address inside", rangePath(a.Tenant, a.Endpoint), rangeBody("93.184.201.0/24"), 409, "ip_unavailable", "cidr:node_address")
	// The body names no node.
	got := b.post(rangePath(a.Tenant, a.Endpoint), rangeBody("93.184.201.0/24"))
	if strings.Contains(string(got.Body), "93.184.201.200") || strings.Contains(string(got.Body), "range-node") {
		t.Fatalf("the answer names the node: %s", got.Body)
	}
	// Once the press is fresh, the node address still refuses it.
	r.ageLink(t, link, "1 minute")
	r.refused(t, b, "a node address and a fresh press", rangePath(a.Tenant, a.Endpoint), rangeBody("93.184.201.0/24"), 409, "ip_unavailable", "cidr:node_address")
}

// rangeSeamRig is a rig whose range route calls the seam instead of the store function, with a fresh link press of A and of B inside their own
// /24 so that the real call, when the seam makes it, would succeed.
func rangeSeamRig(t *testing.T, seam rangeAddFunc) (*rig, *browser) {
	t.Helper()
	r := newRig(t)
	r.h = r.handler(t, func(d *Deps) { d.rangeAdd = seam })
	b, _ := r.admin(t)
	r.plantClaim(t, r.env.A.Tenant, r.env.A.Endpoint, "93.184.201.9/32", "link")
	r.plantClaim(t, r.env.B.Tenant, r.env.B.Endpoint, "93.184.202.9/32", "link")
	return r, b
}

// TestAddRangeRetriesOnceOnALostRace is the retry rule of 6.5: a lost race (store.ErrConflict, an exclusion violation; store.ErrRetry, a
// deadlock or a timeout) is tried once more, and a second loss is answered by its kind: ErrConflict is 409 ip_unavailable, ErrRetry is the
// usual 503 and is never told to the admin as an address held by someone. Every refusal leaves the whole world as it was. It fails when the
// retry is deleted, when ErrConflict is mapped to a 500, or when ErrRetry is answered as ip_unavailable.
func TestAddRangeRetriesOnceOnALostRace(t *testing.T) {
	for _, tc := range []struct {
		name   string
		lose   error
		losses int // how many calls fail before one is let through (a large number means all of them)
		status int
		code   string
	}{
		{"conflict once", store.ErrConflict, 1, 201, ""},
		{"conflict twice", store.ErrConflict, 1000, 409, "ip_unavailable"},
		{"retry once", store.ErrRetry, 1, 201, ""},
		{"retry twice", store.ErrRetry, 1000, 503, "service_unavailable"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls int
			r, b := rangeSeamRig(t, func(tx store.Tx, endpoint uuid.UUID, p netip.Prefix) (store.IPAdminAddResult, bool, error) {
				calls++
				if calls <= tc.losses {
					return store.IPAdminAddResult{}, false, tc.lose
				}
				return store.Tx.IPClaimAdminAdd(tx, endpoint, p)
			})
			a := r.env.A
			path := rangePath(a.Tenant, a.Endpoint)
			if tc.status != 201 {
				r.refused(t, b, tc.name, path, rangeBody("93.184.201.0/24"), tc.status, tc.code, "")
			} else {
				b.post(path, rangeBody("93.184.201.0/24")).want(201, "")
				if n := r.count(t, `SELECT count(*) FROM ctrlz.ip_claims WHERE tenant_id = $1 AND source = 'admin' AND state = 'active'`, a.Tenant); n != 1 {
					t.Fatalf("%d admin ranges, want 1", n)
				}
				if n := r.count(t, `SELECT count(*) FROM ctrlz.tenant_admin_events WHERE action = 'claim.admin_add'`); n != 1 {
					t.Fatalf("%d events, want 1", n)
				}
				if n := r.count(t, `SELECT count(*) FROM ctrlz.audit_log WHERE action = 'claim.admin_add'`); n != 1 {
					t.Fatalf("%d audit rows, want 1", n)
				}
			}
			if calls != 2 {
				t.Fatalf("the store call ran %d times, want exactly 2 (one try and one retry)", calls)
			}
		})
	}
}

// TestAddRangeWithAnOutcomeButNoRowIsAnInternalError is the guard of the route on its own: the seam makes the real call, which writes the
// range, and reports no row with it. The answer must be 500 with the write rolled back. It fails when the guard is deleted, because the
// outcome `active` that came with the missing row would then be taken as the answer and the route would answer 201.
func TestAddRangeWithAnOutcomeButNoRowIsAnInternalError(t *testing.T) {
	r, b := rangeSeamRig(t, func(tx store.Tx, endpoint uuid.UUID, p netip.Prefix) (store.IPAdminAddResult, bool, error) {
		res, _, err := store.Tx.IPClaimAdminAdd(tx, endpoint, p)
		return res, false, err
	})
	r.refused(t, b, "an outcome with no row", rangePath(r.env.A.Tenant, r.env.A.Endpoint), rangeBody("93.184.201.0/24"), 500, "internal", "")
}

// TestAddRangeForAnAccountInErasureIsTenantState is p7-admin-ops 5.1 on the server: a `deleting` account is read only, so its range is
// refused with 409 tenant_state before any lock or write, whatever the page shows. B, which is not in erasure, still gets its range, and
// the refusal wrote nothing for either tenant.
func TestAddRangeForAnAccountInErasureIsTenantState(t *testing.T) {
	r := newRig(t)
	b, _ := r.admin(t)
	a, bb := r.env.A, r.env.B
	r.plantClaim(t, a.Tenant, a.Endpoint, "93.184.201.9/32", "link")
	r.plantClaim(t, bb.Tenant, bb.Endpoint, "93.184.202.9/32", "link")
	r.env.Exec(t, `UPDATE ctrlz.tenants SET status = 'deleting' WHERE id = $1`, a.Tenant)
	r.refused(t, b, "an account in erasure", rangePath(a.Tenant, a.Endpoint), rangeBody("93.184.201.0/24"), 409, "tenant_state", "")
	b.post(rangePath(a.Tenant, a.Endpoint), rangeBody("93.184.201.0/24")).want(409, "tenant_state")
	b.post(rangePath(bb.Tenant, bb.Endpoint), rangeBody("93.184.202.0/24")).want(201, "")
	if n := r.count(t, `SELECT count(*) FROM ctrlz.ip_claims WHERE tenant_id = $1 AND source = 'admin'`, a.Tenant); n != 0 {
		t.Fatalf("A holds %d admin ranges", n)
	}
}

// TestAddRangeTellsADeletingAccountWhatItReleased is the route half of migration 0205: the range passes the address of B, which is being
// deleted, and B is told its own address and not A's network. Mutations: the notices not written (B's address is gone with no reason
// if the deletion is undone), written for the tenant of the route (A gets one), the range's cidr put in the row.
func TestAddRangeTellsADeletingAccountWhatItReleased(t *testing.T) {
	r := newRig(t)
	b, _ := r.admin(t)
	a, bb := r.env.A, r.env.B
	r.plantClaim(t, a.Tenant, a.Endpoint, "93.184.201.9/32", "link")
	r.plantClaim(t, bb.Tenant, bb.Endpoint, "93.184.201.77/32", "link")
	r.refused(t, b, "a living account's address", rangePath(a.Tenant, a.Endpoint), rangeBody("93.184.201.0/24"), 409, "ip_unavailable", "")
	r.env.Exec(t, `UPDATE ctrlz.tenants SET status = 'deleting' WHERE id = $1`, bb.Tenant)

	b.post(rangePath(a.Tenant, a.Endpoint), rangeBody("93.184.201.0/24")).want(201, "")
	count := func(tenant any, cond string) int {
		return r.count(t, `SELECT count(*) FROM ctrlz.notifications WHERE tenant_id = $1 AND `+cond, tenant)
	}
	if n := count(bb.Tenant, `kind = 'claim_range_released' AND params ->> 'cidr' = '93.184.201.77'`); n != 1 {
		t.Errorf("%d notices of B's released address, want one", n)
	}
	if n := count(bb.Tenant, `(params::text LIKE '%93.184.201.0/24%' OR params::text LIKE '%93.184.201.9%')`); n != 0 {
		t.Errorf("%d notices of B name A's address or range, want none", n)
	}
	if n := count(a.Tenant, `kind = 'claim_range_released'`); n != 0 {
		t.Errorf("%d notices of a released address for A, want none", n)
	}
}

// TestAddRangeAuditsWhatItReleased is the record of support's act on other accounts (review S42-1-2). The released claim rows go at B's
// purge and the notice to B is written after the commit and not retried, so the audit row has to name B's claim by itself. The notice is
// made to fail here: the row is written in the transaction of the range and stays. It holds ids only, never an address. Mutations: the
// released claims left off the event, or the row written after the notices.
func TestAddRangeAuditsWhatItReleased(t *testing.T) {
	r := newRig(t)
	b, _ := r.admin(t)
	a, bb := r.env.A, r.env.B
	r.plantClaim(t, a.Tenant, a.Endpoint, "93.184.201.9/32", "link")
	released := r.plantClaim(t, bb.Tenant, bb.Endpoint, "93.184.201.77/32", "link")
	r.env.Exec(t, `UPDATE ctrlz.tenants SET status = 'deleting' WHERE id = $1`, bb.Tenant)
	r.env.Exec(t, `ALTER TABLE ctrlz.notifications ADD CONSTRAINT test_no_release_notice CHECK (kind <> 'claim_range_released')`)

	b.post(rangePath(a.Tenant, a.Endpoint), rangeBody("93.184.201.0/24")).want(201, "")
	if n := r.count(t, `SELECT count(*) FROM ctrlz.notifications WHERE kind = 'claim_range_released'`); n != 0 {
		t.Fatalf("%d notices were written, so this does not test a failed one", n)
	}
	var claims, tenants, params string
	r.env.Scan(t, `SELECT coalesce(params ->> 'released_claim_ids', ''), coalesce(params ->> 'released_tenant_ids', ''), params::text FROM ctrlz.audit_log WHERE action = 'claim.admin_add'`,
		nil, &claims, &tenants, &params)
	if claims != fmt.Sprintf(`["%s"]`, released) || tenants != fmt.Sprintf(`["%v"]`, bb.Tenant) {
		t.Fatalf("released claims %s of %s, want %s of %v", claims, tenants, released, bb.Tenant)
	}
	if strings.Contains(params, "93.184.") {
		t.Fatalf("the audit row holds an address: %s", params)
	}
}

// The event without a database: every displaced claim beside its account, nothing when nothing was displaced, and no address either way.
func TestRangeAuditNamesWhatItDisplaced(t *testing.T) {
	tenant, endpoint, claim := uuid.New(), uuid.New(), uuid.New()
	released := []store.ReleasedClaim{
		{Tenant: uuid.New(), Claim: uuid.New(), Endpoint: uuid.New(), CIDR: netip.MustParsePrefix("93.184.201.77/32")},
		{Tenant: uuid.New(), Claim: uuid.New(), Endpoint: uuid.New(), CIDR: netip.MustParsePrefix("93.184.201.78/32")},
	}
	got, err := closed.Marshal(rangeAudit(store.IPAdminAddResult{ClaimID: claim, Released: released}, tenant, endpoint, 24, audit.AdminReason("support")))
	if err != nil {
		t.Fatal(err)
	}
	want := fmt.Sprintf(`{"tenant_id":"%s","endpoint_id":"%s","prefix_len":24,"reason":"support","released_claim_ids":["%s","%s"],"released_tenant_ids":["%s","%s"]}`,
		tenant, endpoint, released[0].Claim, released[1].Claim, released[0].Tenant, released[1].Tenant)
	if string(got) != want {
		t.Errorf("params %s, want %s", got, want)
	}
	got, err = closed.Marshal(rangeAudit(store.IPAdminAddResult{ClaimID: claim}, tenant, endpoint, 32, audit.AdminReason("support")))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(got), "released") {
		t.Errorf("a range that displaced nothing names releases: %s", got)
	}
}
