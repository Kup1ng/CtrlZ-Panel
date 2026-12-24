package adminapi

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// The tests of package B3 (p7-admin-ops 6 and 13.1): the claim routes of the admin console. They need the database, so they run on GitHub
// (D69). Every case that changes a claim looks at both tenants: B is acted on, and what is A's must be byte for byte as it was.

// tenantRows is a fingerprint of everything an act on a claim may touch of one tenant: its claims, notices, admin events and outbox marks.
func (r *rig) tenantRows(t *testing.T, tenant any) string {
	t.Helper()
	var s string
	r.env.Scan(t, `SELECT md5(concat_ws('|',
	  (SELECT coalesce(string_agg(x::text, ',' ORDER BY x::text), '') FROM ctrlz.ip_claims x WHERE x.tenant_id = $1),
	  (SELECT coalesce(string_agg(x::text, ',' ORDER BY x::text), '') FROM ctrlz.notifications x WHERE x.tenant_id = $1),
	  (SELECT coalesce(string_agg(x::text, ',' ORDER BY x::text), '') FROM ctrlz.tenant_admin_events x WHERE x.tenant_id = $1),
	  (SELECT coalesce(string_agg(x::text, ',' ORDER BY x::text), '') FROM ctrlz.policy_outbox x WHERE x.tenant_id = $1)))`, []any{tenant}, &s)
	return s
}

func (r *rig) claimState(t *testing.T, id string) string {
	t.Helper()
	var s string
	r.env.Scan(t, `SELECT state FROM ctrlz.ip_claims WHERE id = $1`, []any{id}, &s)
	return s
}

func (r *rig) claimAudits(t *testing.T, action string) int {
	return r.count(t, `SELECT count(*) FROM ctrlz.audit_log WHERE action = $1`, action)
}

type suspendResults struct {
	Results []struct {
		TenantID string `json:"tenant_id"`
		ClaimID  string `json:"claim_id"`
		Outcome  string `json:"outcome"`
	} `json:"results"`
}

// TestSuspendClaims is 6.3: a suspension changes the claim, tells the tenant, writes the event and the audit row, and marks the Endpoint set;
// a claim that cannot be suspended is named and leaves nothing behind; and B's claim is never reached through A's tenant id.
func TestSuspendClaims(t *testing.T) {
	r := newRig(t)
	b, _ := r.admin(t)
	a, bb := r.env.A, r.env.B
	r.env.Exec(t, `UPDATE ctrlz.free_dns_settings SET enabled = true`)
	second := r.plantClaim(t, bb.Tenant, bb.Endpoint, "198.51.100.7/32", "link")
	third := r.plantClaim(t, bb.Tenant, bb.Endpoint, "198.51.100.8/32", "link")
	aBefore := r.tenantRows(t, a.Tenant)
	marksBefore := r.count(t, `SELECT count(*) FROM ctrlz.policy_outbox WHERE tenant_id = $1 AND aggregate_type = 'endpoint_set'`, bb.Tenant)
	item := func(tenant, claim any) map[string]any {
		return map[string]any{"tenant_id": fmt.Sprint(tenant), "claim_id": fmt.Sprint(claim)}
	}

	// One claim of B, with the free DNS on.
	var got suspendResults
	b.post("/ip-claims:suspend", map[string]any{"reason": "abuse", "note": "node report", "items": []any{item(bb.Tenant, bb.Claim)}}).want(200, "").json(&got)
	if len(got.Results) != 1 || got.Results[0].Outcome != "suspended" || got.Results[0].ClaimID != bb.Claim.String() {
		t.Fatalf("results = %+v", got)
	}
	if s := r.claimState(t, bb.Claim.String()); s != "suspended" {
		t.Fatalf("the claim is %s", s)
	}
	var params, free string
	r.env.Scan(t, `SELECT params::text, params ->> 'free_dns' FROM ctrlz.notifications WHERE tenant_id = $1 AND kind = 'claim_suspended'`, []any{bb.Tenant}, &params, &free)
	if free != "yes" || !strings.Contains(params, "10.2.0.1/32") {
		t.Fatalf("notice params = %s", params)
	}
	var reason, note string
	var admin string
	r.env.Scan(t, `SELECT reason, note, admin_id::text FROM ctrlz.tenant_admin_events WHERE tenant_id = $1 AND action = 'claim.suspend'`, []any{bb.Tenant}, &reason, &note, &admin)
	if reason != "abuse" || note != "node report" || admin != seedAdmin.String() {
		t.Fatalf("event = %q %q %q", reason, note, admin)
	}
	if n := r.count(t, `SELECT count(*) FROM ctrlz.policy_outbox WHERE tenant_id = $1 AND aggregate_type = 'endpoint_set'`, bb.Tenant); n <= marksBefore {
		t.Fatalf("no endpoint_set mark: %d before, %d after", marksBefore, n)
	}
	// The audit row names the claim and the reason, and never the note: that lives with the account.
	var target, aReason, aTenant string
	var hasNote bool
	r.env.Scan(t, `SELECT target, params ->> 'reason', params ->> 'tenant_id', params ? 'note' FROM ctrlz.audit_log WHERE action = 'claim.suspend'`, []any{}, &target, &aReason, &aTenant, &hasNote)
	if target != "claim:"+bb.Claim.String() || aReason != "abuse" || aTenant != bb.Tenant.String() || hasNote {
		t.Fatalf("audit = %q %q %q note=%v", target, aReason, aTenant, hasNote)
	}
	if r.tenantRows(t, a.Tenant) != aBefore {
		t.Fatal("A's rows moved when B's claim was suspended")
	}

	// The same claim again is claim_state and writes nothing at all: no second notice, event or audit row.
	bRows := r.tenantRows(t, bb.Tenant)
	audits := r.claimAudits(t, "claim.suspend")
	b.post("/ip-claims:suspend", map[string]any{"reason": "abuse", "items": []any{item(bb.Tenant, bb.Claim)}}).want(200, "").json(&got)
	if got.Results[0].Outcome != "claim_state" {
		t.Fatalf("second suspension = %+v", got)
	}
	if r.tenantRows(t, bb.Tenant) != bRows || r.claimAudits(t, "claim.suspend") != audits {
		t.Fatal("a refused suspension left a row behind")
	}

	// A batch: each item has its own answer, in the order sent, and a refused one does not stop the others. With the free DNS off the notice says so.
	r.env.Exec(t, `UPDATE ctrlz.free_dns_settings SET enabled = false`)
	unknown := "00000000-0000-7000-8000-00000000dead"
	b.post("/ip-claims:suspend", map[string]any{"reason": "security", "items": []any{
		item(bb.Tenant, unknown), item(bb.Tenant, second), item(bb.Tenant, bb.Claim), item(a.Tenant, third), item(bb.Tenant, third),
	}}).want(200, "").json(&got)
	want := []string{"not_found", "suspended", "claim_state", "not_found", "suspended"}
	if len(got.Results) != len(want) {
		t.Fatalf("results = %+v", got)
	}
	for i, w := range want {
		if got.Results[i].Outcome != w {
			t.Errorf("item %d is %s, want %s", i, got.Results[i].Outcome, w)
		}
	}
	// One row for each claim the batch suspended and none for the refused items: why suspendIpClaims is named in apispec.AuditExempt and declares no
	// single event (X1, p7-admin-ops 13.2).
	if n := r.claimAudits(t, "claim.suspend") - audits; n != 2 {
		t.Errorf("a batch that suspended 2 claims left %d claim.suspend rows, want 2", n)
	}
	// B's third claim was named with A's tenant id first: that is not_found and the claim stayed active until the item that named B.
	if r.claimState(t, second) != "suspended" || r.claimState(t, third) != "suspended" {
		t.Fatal("a claim that was asked for with its own tenant is not suspended")
	}
	r.env.Scan(t, `SELECT params ->> 'free_dns' FROM ctrlz.notifications WHERE tenant_id = $1 AND params ->> 'cidr' = '198.51.100.7/32'`, []any{bb.Tenant}, &free)
	if free != "no" {
		t.Fatalf("the notice says free_dns = %q with the switch off", free)
	}

	// A's claim by B's tenant id, and the reverse: not_found, and nothing of either tenant moves.
	aBefore, bRows = r.tenantRows(t, a.Tenant), r.tenantRows(t, bb.Tenant)
	b.post("/ip-claims:suspend", map[string]any{"reason": "test", "items": []any{item(bb.Tenant, a.Claim), item(a.Tenant, bb.Claim)}}).want(200, "").json(&got)
	if got.Results[0].Outcome != "not_found" || got.Results[1].Outcome != "not_found" {
		t.Fatalf("cross results = %+v", got)
	}
	if r.claimState(t, a.Claim.String()) != "active" || r.tenantRows(t, a.Tenant) != aBefore || r.tenantRows(t, bb.Tenant) != bRows {
		t.Fatal("a claim moved through the other tenant's id")
	}

	// The nil UUID passes the schema pattern but names no tenant: its item is not_found and the items around it are still done (the call used to
	// answer 500 there, after the earlier items were committed). A released claim is claim_state, like any claim that is not active.
	nilTenant := "00000000-0000-0000-0000-000000000000"
	fourth := r.plantClaim(t, bb.Tenant, bb.Endpoint, "198.51.100.9/32", "link")
	released := r.plantClaim(t, bb.Tenant, bb.Endpoint, "198.51.100.10/32", "link")
	r.env.Exec(t, `UPDATE ctrlz.ip_claims SET state = 'released' WHERE id = $1`, released)
	b.post("/ip-claims:suspend", map[string]any{"reason": "abuse", "items": []any{
		item(bb.Tenant, fourth), item(nilTenant, fourth), item(bb.Tenant, released),
	}}).want(200, "").json(&got)
	if len(got.Results) != 3 || got.Results[0].Outcome != "suspended" || got.Results[1].Outcome != "not_found" || got.Results[2].Outcome != "claim_state" {
		t.Fatalf("nil tenant and released results = %+v", got)
	}
	if r.claimState(t, fourth) != "suspended" || r.claimState(t, released) != "released" {
		t.Fatal("the items around the nil tenant item were not handled on their own")
	}

	// The request itself: the reason is closed, a list has one to 200 items, an item is a pair of ids.
	b.post("/ip-claims:suspend", map[string]any{"reason": "because", "items": []any{item(bb.Tenant, bb.Claim)}}).want(400, "")
	b.post("/ip-claims:suspend", map[string]any{"reason": "abuse", "items": []any{}}).want(400, "")
	over := make([]any, 201)
	for i := range over {
		over[i] = item(bb.Tenant, bb.Claim)
	}
	b.post("/ip-claims:suspend", map[string]any{"reason": "abuse", "items": over}).want(400, "")
}

// TestSuspendClaimsEachKeepTheirOwnMark holds that every suspended claim writes a mark of its own, also when one tenant has several claims in
// the call. The mark is unique on (tenant, aggregate, batch): under one shared batch id the second claim of a tenant would write nothing, and a
// compile between the two commits would delete the only mark and leave the second suspension out of the nodes' view (P7B3-r2-1).
func TestSuspendClaimsEachKeepTheirOwnMark(t *testing.T) {
	r := newRig(t)
	b, _ := r.admin(t)
	a, bb := r.env.A, r.env.B
	second := r.plantClaim(t, bb.Tenant, bb.Endpoint, "198.51.100.17/32", "link")
	third := r.plantClaim(t, a.Tenant, a.Endpoint, "198.51.100.18/32", "link")
	var from time.Time
	r.env.Scan(t, `SELECT clock_timestamp()`, []any{}, &from)
	b.post("/ip-claims:suspend", map[string]any{"reason": "abuse", "items": []any{
		map[string]any{"tenant_id": bb.Tenant.String(), "claim_id": bb.Claim.String()},
		map[string]any{"tenant_id": bb.Tenant.String(), "claim_id": second},
		map[string]any{"tenant_id": a.Tenant.String(), "claim_id": third},
	}}).want(200, "")
	if n := r.count(t, `SELECT count(*) FROM ctrlz.policy_outbox WHERE aggregate_type = 'endpoint_set' AND created_at > $1`, from); n != 3 {
		t.Fatalf("%d marks, want one for each of the three claims", n)
	}
	if n := r.count(t, `SELECT count(*) FROM ctrlz.policy_outbox WHERE aggregate_type = 'endpoint_set' AND tenant_id = $1 AND created_at > $2`, bb.Tenant, from); n != 2 {
		t.Fatalf("%d marks of the tenant with two claims, want 2", n)
	}
}

// TestSuspendClaimsRollsBackWithTheRowsItWrote is the fault row of 13.4: a database that refuses the last statement of the transaction (the
// audit row) leaves the claim active, the tenant told nothing and no event written, so a suspension is never half done.
func TestSuspendClaimsRollsBackWithTheRowsItWrote(t *testing.T) {
	r := newRig(t)
	b, _ := r.admin(t)
	bb := r.env.B
	before := r.tenantRows(t, bb.Tenant)
	r.env.Exec(t, `CREATE OR REPLACE FUNCTION ctrlz.b3_refuse_audit() RETURNS trigger LANGUAGE plpgsql AS $$
	BEGIN IF NEW.action = 'claim.suspend' THEN RAISE EXCEPTION 'injected'; END IF; RETURN NEW; END $$;
	CREATE TRIGGER b3_refuse_audit BEFORE INSERT ON ctrlz.audit_log FOR EACH ROW EXECUTE FUNCTION ctrlz.b3_refuse_audit()`)
	t.Cleanup(func() {
		r.env.Exec(t, `DROP TRIGGER IF EXISTS b3_refuse_audit ON ctrlz.audit_log; DROP FUNCTION IF EXISTS ctrlz.b3_refuse_audit()`)
	})
	res := b.post("/ip-claims:suspend", map[string]any{"reason": "abuse", "items": []any{map[string]any{"tenant_id": bb.Tenant.String(), "claim_id": bb.Claim.String()}}})
	if res.Code < 500 {
		t.Fatalf("a failed audit write answered %d %s", res.Code, res.Body)
	}
	if r.tenantRows(t, bb.Tenant) != before || r.claimState(t, bb.Claim.String()) != "active" {
		t.Fatal("a suspension whose audit row failed left rows behind")
	}
}

// TestLiftClaim is 6.3 as built on D82: a lift ends the suspension by releasing the claim, never by making it active again.
func TestLiftClaim(t *testing.T) {
	r := newRig(t)
	b, _ := r.admin(t)
	a, bb := r.env.A, r.env.B
	const nilTenant = "00000000-0000-0000-0000-000000000000"
	lift := func(tenant, claim any) *aresp {
		return b.post(fmt.Sprintf("/tenants/%s/ip-claims/%s:lift", tenant, claim), map[string]any{"reason": "support", "note": "owner called"})
	}
	b.post("/ip-claims:suspend", map[string]any{"reason": "abuse", "items": []any{map[string]any{"tenant_id": bb.Tenant.String(), "claim_id": bb.Claim.String()}}}).want(200, "")
	marks := r.count(t, `SELECT count(*) FROM ctrlz.policy_outbox WHERE tenant_id = $1 AND aggregate_type = 'endpoint_set'`, bb.Tenant)

	// Another tenant's id, an unknown claim and an active claim: refused, and nothing moves.
	aRows, bRows := r.tenantRows(t, a.Tenant), r.tenantRows(t, bb.Tenant)
	audits := r.claimAudits(t, "claim.lift")
	b.post(fmt.Sprintf("/tenants/%s/ip-claims/%s:lift", a.Tenant, bb.Claim), map[string]any{"reason": "support"}).want(404, "not_found")
	b.post(fmt.Sprintf("/tenants/%s/ip-claims/%s:lift", bb.Tenant, a.Claim), map[string]any{"reason": "support"}).want(404, "not_found")
	b.post(fmt.Sprintf("/tenants/%s/ip-claims/%s:lift", bb.Tenant, "00000000-0000-7000-8000-00000000dead"), map[string]any{"reason": "support"}).want(404, "not_found")
	b.post(fmt.Sprintf("/tenants/%s/ip-claims/%s:lift", a.Tenant, a.Claim), map[string]any{"reason": "support"}).want(409, "claim_state")
	// The nil UUID passes the schema pattern and names no tenant: 404, not the 500 of the store's refusal.
	b.post(fmt.Sprintf("/tenants/%s/ip-claims/%s:lift", nilTenant, bb.Claim), map[string]any{"reason": "support"}).want(404, "not_found")
	if r.tenantRows(t, a.Tenant) != aRows || r.tenantRows(t, bb.Tenant) != bRows || r.claimAudits(t, "claim.lift") != audits {
		t.Fatal("a refused lift left a row behind")
	}

	// The lift: released, with the notice, the event and the audit row.
	var out struct {
		ID    string `json:"id"`
		State string `json:"state"`
		CIDR  string `json:"cidr"`
	}
	lift(bb.Tenant, bb.Claim).want(200, "").json(&out)
	if out.ID != bb.Claim.String() || out.State != "released" || out.CIDR != bb.Prefix {
		t.Fatalf("answer = %+v", out)
	}
	if s := r.claimState(t, bb.Claim.String()); s != "released" {
		t.Fatalf("the claim is %s: a lift must never make a claim active", s)
	}
	if n := r.count(t, `SELECT count(*) FROM ctrlz.notifications WHERE tenant_id = $1 AND kind = 'claim_lifted' AND params ->> 'cidr' = $2`, bb.Tenant, bb.Prefix); n != 1 {
		t.Fatalf("%d lift notices", n)
	}
	if n := r.count(t, `SELECT count(*) FROM ctrlz.tenant_admin_events WHERE tenant_id = $1 AND action = 'claim.lift' AND reason = 'support' AND note = 'owner called'`, bb.Tenant); n != 1 {
		t.Fatalf("%d lift events", n)
	}
	if n := r.claimAudits(t, "claim.lift"); n != audits+1 {
		t.Fatalf("%d lift audit rows after %d", n, audits)
	}
	if r.tenantRows(t, a.Tenant) != aRows {
		t.Fatal("A's rows moved when B's claim was lifted")
	}
	// A suspended claim was never compiled, so a lift marks nothing for the nodes (6.3 as built).
	if n := r.count(t, `SELECT count(*) FROM ctrlz.policy_outbox WHERE tenant_id = $1 AND aggregate_type = 'endpoint_set'`, bb.Tenant); n != marks {
		t.Fatalf("a lift wrote an endpoint_set mark: %d before, %d after", marks, n)
	}
	// The second lift finds a released claim.
	lift(bb.Tenant, bb.Claim).want(409, "claim_state")
	if n := r.count(t, `SELECT count(*) FROM ctrlz.notifications WHERE tenant_id = $1 AND kind = 'claim_lifted'`, bb.Tenant); n != 1 {
		t.Fatalf("a refused lift wrote a notice: %d", n)
	}
}

// TestClaimApprovalRoutesAreGone holds that the admin API has no approval of a claim (D82, package B3X): both old verbs are unknown routes
// (404) for a claim of either tenant, and a call writes no row. The test fails if a handler for either verb comes back.
func TestClaimApprovalRoutesAreGone(t *testing.T) {
	r := newRig(t)
	b, _ := r.admin(t)
	a, bb := r.env.A, r.env.B
	aRows, bRows := r.tenantRows(t, a.Tenant), r.tenantRows(t, bb.Tenant)
	audits := r.count(t, `SELECT count(*) FROM ctrlz.audit_log`)
	body := map[string]any{"reason": "support"}
	for _, verb := range []string{"approve", "unapprove"} {
		b.post(fmt.Sprintf("/tenants/%s/ip-claims/%s:%s", bb.Tenant, bb.Claim, verb), body).want(404, "not_found")
		b.post(fmt.Sprintf("/tenants/%s/ip-claims/%s:%s", a.Tenant, bb.Claim, verb), body).want(404, "not_found")
	}
	if r.tenantRows(t, a.Tenant) != aRows || r.tenantRows(t, bb.Tenant) != bRows || r.count(t, `SELECT count(*) FROM ctrlz.audit_log`) != audits {
		t.Fatal("a call to a removed approval route wrote a row")
	}
}

type claimPage struct {
	Items []struct {
		ID       string `json:"id"`
		TenantID string `json:"tenant_id"`
		Phone    string `json:"tenant_phone_e164"`
		State    string `json:"state"`
		Source   string `json:"source"`
		CIDR     string `json:"cidr"`
		Overlaps bool   `json:"overlaps"`
		Approved bool   `json:"approved_by_admin"`
	} `json:"items"`
	Next string `json:"next_cursor"`
}

// TestListClaims is 6.1: the views, the tenant filter, the tenant's phone, the overlap flag and the paging.
func TestListClaims(t *testing.T) {
	r := newRig(t)
	b, _ := r.admin(t)
	a, bb := r.env.A, r.env.B
	var page claimPage

	// Both seeded claims are live and proven. No view means every claim (the old `waiting` default listed none, whatever the table held), and the
	// `waiting` view left the contract with the approval (D82), so asking for it is a schema failure.
	b.get("/ip-claims").want(200, "").json(&page)
	if len(page.Items) != 2 {
		t.Fatalf("default view = %+v", page.Items)
	}
	b.get("/ip-claims?view=waiting").want(400, "")
	b.get("/ip-claims?view=suspended").want(200, "").json(&page)
	if len(page.Items) != 0 {
		t.Fatalf("suspended view = %+v", page.Items)
	}
	b.get("/ip-claims?view=all").want(200, "").json(&page)
	if len(page.Items) != 2 {
		t.Fatalf("all view = %+v", page.Items)
	}
	for _, it := range page.Items {
		wantTenant, wantPhone := bb.Tenant.String(), bb.Phone
		if it.TenantID == a.Tenant.String() {
			wantTenant, wantPhone = a.Tenant.String(), a.Phone
		}
		if it.TenantID != wantTenant || it.Phone != wantPhone || it.State != "active" || it.Overlaps || it.Approved {
			t.Errorf("row = %+v", it)
		}
	}

	// One tenant only.
	b.get("/ip-claims?view=all&tenant_id="+bb.Tenant.String()).want(200, "").json(&page)
	if len(page.Items) != 1 || page.Items[0].TenantID != bb.Tenant.String() || page.Items[0].CIDR != bb.Prefix {
		t.Fatalf("B's claims = %+v", page.Items)
	}

	// A filter on the nil UUID names no tenant: an empty page, and never every tenant's claims.
	b.get("/ip-claims?view=all&tenant_id=00000000-0000-0000-0000-000000000000").want(200, "").json(&page)
	if len(page.Items) != 0 {
		t.Fatalf("the nil tenant filter listed %+v", page.Items)
	}

	// B's claim is suspended and A holds a range over its address: the suspended row says another tenant's live claim overlaps it, and the
	// live range does not (a suspended claim is not a claim that serves).
	r.env.Exec(t, `UPDATE ctrlz.ip_claims SET state = 'suspended' WHERE id = $1`, bb.Claim)
	r.plantClaim(t, a.Tenant, a.Endpoint, "10.2.0.0/24", "admin")
	b.get("/ip-claims?view=suspended").want(200, "").json(&page)
	if len(page.Items) != 1 || page.Items[0].ID != bb.Claim.String() || !page.Items[0].Overlaps {
		t.Fatalf("suspended view = %+v", page.Items)
	}
	b.get("/ip-claims?view=all&tenant_id="+a.Tenant.String()).want(200, "").json(&page)
	for _, it := range page.Items {
		if it.Overlaps {
			t.Errorf("a live claim is marked as overlapped by a suspended one: %+v", it)
		}
	}

	// Paging: one row a page, newest first, each row once.
	seen := map[string]bool{}
	cursor := ""
	for i := 0; i < 5; i++ {
		path := "/ip-claims?view=all&limit=1"
		if cursor != "" {
			path += "&cursor=" + cursor
		}
		b.get(path).want(200, "").json(&page)
		for _, it := range page.Items {
			if seen[it.ID] {
				t.Fatalf("%s came twice", it.ID)
			}
			seen[it.ID] = true
		}
		if page.Next == "" {
			break
		}
		cursor = page.Next
	}
	if len(seen) != 3 {
		t.Fatalf("paging gave %d claims, want 3", len(seen))
	}
	b.get("/ip-claims?view=everything").want(400, "")
	b.get("/ip-claims?tenant_id=not-a-uuid").want(400, "")
	b.get("/ip-claims?cursor=!!").want(400, "")
}

// serviceRows fingerprints everything of one tenant that is its service apart from the one claim named: the account row, the Endpoints with their
// protocols and switches, addresses, clients, schedule and profiles with their options and rules, and its other claims. A suspension of one claim
// may change that claim and nothing here (6.3: the tenant loses only its filtered service on that address).
func (r *rig) serviceRows(t *testing.T, tenant any, except string) string {
	t.Helper()
	agg := func(table, key string) string {
		return fmt.Sprintf(`(SELECT coalesce(string_agg(x::text, ',' ORDER BY x::text), '') FROM ctrlz.%s x WHERE x.%s = $1)`, table, key)
	}
	var s string
	r.env.Scan(t, `SELECT md5(concat_ws('|', `+strings.Join([]string{
		agg("tenants", "id"), agg("endpoints", "tenant_id"), agg("endpoint_ddns_hosts", "tenant_id"), agg("authorized_ips", "tenant_id"),
		agg("clients", "tenant_id"), agg("schedule_windows", "tenant_id"), agg("profiles", "tenant_id"), agg("profile_options", "tenant_id"),
		agg("rules", "tenant_id"),
		`(SELECT coalesce(string_agg(x::text, ',' ORDER BY x::text), '') FROM ctrlz.ip_claims x WHERE x.tenant_id = $1 AND x.id <> $2::uuid)`,
	}, ",")+`))`, []any{tenant, except}, &s)
	return s
}

// TestSuspendClaimLeavesTheRestOfTheTenantsService is 6.3 (T-355) for "the tenant loses only the filtered service on that address": the suspension
// changes the claim row to suspended and nothing else of the tenant's service, not its Endpoint (and so none of its protocols or switches), not its
// other claims, and the same for a claim the tenant had suspended and then had lifted; the other tenant's service is untouched throughout.
func TestSuspendClaimLeavesTheRestOfTheTenantsService(t *testing.T) {
	r := newRig(t)
	b, _ := r.admin(t)
	a, bb := r.env.A, r.env.B
	target := r.plantClaim(t, bb.Tenant, bb.Endpoint, "198.51.100.21/32", "link")
	r.plantClaim(t, bb.Tenant, bb.Endpoint, "198.51.100.22/32", "link")
	r.plantClaim(t, a.Tenant, a.Endpoint, "198.51.100.23/32", "link")
	beforeB, beforeA := r.serviceRows(t, bb.Tenant, target), r.serviceRows(t, a.Tenant, target)
	otherClaims := r.count(t, `SELECT count(*) FROM ctrlz.ip_claims WHERE tenant_id = $1 AND id <> $2::uuid AND state = 'active'`, bb.Tenant, target)
	if otherClaims == 0 {
		t.Fatal("the tenant has no other active claim, so the comparison proves nothing")
	}
	item := []any{map[string]any{"tenant_id": bb.Tenant.String(), "claim_id": target}}
	b.post("/ip-claims:suspend", map[string]any{"reason": "abuse", "items": item}).want(200, "")
	if r.claimState(t, target) != "suspended" {
		t.Fatal("the claim was not suspended")
	}
	if got := r.serviceRows(t, bb.Tenant, target); got != beforeB {
		t.Fatal("suspending one claim changed something else of the tenant's service (an Endpoint, a protocol, a switch, a client, a profile or another claim)")
	}
	if got := r.count(t, `SELECT count(*) FROM ctrlz.ip_claims WHERE tenant_id = $1 AND id <> $2::uuid AND state = 'active'`, bb.Tenant, target); got != otherClaims {
		t.Fatalf("the tenant has %d other active claims after the suspension, was %d", got, otherClaims)
	}
	if got := r.serviceRows(t, a.Tenant, target); got != beforeA {
		t.Fatal("suspending B's claim changed A's service")
	}
	// The lift ends in released and moves nothing else of the service either.
	b.post(fmt.Sprintf("/tenants/%s/ip-claims/%s:lift", bb.Tenant, target), map[string]any{"reason": "support"}).want(200, "")
	if s := r.claimState(t, target); s != "released" {
		t.Fatalf("the lifted claim is %s, want released (never active, 6.3)", s)
	}
	if got := r.serviceRows(t, bb.Tenant, target); got != beforeB {
		t.Fatal("lifting a claim changed something else of the tenant's service")
	}
}

// TestDeleteARange is 6.4: support takes back a range it made. It is released, the nodes are told, the customer gets one neutral notice,
// and nothing but an active range of that tenant can be ended this way. Mutations: the `source = 'admin'` predicate of the statement and
// the route's look dropped (the press-made claim would end); no MarkDirty (no new outbox mark); the tenant of the path ignored (A's rows
// move, or A's id reaches B's range).
func TestDeleteARange(t *testing.T) {
	r := newRig(t)
	b, _ := r.admin(t)
	a, bb := r.env.A, r.env.B
	del := func(tenant, claim any) *aresp {
		return b.post(fmt.Sprintf("/tenants/%s/ip-claims/%s:delete", tenant, claim), map[string]any{"reason": "support", "note": "wrong width"})
	}
	mine := r.plantClaim(t, a.Tenant, a.Endpoint, "93.184.240.0/24", "admin")
	theirs := r.plantClaim(t, bb.Tenant, bb.Endpoint, "93.184.241.0/24", "admin")
	aRows, bRows := r.tenantRows(t, a.Tenant), r.tenantRows(t, bb.Tenant)

	// Another tenant's claim, a claim a press made, and the nil tenant: refused, and nothing is written for anybody.
	del(a.Tenant, theirs).want(404, "not_found")
	del(bb.Tenant, mine).want(404, "not_found")
	del(bb.Tenant, bb.Claim).want(409, "claim_state")
	del("00000000-0000-0000-0000-000000000000", theirs).want(404, "not_found")
	if r.tenantRows(t, a.Tenant) != aRows || r.tenantRows(t, bb.Tenant) != bRows || r.claimAudits(t, "claim.admin_delete") != 0 {
		t.Fatal("a refused delete left a row behind")
	}

	marks := r.count(t, `SELECT count(*) FROM ctrlz.policy_outbox WHERE tenant_id = $1 AND aggregate_type = 'endpoint_set'`, bb.Tenant)
	del(bb.Tenant, theirs).want(200, "")
	if s := r.claimState(t, theirs); s != "released" {
		t.Fatalf("the range is %s, want released", s)
	}
	if n := r.count(t, `SELECT count(*) FROM ctrlz.policy_outbox WHERE tenant_id = $1 AND aggregate_type = 'endpoint_set'`, bb.Tenant); n != marks+1 {
		t.Errorf("%d endpoint_set marks after %d: the nodes were not told", n, marks)
	}
	if n := r.count(t, `SELECT count(*) FROM ctrlz.notifications WHERE tenant_id = $1 AND kind = 'claim_range_deleted' AND params ->> 'cidr' = '93.184.241.0/24'`, bb.Tenant); n != 1 {
		t.Errorf("%d notices, want one", n)
	}
	if n := r.count(t, `SELECT count(*) FROM ctrlz.notifications WHERE tenant_id = $1 AND kind IN ('claim_suspended', 'claim_lifted')`, bb.Tenant); n != 0 {
		t.Errorf("%d notices of a suspension: the customer was told they were suspended", n)
	}
	if n := r.count(t, `SELECT count(*) FROM ctrlz.tenant_admin_events WHERE tenant_id = $1 AND action = 'claim.admin_delete' AND note = 'wrong width'`, bb.Tenant); n != 1 {
		t.Errorf("%d admin events, want one", n)
	}
	if n := r.claimAudits(t, "claim.admin_delete"); n != 1 {
		t.Errorf("%d audit rows, want one", n)
	}
	if r.tenantRows(t, a.Tenant) != aRows {
		t.Error("A's rows moved when B's range was deleted")
	}
	// Written out, not through del: the lint of documented error codes reads the path from the call that asserts it.
	b.post(fmt.Sprintf("/tenants/%s/ip-claims/%s:delete", bb.Tenant, theirs), map[string]any{"reason": "support"}).want(409, "claim_state")
}
