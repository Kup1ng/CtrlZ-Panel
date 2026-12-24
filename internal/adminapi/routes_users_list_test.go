package adminapi

import (
	"net/url"
	"sort"
	"strings"
	"testing"
	"time"
)

// The list of users beyond the filters TestUsersListFilters reads (p7-admin-ops 5.1, T-333): the phone search, the three kinds of "held", the
// erasing filter, the plan filter and has_overrides, with two tenants so that every filter is seen to pick one and leave the other. It also holds
// the "no log" half of T-333 on the real answers: a row of the list and the support page carry only the members of the contract, so a query,
// a domain or a source address cannot arrive by a join someone adds to the statement (the document side is apispec TestNoAdminSchemaCarriesALogField).

func TestUsersListSearchHeldErasingPlanAndOverrides(t *testing.T) {
	r := newRig(t)
	b, _ := r.admin(t)
	a, bb := r.env.A, r.env.B

	type row map[string]any
	list := func(q string) []row {
		t.Helper()
		var page struct {
			Items []row `json:"items"`
		}
		b.get("/users"+q).want(200, "").json(&page)
		return page.Items
	}
	only := func(what string, rows []row, want string) {
		t.Helper()
		if len(rows) != 1 || rows[0]["tenant_id"] != want {
			t.Fatalf("%s gave %v, want the one tenant %s", what, rows, want)
		}
	}
	none := func(what string, rows []row) {
		t.Helper()
		if len(rows) != 0 {
			t.Fatalf("%s gave %v, want no row", what, rows)
		}
	}

	// The phone search finds one account by its full number and not the other.
	only("the phone of A", list("?q="+url.QueryEscape(a.Phone)), a.Tenant.String())
	only("the phone of B", list("?q="+url.QueryEscape(bb.Phone)), bb.Tenant.String())

	// A row has the members of the contract and no others: nothing a log is made of.
	allowed := map[string]bool{"tenant_id": true, "user_id": true, "phone_e164": true, "tenant_status": true, "created_at": true, "last_login_at": true,
		"one_time_password_expires_at": true, "admin_hold": true, "plan_id": true, "plan_name": true, "has_overrides": true, "profile_count": true, "endpoint_count": true}
	for _, rw := range list("") {
		for k := range rw {
			if !allowed[k] {
				t.Errorf("a row of the user list carries %q", k)
			}
		}
	}

	// Held: none to begin with; then an Endpoint hold, a suspended claim; each finds its own tenant only.
	none("held, with nothing held", list("?held=true"))
	b.put(tpath(bb.Tenant, "/endpoints/"+bb.Endpoint.String()+"/hold"), map[string]any{"held": true, "reason": "abuse", "note": noteBody}).want(200, "")
	only("held by an Endpoint hold", list("?held=true"), bb.Tenant.String())
	b.put(tpath(bb.Tenant, "/endpoints/"+bb.Endpoint.String()+"/hold"), map[string]any{"held": false, "reason": "abuse", "note": noteBody}).want(200, "")
	none("held, after the release", list("?held=true"))
	r.env.Exec(t, `UPDATE ctrlz.ip_claims SET state = 'suspended' WHERE id = $1`, a.Claim)
	only("held by a suspended claim", list("?held=true"), a.Tenant.String())

	// has_overrides follows the own limits of the account alone.
	hasOverrides := func(tenant string) bool {
		t.Helper()
		for _, rw := range list("?q=" + tenant) {
			if rw["tenant_id"] == tenant {
				v, _ := rw["has_overrides"].(bool)
				return v
			}
		}
		t.Fatalf("tenant %s is not in the list", tenant)
		return false
	}
	if hasOverrides(a.Tenant.String()) || hasOverrides(bb.Tenant.String()) {
		t.Fatal("has_overrides before any override")
	}
	r.env.Exec(t, `INSERT INTO ctrlz.tenant_entitlements (tenant_id, max_ip_claims) VALUES ($1, 5) ON CONFLICT (tenant_id) DO UPDATE SET max_ip_claims = 5`, a.Tenant)
	if !hasOverrides(a.Tenant.String()) || hasOverrides(bb.Tenant.String()) {
		t.Fatal("has_overrides after an override of A's: it must be true for A and false for B")
	}

	// The plan filter picks the tenants of a plan.
	plan := isoPlan(t, r, "list-plan")
	none("a plan nobody is on", list("?plan_id="+plan))
	b.put(tpath(a.Tenant, "/plan"), map[string]any{"plan_id": plan, "reason": "support"}).want(200, "")
	only("the plan of A", list("?plan_id="+plan), a.Tenant.String())

	// Erasing keeps the accounts that are ending and no other.
	none("erasing, with none ending", list("?erasing=true"))
	r.env.Exec(t, `UPDATE ctrlz.tenants SET status = 'deleting', deleted_at = now() WHERE id = $1`, bb.Tenant)
	only("erasing", list("?erasing=true"), bb.Tenant.String())
	only("status=deleting", list("?status=deleting"), bb.Tenant.String())
}

// TestSupportPageCarriesOnlyTheContractsMembers is the same promise for the page of one account, at the top level, in each Endpoint and in each limit:
// the members of the contract and nothing a lookup leaves behind. The page also names its own account and no other, and carries the end of
// the grace for an account that is not being deleted, which is where the delete dialog reads it.
func TestSupportPageCarriesOnlyTheContractsMembers(t *testing.T) {
	r := newRig(t)
	b, _ := r.admin(t)
	a := r.env.A
	var page map[string]any
	b.get(tpath(a.Tenant, "")).want(200, "").json(&page)
	top := []string{"tenant_id", "user_id", "phone_e164", "locale", "status", "admin_hold", "created_at", "last_login_at", "security", "plan_id", "plan_name",
		"has_overrides", "entitlements", "limits", "endpoints", "claims", "locked_profiles", "open_feedback", "erasure", "events", "delete_undo_until",
		"phone_change"}
	check := func(where string, got map[string]any, allowed []string) {
		t.Helper()
		ok := map[string]bool{}
		for _, k := range allowed {
			ok[k] = true
		}
		var extra []string
		for k := range got {
			if !ok[k] {
				extra = append(extra, k)
			}
		}
		sort.Strings(extra)
		if len(extra) != 0 {
			t.Errorf("%s carries %s", where, strings.Join(extra, ", "))
		}
	}
	check("the support page", page, top)
	// Two tenants: each page is of the account of its path. The dialogs of the page send their acts to these two ids.
	for _, acct := range []struct{ tenant, user string }{{a.Tenant.String(), a.User.String()}, {r.env.B.Tenant.String(), r.env.B.User.String()}} {
		var named map[string]any
		b.get("/tenants/"+acct.tenant).want(200, "").json(&named)
		if named["tenant_id"] != acct.tenant || named["user_id"] != acct.user {
			t.Errorf("the page of %s names tenant %v and user %v", acct.tenant, named["tenant_id"], named["user_id"])
		}
	}
	text, _ := page["delete_undo_until"].(string)
	if at, err := time.Parse(time.RFC3339Nano, text); err != nil || time.Until(at) < 167*time.Hour || time.Until(at) > 169*time.Hour {
		t.Errorf("delete_undo_until of an active account is %q, want seven days ahead", text)
	}
	eps, _ := page["endpoints"].([]any)
	if len(eps) == 0 {
		t.Fatal("the page holds no Endpoint, so the member check proves nothing")
	}
	for _, e := range eps {
		check("an Endpoint of the page", e.(map[string]any), []string{"id", "type", "admin_state", "admin_hold", "first_query_at", "last_query_at"})
	}
	for _, l := range page["limits"].([]any) {
		check("a limit of the page", l.(map[string]any), []string{"key", "limit", "custom", "used"})
	}
}
