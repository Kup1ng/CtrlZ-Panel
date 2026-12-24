package adminapi

import (
	"fmt"
	"testing"
)

// TestAnAccountBroughtBackIsNotHandedOnUntilItsUserSignsIn (p7-admin-ops 5.11): an administrator takes a deletion back on
// somebody's word, and the owner of a deleted account has no session in which to see what follows. So until the user has signed
// in once, the number is not moved and no sign-in is reset or issued again. A second account is left alone. Catches: the guard
// missing from any of the three functions, its outcome answered as a 503, a guard that never lifts, one that holds an account
// an administrator made and deleted before anybody signed in to it, and the step-up mark gone from the undo.
func TestAnAccountBroughtBackIsNotHandedOnUntilItsUserSignsIn(t *testing.T) {
	r := newRig(t)
	b, _ := r.admin(t)
	u, other := r.newOTUser(t, b), r.newOTUser(t, b)
	signIn := func(who otUser) {
		t.Helper()
		_, res := r.tenantLogin(who.Phone, who.Password, false)
		res.want(200, "")
	}
	// Both have signed in once, so the time of the last sign-in is what decides.
	signIn(u)
	signIn(other)
	// The user's own deletion, as the rows the panel's route writes; the route itself is tried in internal/api.
	r.env.Exec(t, `UPDATE ctrlz.tenants SET status = 'deleting', deleted_at = now() WHERE id = $1`, u.Tenant)
	r.env.Exec(t, `INSERT INTO ctrlz.account_erasures (tenant_id, requested_by, keep_analytics) VALUES ($1, 'user', true)`, u.Tenant)

	b.noStepUp = true
	b.post(fmt.Sprintf("/tenants/%s:undelete", u.Tenant), act()).want(403, "step_up_required")
	b.noStepUp = false
	if r.statusOf(t, u.Tenant) != "deleting" || r.auditCount(t, "tenant.undelete") != 0 {
		t.Fatal("an undelete with no step-up token moved the account")
	}
	b.post(fmt.Sprintf("/tenants/%s:undelete", u.Tenant), act()).want(200, "")

	// The account signs in with the password an administrator issued: neither way of giving it a new one passes.
	before := r.hashOf(t, u)
	b.post(fmt.Sprintf("/tenants/%s/users/%s/one-time-password", u.Tenant, u.User), map[string]any{}).want(409, "user_sign_in_needed")
	b.post(fmt.Sprintf("/tenants/%s/users/%s:reset", u.Tenant, u.User), map[string]any{"kind": "password", "reason": "support"}).want(409, "user_sign_in_needed")
	// With a password of its own, the number is not moved either.
	r.ownPassword(t, u)
	b.post(fmt.Sprintf("/tenants/%s/users/%s:change-phone", u.Tenant, u.User), map[string]any{"phone": nextPhone(), "reason": "support"}).want(409, "user_sign_in_needed")
	if r.hashOf(t, u) != before || !r.waiting(t, u).IsZero() || r.auditCount(t, "user.phone_change_request") != 0 || r.auditCount(t, "user.reset") != 0 {
		t.Fatal("a held account was changed or an audit row was written")
	}

	// The other account was never deleted: nothing holds it.
	r.ownPassword(t, other)
	b.post(fmt.Sprintf("/tenants/%s/users/%s:change-phone", other.Tenant, other.User), map[string]any{"phone": nextPhone(), "reason": "support"}).want(201, "")

	// Its user signs in, and the account is an ordinary one again.
	signIn(u)
	b.post(fmt.Sprintf("/tenants/%s/users/%s:change-phone", u.Tenant, u.User), map[string]any{"phone": nextPhone(), "reason": "support"}).want(201, "")

	// An account an administrator made and deleted before anybody signed in holds nothing to protect: without this it could never
	// be given a password again.
	v := r.newOTUser(t, b)
	b.post(fmt.Sprintf("/tenants/%s:delete", v.Tenant), map[string]any{"phone": v.Phone, "keep_analytics": true, "reason": "user_request"}).want(202, "")
	b.post(fmt.Sprintf("/tenants/%s:undelete", v.Tenant), act()).want(200, "")
	b.post(fmt.Sprintf("/tenants/%s/users/%s/one-time-password", v.Tenant, v.User), map[string]any{}).want(200, "")

	// The alert is for the deletion the user asked for, and for no other.
	if n := r.count(t, `SELECT count(*) FROM ctrlz.alerts WHERE kind = 'user_account_undeleted' AND severity = 'critical'`); n != 1 {
		t.Fatalf("%d alerts, want the one of the user's own deletion", n)
	}
}

// TestADeletionTakenBackKeepsTheSanction (p7-admin-ops 5.11, review ACCOUNT-S4-1): an account that was suspended with its hold when an
// administrator deleted it comes back suspended and held, and the page says so before the undo is confirmed. A second account that was
// active comes back active with neither. Catches: the status written as 'active' whatever it was, the hold not restored, the fact not told
// to the page, and one account's facts applied to the other.
func TestADeletionTakenBackKeepsTheSanction(t *testing.T) {
	r := newRig(t)
	b, _ := r.admin(t)
	suspended, plain := r.newOTUser(t, b), r.newOTUser(t, b)
	type view struct {
		Status    string `json:"status"`
		AdminHold bool   `json:"admin_hold"`
		Erasure   *struct {
			ReturnsSuspended bool `json:"returns_suspended"`
		} `json:"erasure"`
	}
	b.post(tpath(suspended.Tenant, ":suspend"), act()).want(200, "")
	for _, u := range []otUser{suspended, plain} {
		b.post(tpath(u.Tenant, ":delete"), map[string]any{"phone": u.Phone, "keep_analytics": true, "reason": "abuse"}).want(202, "")
	}

	var held, free view
	b.get(tpath(suspended.Tenant, "")).want(200, "").json(&held)
	b.get(tpath(plain.Tenant, "")).want(200, "").json(&free)
	if held.Erasure == nil || !held.Erasure.ReturnsSuspended || free.Erasure == nil || free.Erasure.ReturnsSuspended {
		t.Fatalf("the page before the undo: the suspended account %+v, the other %+v", held.Erasure, free.Erasure)
	}

	b.post(tpath(suspended.Tenant, ":undelete"), act()).want(200, "").json(&held)
	b.post(tpath(plain.Tenant, ":undelete"), act()).want(200, "").json(&free)
	if held.Status != "suspended" || !held.AdminHold || r.statusOf(t, suspended.Tenant) != "suspended" {
		t.Fatalf("the suspended account came back as %q, hold %v", held.Status, held.AdminHold)
	}
	if free.Status != "active" || free.AdminHold || r.statusOf(t, plain.Tenant) != "active" {
		t.Fatalf("the other account came back as %q, hold %v", free.Status, free.AdminHold)
	}
}
