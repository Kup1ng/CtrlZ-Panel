package adminapi

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

// The routes that ask for and stop a change of a user's number (p7-admin-ops 5.12). The rules that protect the person are in the database
// and are tried there (internal/store/catalogtest); here each answer of the two routes is driven through the real pipeline.

// ownPassword ends the one-time password of a new account: a change of number is refused while an administrator's password works.
func (r *rig) ownPassword(t *testing.T, u otUser) {
	t.Helper()
	r.env.Exec(t, `UPDATE ctrlz.users SET must_reset = false, password_expires_at = NULL WHERE id = $1`, u.User)
}

// numberOf is the account's number as stored.
func (r *rig) numberOf(t *testing.T, u otUser) string {
	t.Helper()
	var s string
	r.env.Scan(t, `SELECT phone_e164 FROM ctrlz.users WHERE id = $1`, []any{u.User}, &s)
	return s
}

// waiting is the date a waiting change of the account is due, zero when none waits.
func (r *rig) waiting(t *testing.T, u otUser) time.Time {
	t.Helper()
	var at time.Time
	r.env.Scan(t, `SELECT coalesce(max(apply_after), '0001-01-01Z') FROM ctrlz.admin_phone_changes WHERE tenant_id = $1 AND ended_at IS NULL`,
		[]any{u.Tenant}, &at)
	return at
}

type phoneChangeBody struct {
	ID          uuid.UUID `json:"id"`
	Masked      string    `json:"new_phone_masked"`
	RequestedAt time.Time `json:"requested_at"`
	ApplyAfter  time.Time `json:"apply_after"`
}

// TestChangeUserPhoneFlow: a granted request waits 72 hours and changes no number; a second one is refused and moves nothing; the support
// page shows it; while it waits no reset or re-issue passes; any administrator stops it. Catches: the number written at the request, a
// second request that replaces the first, the audit row or the event left out or doubled, the full number in the audit row, and a cancel
// that leaves the change waiting.
func TestChangeUserPhoneFlow(t *testing.T) {
	r := newRig(t)
	b, _ := r.admin(t)
	u, other := r.newOTUser(t, b), r.newOTUser(t, b)
	r.ownPassword(t, u)
	r.ownPassword(t, other)
	old, number := r.numberOf(t, u), nextPhone()

	var got phoneChangeBody
	res := b.post(fmt.Sprintf("/tenants/%s/users/%s:change-phone", u.Tenant, u.User), map[string]any{"phone": number, "reason": "support", "note": noteBody})
	res.want(201, "").json(&got)
	if wait := got.ApplyAfter.Sub(got.RequestedAt); wait != 72*time.Hour {
		t.Fatalf("the change waits %s", wait)
	}
	if !strings.Contains(got.Masked, "*") || strings.Contains(string(res.Body), number[1:]) {
		t.Fatalf("the answer shows the number: %q", got.Masked)
	}
	if r.numberOf(t, u) != old {
		t.Fatal("the number changed at the request")
	}
	if r.auditCount(t, "user.phone_change_request") != 1 || r.eventCount(t, u.Tenant, "user.phone_change_request") != 1 {
		t.Fatal("a request leaves one audit row and one event row")
	}
	if n := r.count(t, `SELECT count(*) FROM ctrlz.audit_log WHERE action = 'user.phone_change_request' AND params::text LIKE '%' || $1 || '%'`, number[1:]); n != 0 {
		t.Fatal("the number reached the audit log in full")
	}
	// Nor in part: the row outlives the account (T407-admin-S3). Mutation it catches: the masked number written into the chain again.
	if n := r.count(t, `SELECT count(*) FROM ctrlz.audit_log WHERE action = 'user.phone_change_request' AND (params ? 'new_masked' OR params::text LIKE '%*%')`); n != 0 {
		t.Fatal("a part of the number is in the permanent chain")
	}

	// A second act cannot shorten the wait or move it.
	due := r.waiting(t, u)
	b.post(fmt.Sprintf("/tenants/%s/users/%s:change-phone", u.Tenant, u.User), map[string]any{"phone": nextPhone(), "reason": "support"}).want(409, "conflict")
	if !r.waiting(t, u).Equal(due) || r.auditCount(t, "user.phone_change_request") != 1 {
		t.Fatal("a second request moved the waiting one or wrote an audit row")
	}
	// Nor can another act take the account while it waits.
	b.post(tpath(u.Tenant, "/users/"+u.User.String()+":reset"), map[string]any{"kind": "password", "reason": "support"}).want(409, "reset_too_soon")

	// The support page shows it on this account and on no other.
	var view struct {
		Change *phoneChangeBody `json:"phone_change"`
	}
	b.get(tpath(u.Tenant, "")).want(200, "").json(&view)
	if view.Change == nil || view.Change.ID != got.ID || view.Change.Masked != got.Masked {
		t.Fatalf("the account shows %+v", view.Change)
	}
	view.Change = nil
	b.get(tpath(other.Tenant, "")).want(200, "").json(&view)
	if view.Change != nil {
		t.Fatal("another account shows the change")
	}

	// Two tenants: A's path with B's user is nothing, both ways, and nothing moves.
	b.post(fmt.Sprintf("/tenants/%s/users/%s:change-phone", other.Tenant, u.User), map[string]any{"phone": nextPhone(), "reason": "support"}).want(404, "not_found")
	b.post(fmt.Sprintf("/tenants/%s/users/%s:cancel-phone-change", other.Tenant, u.User), map[string]any{"reason": "support"}).want(404, "not_found")
	if !r.waiting(t, u).Equal(due) || !r.waiting(t, other).IsZero() || r.auditCount(t, "user.phone_change_cancel") != 0 {
		t.Fatal("a path on one tenant moved the change of another")
	}

	b.post(fmt.Sprintf("/tenants/%s/users/%s:cancel-phone-change", u.Tenant, u.User), map[string]any{"reason": "security"}).want(204, "")
	if !r.waiting(t, u).IsZero() || r.numberOf(t, u) != old {
		t.Fatal("the cancel left the change waiting or moved the number")
	}
	if r.auditCount(t, "user.phone_change_cancel") != 1 || r.eventCount(t, u.Tenant, "user.phone_change_cancel") != 1 {
		t.Fatal("a cancel leaves one audit row and one event row")
	}
	b.post(fmt.Sprintf("/tenants/%s/users/%s:cancel-phone-change", u.Tenant, u.User), map[string]any{"reason": "security"}).want(404, "not_found")
}

// TestChangeUserPhoneRefusals: every refusal writes no row, no audit row and counts nothing, and a number another account holds is refused
// without a word of whose it is. Catches: a refusal dropped or answered with another code, the taken-number check left out, and an answer
// that names the holder.
func TestChangeUserPhoneRefusals(t *testing.T) {
	r := newRig(t)
	b, _ := r.admin(t)
	u, holder := r.newOTUser(t, b), r.newOTUser(t, b)
	untouched := func(what string) {
		t.Helper()
		if !r.waiting(t, u).IsZero() || r.auditCount(t, "user.phone_change_request") != 0 || r.eventCount(t, u.Tenant, "user.phone_change_request") != 0 {
			t.Fatalf("%s left something behind", what)
		}
	}

	// The account still signs in with the password an administrator issued.
	b.post(fmt.Sprintf("/tenants/%s/users/%s:change-phone", u.Tenant, u.User), map[string]any{"phone": nextPhone(), "reason": "support"}).want(409, "password_not_replaced")
	untouched("password_not_replaced")
	r.ownPassword(t, u)

	b.noStepUp = true
	b.post(fmt.Sprintf("/tenants/%s/users/%s:change-phone", u.Tenant, u.User), map[string]any{"phone": nextPhone(), "reason": "support"}).want(403, "step_up_required")
	b.noStepUp = false
	untouched("step_up_required")

	b.post(fmt.Sprintf("/tenants/%s/users/%s:change-phone", u.Tenant, u.User), map[string]any{"phone": "1234", "reason": "support"}).want(422, "invalid_phone")
	untouched("invalid_phone")
	b.post(fmt.Sprintf("/tenants/%s/users/%s:change-phone", u.Tenant, u.User), map[string]any{"phone": u.Phone, "reason": "support"}).want(422, "validation_failed")
	untouched("the present number")
	b.post(fmt.Sprintf("/tenants/%s/users/%s:change-phone", u.Tenant, uuid.New()), map[string]any{"phone": nextPhone(), "reason": "support"}).want(404, "not_found")
	untouched("an unknown user")

	res := b.post(fmt.Sprintf("/tenants/%s/users/%s:change-phone", u.Tenant, u.User), map[string]any{"phone": holder.Phone, "reason": "support"})
	res.want(409, "phone_unavailable")
	for _, secretOfHolder := range []string{holder.Tenant.String(), holder.User.String(), holder.Phone[1:]} {
		if strings.Contains(string(res.Body), secretOfHolder) {
			t.Fatal("the refusal of a taken number tells of its holder")
		}
	}
	untouched("phone_unavailable")
	if n := r.count(t, `SELECT coalesce(sum(n), 0) FROM ctrlz.admin_action_days WHERE kind = 'reset'`); n != 0 {
		t.Fatalf("the refusals counted %d acts of the day", n)
	}

	r.env.Exec(t, `INSERT INTO ctrlz.user_resets (tenant_id, user_id, kind) VALUES ($1, $2, 'totp')`, u.Tenant, u.User)
	b.post(fmt.Sprintf("/tenants/%s/users/%s:change-phone", u.Tenant, u.User), map[string]any{"phone": nextPhone(), "reason": "support"}).want(409, "reset_too_soon")
	untouched("reset_too_soon")
	r.env.Exec(t, `DELETE FROM ctrlz.user_resets WHERE user_id = $1`, u.User)

	r.env.Exec(t, `INSERT INTO ctrlz.admin_action_days (day, kind, n) VALUES ((now() AT TIME ZONE 'UTC')::date, 'reset', 50)
		ON CONFLICT (day, kind) DO UPDATE SET n = 50`)
	b.post(fmt.Sprintf("/tenants/%s/users/%s:change-phone", u.Tenant, u.User), map[string]any{"phone": nextPhone(), "reason": "support"}).want(409, "reset_daily_limit")
	untouched("reset_daily_limit")
	r.env.Exec(t, `DELETE FROM ctrlz.admin_action_days WHERE kind = 'reset'`)

	b.post(tpath(u.Tenant, ":suspend"), act()).want(200, "")
	b.post(fmt.Sprintf("/tenants/%s/users/%s:change-phone", u.Tenant, u.User), map[string]any{"phone": nextPhone(), "reason": "support"}).want(409, "tenant_state")
	untouched("tenant_state")
}
