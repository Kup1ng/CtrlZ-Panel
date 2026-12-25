package api

import (
	"context"
	"testing"
	"time"
)

// P5 7.1, 7.2 and 7.4 through the whole stack, with two tenants: the routes need the reauth window, change only their own tenant's rows
// and write their audit row in the transaction.

func (f *frig) tenantCount(sql string, args ...any) int { return f.count(sql, args...) }

func TestRetentionNeedsTheWindowAndAConfirmForADecrease(t *testing.T) {
	f := newFrig(t, frigOpts{})
	A, B := f.env.A, f.env.B
	a := f.client()
	a.mustLogin(A.Phone, pwA)

	body := func(raw, agg int, confirm bool) map[string]any {
		return map[string]any{"raw_days": raw, "aggregate_months": agg, "confirm": confirm}
	}
	a.do("PUT", "/account/retention", body(1, 12, true)).want(403, "reauth_required")
	a.reauthPassword(pwA).want(204, "")

	bRaw := f.tenantCount(`SELECT raw_retention_days FROM ctrlz.tenants WHERE id = $1`, B.Tenant)
	bFloors := f.tenantCount(`SELECT count(*) FROM ctrlz.analytics_read_floors WHERE tenant_id = $1`, B.Tenant)
	bPurges := f.tenantCount(`SELECT count(*) FROM ctrlz.analytics_purges WHERE tenant_id = $1`, B.Tenant)
	bResults := f.tenantCount(`SELECT count(*) FROM ctrlz.filter_preview_results WHERE tenant_id = $1`, B.Tenant)

	// A decrease without the confirm changes nothing.
	a.do("PUT", "/account/retention", body(1, 12, false)).want(422, "confirm_required")
	if got := f.tenantCount(`SELECT raw_retention_days FROM ctrlz.tenants WHERE id = $1`, A.Tenant); got != 7 {
		t.Fatalf("retention after a refused decrease = %d, want 7", got)
	}
	// The same values with no change need no confirm and write nothing.
	a.do("PUT", "/account/retention", body(7, 12, false)).want(200, "")
	if n := f.tenantCount(`SELECT count(*) FROM ctrlz.tenant_audit_log WHERE tenant_id = $1 AND action = 'analytics.retention'`, A.Tenant); n != 0 {
		t.Fatalf("a request that changed nothing wrote %d audit rows", n)
	}

	// A value outside 1, 3, 7, 30 is refused by the schema.
	if r := a.do("PUT", "/account/retention", body(2, 12, true)); r.Code < 400 || r.Code >= 500 {
		t.Fatalf("raw_days 2: %d %s", r.Code, r.Body)
	}

	// The confirmed decrease: the value, the floor of the raw log, the purge with its redo window, the audit row, the stored results gone.
	a.do("PUT", "/account/retention", body(1, 12, true)).want(200, "")
	if got := f.tenantCount(`SELECT raw_retention_days FROM ctrlz.tenants WHERE id = $1`, A.Tenant); got != 1 {
		t.Fatalf("retention = %d, want 1", got)
	}
	if n := f.tenantCount(`SELECT count(*) FROM ctrlz.analytics_read_floors WHERE tenant_id = $1 AND endpoint_id IS NULL AND scope = 'raw'
		AND cleared_at BETWEEN now() - interval '1 day 1 minute' AND now() - interval '23 hours 59 minutes'`, A.Tenant); n != 1 {
		t.Fatalf("the raw floor is not at now minus the smaller value: %d rows", n)
	}
	if n := f.tenantCount(`SELECT count(*) FROM ctrlz.analytics_purges WHERE tenant_id = $1 AND reason = 'retention' AND scope = 'raw' AND masked_at IS NULL
		AND redo_until > now() + interval '6 days 23 hours' AND endpoint_id IS NULL`, A.Tenant); n != 1 {
		t.Fatalf("the decrease opened %d retention purges, want 1 with redo_until a week out", n)
	}
	if n := f.tenantCount(`SELECT count(*) FROM ctrlz.filter_preview_results WHERE tenant_id = $1`, A.Tenant); n != 0 {
		t.Fatalf("a decrease left %d stored preview results", n)
	}
	if n := f.tenantCount(`SELECT count(*) FROM ctrlz.tenant_audit_log WHERE tenant_id = $1 AND action = 'analytics.retention' AND (params->>'decreased')::boolean`, A.Tenant); n != 1 {
		t.Fatalf("audit rows of the decrease = %d", n)
	}

	// An increase writes the floor too (so a later raise by a thief shows nothing the decrease hid) and opens no purge.
	a.do("PUT", "/account/retention", body(30, 12, false)).want(200, "")
	if n := f.tenantCount(`SELECT count(*) FROM ctrlz.analytics_purges WHERE tenant_id = $1 AND reason = 'retention' AND masked_at IS NULL`, A.Tenant); n != 1 {
		t.Fatalf("an increase changed the purges: %d open", n)
	}
	if n := f.tenantCount(`SELECT count(*) FROM ctrlz.analytics_read_floors WHERE tenant_id = $1 AND endpoint_id IS NULL AND scope = 'raw'
		AND cleared_at > now() - interval '1 day 1 minute'`, A.Tenant); n != 1 {
		t.Fatalf("the floor moved back down after an increase: %d rows", n)
	}

	// Tenant B is as it was.
	if got := f.tenantCount(`SELECT raw_retention_days FROM ctrlz.tenants WHERE id = $1`, B.Tenant); got != bRaw {
		t.Fatalf("tenant B's retention moved to %d", got)
	}
	if f.tenantCount(`SELECT count(*) FROM ctrlz.analytics_read_floors WHERE tenant_id = $1`, B.Tenant) != bFloors ||
		f.tenantCount(`SELECT count(*) FROM ctrlz.analytics_purges WHERE tenant_id = $1`, B.Tenant) != bPurges ||
		f.tenantCount(`SELECT count(*) FROM ctrlz.filter_preview_results WHERE tenant_id = $1`, B.Tenant) != bResults {
		t.Fatal("a retention change of tenant A touched tenant B's floors, purges or results")
	}
}

func TestClearHidesAtOnceRaisesOnePurgeAndStaysInItsTenant(t *testing.T) {
	f := newFrig(t, frigOpts{})
	A, B := f.env.A, f.env.B
	a := f.client()
	a.mustLogin(A.Phone, pwA)
	a.do("POST", "/account/analytics/clear", map[string]any{"confirm": true}).want(403, "reauth_required")
	a.reauthPassword(pwA).want(204, "")

	bFloors := f.tenantCount(`SELECT count(*) FROM ctrlz.analytics_read_floors WHERE tenant_id = $1`, B.Tenant)
	bPurges := f.tenantCount(`SELECT count(*) FROM ctrlz.analytics_purges WHERE tenant_id = $1`, B.Tenant)
	bResults := f.tenantCount(`SELECT count(*) FROM ctrlz.filter_preview_results WHERE tenant_id = $1`, B.Tenant)

	a.do("POST", "/account/analytics/clear", map[string]any{"confirm": false}).want(422, "confirm_required")
	for i := 0; i < 3; i++ {
		a.do("POST", "/account/analytics/clear", map[string]any{"confirm": true}).want(204, "")
	}
	if n := f.tenantCount(`SELECT count(*) FROM ctrlz.analytics_read_floors WHERE tenant_id = $1 AND endpoint_id IS NULL AND scope = 'all'
		AND cleared_at > now() - interval '1 minute'`, A.Tenant); n != 1 {
		t.Fatalf("account floors = %d, want one at about now", n)
	}
	if n := f.tenantCount(`SELECT count(*) FROM ctrlz.analytics_purges WHERE tenant_id = $1 AND reason = 'clear' AND scope = 'all' AND endpoint_id IS NULL AND masked_at IS NULL`, A.Tenant); n != 1 {
		t.Fatalf("three clears opened %d account purges, want 1", n)
	}
	if n := f.tenantCount(`SELECT count(*) FROM ctrlz.tenant_audit_log WHERE tenant_id = $1 AND action = 'analytics.clear'`, A.Tenant); n != 3 {
		t.Fatalf("audit rows = %d, want 3", n)
	}
	if n := f.tenantCount(`SELECT count(*) FROM ctrlz.filter_preview_results WHERE tenant_id = $1`, A.Tenant); n != 0 {
		t.Fatalf("a clear left %d stored preview results", n)
	}

	// An Endpoint's clear: its own id, never another tenant's.
	a.do("POST", "/endpoints/"+A.Endpoint.String()+"/analytics/clear", map[string]any{"confirm": true}).want(204, "")
	a.do("POST", "/endpoints/"+B.Endpoint.String()+"/analytics/clear", map[string]any{"confirm": true}).want(404, "not_found")
	a.do("POST", "/endpoints/"+A.Endpoint.String()+"/analytics/clear", map[string]any{"confirm": false}).want(422, "confirm_required")
	if n := f.tenantCount(`SELECT count(*) FROM ctrlz.analytics_purges WHERE tenant_id = $1 AND endpoint_id = $2 AND reason = 'clear' AND masked_at IS NULL`, A.Tenant, A.Endpoint); n != 1 {
		t.Fatalf("Endpoint purges = %d, want 1", n)
	}

	if f.tenantCount(`SELECT count(*) FROM ctrlz.analytics_read_floors WHERE tenant_id = $1`, B.Tenant) != bFloors ||
		f.tenantCount(`SELECT count(*) FROM ctrlz.analytics_purges WHERE tenant_id = $1`, B.Tenant) != bPurges ||
		f.tenantCount(`SELECT count(*) FROM ctrlz.filter_preview_results WHERE tenant_id = $1`, B.Tenant) != bResults {
		t.Fatal("a clear of tenant A touched tenant B")
	}
}

func TestDeleteAccountAsksForThePhoneAndThePasswordAndEndsOnlyItsTenant(t *testing.T) {
	f := newFrig(t, frigOpts{})
	A, B := f.env.A, f.env.B
	a := f.client()
	a.mustLogin(A.Phone, pwA)
	b := f.client()
	b.mustLogin(B.Phone, pwB)
	a.reauthPassword(pwA).want(204, "")

	del := func(phone, pw string, keep bool) *resp {
		return a.do("POST", "/account:delete", map[string]any{"phone": phone, "password": pw, "keep_analytics": keep})
	}
	// Any one of the proofs wrong is the same answer, and the account is as it was.
	del(A.Phone, "wrong-password-1", false).want(401, "invalid_credentials")
	del(B.Phone, pwA, false).want(401, "invalid_credentials") // another tenant's number
	if got := f.tenantCount(`SELECT count(*) FROM ctrlz.tenants WHERE id = $1 AND status = 'active'`, A.Tenant); got != 1 {
		t.Fatal("a refused request changed the account")
	}
	a.get("/me").want(200, "")

	// A hold of an admin refuses the end, whatever the proofs.
	f.env.Exec(t, `UPDATE ctrlz.tenants SET admin_hold = true WHERE id = $1`, A.Tenant)
	f.clearThrottle()
	del(A.Phone, pwA, false).want(409, "account_held")
	if got := f.tenantCount(`SELECT count(*) FROM ctrlz.tenants WHERE id = $1 AND status = 'active'`, A.Tenant); got != 1 {
		t.Fatal("a held account ended")
	}
	f.env.Exec(t, `UPDATE ctrlz.tenants SET admin_hold = false WHERE id = $1`, A.Tenant)
	f.clearThrottle()

	bOutbox := f.tenantCount(`SELECT count(*) FROM ctrlz.policy_outbox WHERE tenant_id = $1`, B.Tenant)
	del(A.Phone, pwA, true).want(204, "")
	// The cookie is cleared and the session is gone.
	a.get("/me").want(401, "session_expired")
	if got := f.tenantCount(`SELECT count(*) FROM ctrlz.tenants WHERE id = $1 AND status = 'deleting' AND NOT delete_analytics`, A.Tenant); got != 1 {
		t.Fatalf("the account is not deleting with the analytics kept (%d)", got)
	}
	if n := f.tenantCount(`SELECT count(*) FROM ctrlz.sessions WHERE tenant_id = $1 AND revoked_at IS NULL`, A.Tenant); n != 0 {
		t.Fatalf("%d live sessions after the account ended", n)
	}
	if n := f.tenantCount(`SELECT count(*) FROM ctrlz.setup_share_tokens WHERE tenant_id = $1 AND revoked_at IS NULL`, A.Tenant); n != 0 {
		t.Fatalf("%d live share links after the account ended", n)
	}
	if n := f.tenantCount(`SELECT count(*) FROM ctrlz.policy_outbox WHERE tenant_id = $1 AND aggregate_type = 'endpoint_set'`, A.Tenant); n < 1 {
		t.Fatal("the Endpoint set was not marked, so the compiler would never drop the tenant from the nodes")
	}
	if n := f.tenantCount(`SELECT count(*) FROM ctrlz.tenant_audit_log WHERE tenant_id = $1 AND action = 'account.delete' AND (params->>'keep_analytics')::boolean`, A.Tenant); n != 1 {
		t.Fatalf("audit rows = %d", n)
	}
	// Tenant B is untouched and still signed in.
	b.get("/me").want(200, "")
	if got := f.tenantCount(`SELECT count(*) FROM ctrlz.tenants WHERE id = $1 AND status = 'active'`, B.Tenant); got != 1 {
		t.Fatal("tenant B ended with tenant A")
	}
	if f.tenantCount(`SELECT count(*) FROM ctrlz.policy_outbox WHERE tenant_id = $1`, B.Tenant) != bOutbox {
		t.Fatal("tenant A's delete wrote tenant B's outbox")
	}
	// A's phone cannot sign in any more.
	if r := f.client().loginPassword(A.Phone, pwA, false); r.Code == 200 {
		t.Fatalf("an account that ended can sign in: %s", r.Body)
	}
}

// Delete Account of an account with TOTP: a missing code, a wrong code and a spent step are the one refusal or the step's own, a hold is
// told only to the caller who proved the code (C3-r1-8), and nothing of tenant B moves.
func TestDeleteAccountOfATOTPAccountChecksTheCodeBeforeItTellsAboutAHold(t *testing.T) {
	f := newFrig(t, frigOpts{})
	A, B := f.env.A, f.env.B
	a := f.client()
	a.mustLogin(A.Phone, pwA)
	b := f.client()
	b.mustLogin(B.Phone, pwB)
	seed := f.enableTOTP(A.Tenant, A.User)
	f.env.Exec(t, `UPDATE ctrlz.sessions SET reauth_at = $2 WHERE user_id = $1`, A.User, f.ck.now())

	del := func(code string) *resp {
		body := map[string]any{"phone": A.Phone, "password": pwA, "keep_analytics": false}
		if code != "" {
			body["totp_code"] = code
		}
		return a.do("POST", "/account:delete", body)
	}
	active := func() int {
		return f.tenantCount(`SELECT count(*) FROM ctrlz.tenants WHERE id = $1 AND status = 'active'`, A.Tenant)
	}
	del("").want(401, "invalid_credentials")
	del("000000").want(401, "invalid_credentials")
	f.clearThrottle()

	// A hold of an admin: a caller with no authenticator, or the wrong code, gets the answer of any other wrong proof and learns nothing
	// about the hold; the owner with the right code is told.
	f.env.Exec(t, `UPDATE ctrlz.tenants SET admin_hold = true WHERE id = $1`, A.Tenant)
	del("").want(401, "invalid_credentials")
	del("000000").want(401, "invalid_credentials")
	f.clearThrottle()
	f.freeStep(A.Tenant)
	del(codeAt(seed, time.Now())).want(409, "account_held")
	if n := f.tenantCount(`SELECT count(*) FROM ctrlz.users WHERE id = $1 AND totp_last_step IS NOT NULL`, A.User); n != 0 {
		t.Fatal("a refused request spent the step of the code")
	}
	f.env.Exec(t, `UPDATE ctrlz.tenants SET admin_hold = false WHERE id = $1`, A.Tenant)
	f.clearThrottle()

	// A step that was spent is refused with its own answer, and the account stays.
	spentAt := time.Now()
	spentCode := codeAt(seed, spentAt)
	f.env.Exec(t, `UPDATE ctrlz.users SET totp_last_step = $2 WHERE id = $1`, A.User, spentAt.Unix()/30+1)
	failed := f.reauthFailures(A.Tenant, A.User, "totp")
	del(spentCode).want(401, "totp_step_reused")
	if active() != 1 {
		t.Fatal("a spent code ended the account")
	}
	// Mutation: judge the transaction's error by wrongSecondFactor, which knows a wrong code and not a spent one.
	if got := f.reauthFailures(A.Tenant, A.User, "totp"); got != failed+1 {
		t.Fatalf("a spent code at account deletion: %d reauth.failed rows, want %d", got, failed+1)
	}
	if got := f.reauthFailures(B.Tenant, B.User, ""); got != 0 {
		t.Fatalf("tenant B has %d reauth.failed rows of tenant A's attempts", got)
	}
	f.freeStep(A.Tenant)
	f.clearThrottle()
	del(codeAt(seed, time.Now())).want(204, "")
	if n := f.tenantCount(`SELECT count(*) FROM ctrlz.tenants WHERE id = $1 AND status = 'deleting'`, A.Tenant); n != 1 {
		t.Fatal("the account did not end with a right code")
	}
	b.get("/me").want(200, "")
	if f.tenantCount(`SELECT count(*) FROM ctrlz.tenants WHERE id = $1 AND status = 'active'`, B.Tenant) != 1 {
		t.Fatal("tenant B ended with tenant A")
	}
}

// Five tries of the window, counted once per request before any check: the sixth wrong request is 429 (C3-r1-5).
func TestDeleteAccountCountsFiveTriesOfTheWindow(t *testing.T) {
	f := newFrig(t, frigOpts{})
	A := f.env.A
	a := f.client()
	a.mustLogin(A.Phone, pwA)
	a.reauthPassword(pwA).want(204, "")
	f.clearThrottle()
	wrong := func() *resp {
		return a.do("POST", "/account:delete", map[string]any{"phone": A.Phone, "password": "wrong-password-1", "keep_analytics": false})
	}
	for i := 0; i < 5; i++ {
		wrong().want(401, "invalid_credentials")
	}
	wrong().want(429, "too_many_attempts")
	if got := f.scopeMax("reauth_user"); got != 5 {
		t.Fatalf("reauth_user counts %d after five wrong requests and a refused sixth, want 5", got)
	}
}

// A request the full gate turned away looked at no password and gives its try back (C3-r1-1, C3-r1-7).
func TestBusyDeleteAccountDoesNotSpendTheReauthTries(t *testing.T) {
	f, release := busyFrig(t, frigOpts{})
	A := f.env.A
	a := f.makeSession(A.Tenant, A.User)
	release() // the reauth needs the hasher
	a.reauthPassword(pwA).want(204, "")
	held, err := f.hasher.Gate().Acquire(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	before := f.scopeMax("reauth_user")
	// More than the five tries of the window: what a busy answer kept would be a 429 by the sixth.
	for i := 0; i < 6; i++ {
		a.do("POST", "/account:delete", map[string]any{"phone": A.Phone, "password": pwA, "keep_analytics": true}).want(503, "server_busy")
	}
	if n := f.scopeMax("reauth_user"); n != before {
		t.Fatalf("reauth_user counts %d after only busy answers, was %d", n, before)
	}
	held()
	a.do("POST", "/account:delete", map[string]any{"phone": A.Phone, "password": pwA, "keep_analytics": true}).want(204, "")
}

// scopeMax is the largest count of one scope's rows. reauth_user holds a row of the short window and one of the day's ceiling (both
// under the one database name), so the sum of the scope is twice the tries of the window; the short window is the larger of the two
// whenever it is not yet capped, and capped at its five.
func (f *frig) scopeMax(scope string) int {
	f.t.Helper()
	return f.count(`SELECT coalesce(max(count), 0)::int FROM ctrlz.auth_throttle WHERE scope = $1`, scope)
}
