package catalogtest_test

import (
	"fmt"
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/testpg"
)

// Tests of migration 0212 (p7-admin-ops 5.12): an administrator's change of a user's number. Whoever sets the number of an account can take
// its login codes and Forgot Password, so each case here is a way an attacker would try. They need Postgres 18 and run on GitHub Actions
// (D69). Each runs in one transaction, where now() does not move, so an edge of a time is exact.

// phoneWaiting plants a change of the tenant's user that is due offset from now ("1 second" is a second still to go).
func phoneWaiting(tenant, user, phone, offset string) string {
	return fmt.Sprintf(`INSERT INTO ctrlz.admin_phone_changes (tenant_id, id, user_id, new_phone_e164, requested_at, apply_after)
		VALUES ('%[1]s', '00000000-0000-7000-8000-0000000d0001', '%[2]s', '%[3]s', now() + interval '%[4]s' - interval '72 hours', now() + interval '%[4]s')`,
		tenant, user, phone, offset)
}

// phoneEnded plants a change that ended ago with the outcome.
func phoneEnded(tenant, user, outcome, ago string) string {
	return fmt.Sprintf(`INSERT INTO ctrlz.admin_phone_changes (tenant_id, id, user_id, new_phone_e164, requested_at, apply_after, ended_at, outcome)
		VALUES ('%[1]s', gen_random_uuid(), '%[2]s', '+989131110077', now() - interval '200 hours', now() - interval '100 hours', now() - interval '%[4]s', '%[3]s')`,
		tenant, user, outcome, ago)
}

const (
	phoneNew     = "+989131110001"
	phoneWaitID  = "00000000-0000-7000-8000-0000000d0001"
	phoneGateway = `INSERT INTO ctrlz.sms_gateways (provider, role) VALUES ('noop', 'primary') ON CONFLICT (provider) DO UPDATE SET role = 'primary'`
)

// TestP8PhoneChangeWaitCannotBeShortened: the 72 hours are a CHECK of the row, and no role holds the privilege to move either date or to
// write a row of its own. Catches: the constraint dropped or given a shorter interval, and a grant of UPDATE or INSERT to any role.
func TestP8PhoneChangeWaitCannotBeShortened(t *testing.T) {
	h := newHarness(t, testpg.Need(t, cluster))
	a := h.A.Tenant.String()
	short := fmt.Sprintf(`INSERT INTO ctrlz.admin_phone_changes (tenant_id, id, user_id, new_phone_e164, requested_at, apply_after)
		VALUES ('%s', gen_random_uuid(), '%s', '%s', now(), now() + interval '71 hours 59 minutes') RETURNING 'written'`, a, h.A.User, phoneNew)
	_, code := h.p5Run("", nil, nil, short)
	want(t, "a wait of less than 72 hours, by the superuser", code, "23514")

	wait := []string{phoneWaiting(a, h.A.User.String(), phoneNew, "72 hours")}
	for _, role := range []string{"admin", "tenant", "worker", "auth", "hub", "compiler", "scoped"} {
		for _, set := range []string{"apply_after = now()", "requested_at = now() - interval '100 hours'"} {
			_, code := h.p5Rows(role, &a, wait, `UPDATE ctrlz.admin_phone_changes SET `+set)
			want(t, role+" sets "+set, code, "42501")
		}
	}
	for _, role := range []string{"admin", "tenant", "worker"} {
		_, code := h.p5Rows(role, &a, nil, fmt.Sprintf(`INSERT INTO ctrlz.admin_phone_changes (tenant_id, id, user_id, new_phone_e164, requested_at, apply_after)
			VALUES ('%s', gen_random_uuid(), '%s', '%s', now() - interval '100 hours', now())`, a, h.A.User, phoneNew))
		want(t, role+" writes a row of its own", code, "42501")
	}
}

// TestP8PhoneChangeRequest: each refusal of the request, what a granted one leaves, and that a second request cannot replace or move a
// waiting one. Catches: a dropped branch of the CASE, the unique open index dropped, the daily limit not rolling the row back, and the
// message sent to the new number.
func TestP8PhoneChangeRequest(t *testing.T) {
	h := newHarness(t, testpg.Need(t, cluster))
	a, au, bu := h.A.Tenant.String(), h.A.User.String(), h.B.User.String()
	ask := func(user, phone string) string {
		return fmt.Sprintf(`SELECT outcome FROM ctrlz_fn.admin_phone_change_request('%s', '%s')`, user, phone)
	}
	oneTime := `UPDATE ctrlz.users SET must_reset = true, password_expires_at = now() + interval '72 hours', password_changed_at = now() WHERE id = '` + au + `'`
	for _, c := range []struct {
		what    string
		arrange []string
		user    string
		phone   string
		outcome string
	}{
		{"a first request", nil, au, phoneNew, "ok"},
		{"a second request while one waits", []string{phoneWaiting(a, au, "+989131110002", "1 hour")}, au, phoneNew, "pending"},
		{"the present number", nil, au, h.A.Phone, "same_phone"},
		{"a password an administrator issued", []string{oneTime}, au, phoneNew, "one_time"},
		{"a reset 23 hours ago", []string{`INSERT INTO ctrlz.user_resets (tenant_id, user_id, kind, at) VALUES ('` + a + `', '` + au + `', 'totp', now() - interval '23 hours')`}, au, phoneNew, "too_soon"},
		{"a change made 23 hours ago", []string{phoneEnded(a, au, "applied", "23 hours")}, au, phoneNew, "too_soon"},
		{"a cancel by the person 23 hours ago", []string{phoneEnded(a, au, "cancelled_user", "23 hours")}, au, phoneNew, "too_soon"},
		{"a cancel by an administrator an hour ago", []string{phoneEnded(a, au, "cancelled_admin", "1 hour")}, au, phoneNew, "ok"},
		{"a change made 25 hours ago", []string{phoneEnded(a, au, "applied", "25 hours")}, au, phoneNew, "ok"},
		{"a suspended account", []string{`UPDATE ctrlz.tenants SET status = 'suspended' WHERE id = '` + a + `'`}, au, phoneNew, "tenant_state"},
		{"B's user in A's context", nil, bu, phoneNew, "not_found"},
		{"the 51st act of the day", []string{`INSERT INTO ctrlz.admin_action_days (day, kind, n) VALUES ((now() AT TIME ZONE 'UTC')::date, 'reset', 50)`}, au, phoneNew, "daily_limit"},
	} {
		got, code := h.p5Run("admin", &a, c.arrange, ask(c.user, c.phone))
		wantVal(t, c.what, got, code, c.outcome, "")
	}

	// A refused request leaves nothing behind, the daily limit too, which refuses after the row and the notice were written.
	left := `SELECT (SELECT count(*) FROM ctrlz.admin_phone_changes WHERE ended_at IS NULL)::text || '/' ||
		(SELECT count(*) FROM ctrlz.notifications WHERE kind = 'admin_phone_change_requested')::text || '/' ||
		(SELECT count(*) FROM ctrlz.sms_outbox WHERE template_key = 'notice_phone_change')::text`
	got, code := h.p5Then("admin", &a, ask(au, phoneNew), left,
		phoneGateway, `INSERT INTO ctrlz.admin_action_days (day, kind, n) VALUES ((now() AT TIME ZONE 'UTC')::date, 'reset', 50)`)
	wantVal(t, "what the daily limit leaves", got, code, "0/0/0", "")

	// What a granted one leaves (the alert naming A's account, the link of its banner): the number unchanged, the wait of 72 hours, the notice, the audit row, the alert, and the message to the
	// PRESENT number, only when a gateway can send one.
	effects := fmt.Sprintf(`SELECT (SELECT phone_e164 FROM ctrlz.users WHERE id = '%[2]s') || '/' ||
		(SELECT (apply_after - requested_at = interval '72 hours')::text FROM ctrlz.admin_phone_changes WHERE tenant_id = '%[1]s' AND ended_at IS NULL) || '/' ||
		(SELECT count(*) FROM ctrlz.notifications WHERE tenant_id = '%[1]s' AND kind = 'admin_phone_change_requested' AND severity = 'critical')::text || '/' ||
		(SELECT count(*) FROM ctrlz.tenant_audit_log WHERE tenant_id = '%[1]s' AND action = 'phone.admin_request')::text || '/' ||
		(SELECT count(*) FROM ctrlz.alerts WHERE kind = 'user_phone_change_by_admin' AND severity = 'critical' AND params->>'tenant_id' = '%[1]s')::text || '/' ||
		(SELECT coalesce(string_agg(phone_e164, ','), 'none') FROM ctrlz.sms_outbox WHERE template_key = 'notice_phone_change')`, a, au)
	got, code = h.p5Then("admin", &a, ask(au, phoneNew), effects, phoneGateway)
	wantVal(t, "a granted request with a gateway", got, code, h.A.Phone+"/true/1/1/1/"+h.A.Phone, "")
	got, code = h.p5Then("admin", &a, ask(au, phoneNew), effects, `UPDATE ctrlz.sms_gateways SET role = 'disabled'`)
	wantVal(t, "a granted request with no gateway", got, code, h.A.Phone+"/true/1/1/1/none", "")
}

// restoredNotice plants the notice `ctrlz restore tenant` writes for the account whose rows it copied, ago before now.
func restoredNotice(tenant, ago string) string {
	return fmt.Sprintf(`INSERT INTO ctrlz.notifications (tenant_id, kind, severity, params, created_at)
		VALUES ('%s', 'tenant_restored', 'warning', '{}', now() - interval '%s')`, tenant, ago)
}

// TestP8PhoneChangeApply: nothing changes before the date, the old number is the account's until the change and no longer after it, every
// way in of the old holder ends with it, and a number another account took, a restored database or an account that is not active keep the
// old one. Catches: the due check removed or written >=, the sessions or tokens left alive, the unique violation not handled, the rule of a
// restored database dropped, and a change cancelled because `restore tenant` ran on the account.
func TestP8PhoneChangeApply(t *testing.T) {
	h := newHarness(t, testpg.Need(t, cluster))
	a, au := h.A.Tenant.String(), h.A.User.String()
	b := h.B.Tenant.String()
	apply := `SELECT ctrlz_fn.worker_phone_change_apply('` + phoneWaitID + `', now())`
	state := fmt.Sprintf(`SELECT (SELECT phone_e164 FROM ctrlz.users WHERE id = '%[2]s') || '/' ||
		(SELECT count(*) FROM ctrlz.sessions WHERE tenant_id = '%[1]s' AND revoked_at IS NULL)::text || '/' ||
		(SELECT count(*) FROM ctrlz.api_tokens WHERE tenant_id = '%[1]s' AND revoked_at IS NULL)::text || '/' ||
		(SELECT count(*) FROM ctrlz.sessions WHERE tenant_id = '%[3]s' AND revoked_at IS NULL)::text || '/' ||
		(SELECT coalesce(outcome, 'waiting') FROM ctrlz.admin_phone_changes WHERE id = '%[4]s')`, a, au, b, phoneWaitID)
	due := func(offset string, more ...string) []string {
		return append([]string{`DELETE FROM ctrlz.restore_phones`, phoneWaiting(a, au, phoneNew, offset)}, more...)
	}
	kept := func(outcome string) string { return h.A.Phone + "/1/1/1/" + outcome }
	// A deletion of the tenant that was taken back that long ago.
	undone := func(tenant, ago string) string {
		return `INSERT INTO ctrlz.account_erasures (tenant_id, requested_by, keep_analytics, undone_at) VALUES ('` + tenant + `', 'user', true, now() - interval '` + ago + `')`
	}
	for _, c := range []struct {
		what    string
		arrange []string
		answer  string
		state   string
	}{
		{"a second early", due("1 second"), "not_due", kept("waiting")},
		{"when it is due", due("0 seconds"), "applied", phoneNew + "/0/0/1/applied"},
		{"a number another account took meanwhile", due("-1 second", `UPDATE ctrlz.users SET phone_e164 = '`+phoneNew+`' WHERE tenant_id = '`+b+`'`), "unavailable", kept("unavailable")},
		{"an account that is not active", append([]string{`UPDATE ctrlz.tenants SET status = 'suspended' WHERE id = '` + a + `'`}, due("-1 second")...), "cancelled_system", kept("cancelled_system")},
		{"a change asked for before the point of a restore", due("-1 second", `UPDATE ctrlz.restore_state SET restored_to = now()`), "cancelled_system", kept("cancelled_system")},
		// A replay moves an account as superuser, past the trigger that ends what waits, so a row can outlive a deletion (J45-sec2-2).
		{"an account brought back after the change was asked for", due("-1 second", undone(a, "0 seconds")), "cancelled_system", kept("cancelled_system")},
		{"an account brought back before the change was asked for", due("-1 second", undone(a, "100 hours")), "applied", phoneNew + "/0/0/1/applied"},
		{"another account brought back", due("-1 second", undone(b, "0 seconds")), "applied", phoneNew + "/0/0/1/applied"},
		// `restore tenant` copies no row of this table, so a restore of a part of the account leaves the waiting change as the person sees it.
		{"a restore of the account while the change waits", due("-1 second", restoredNotice(a, "0 seconds")), "applied", phoneNew + "/0/0/1/applied"},
	} {
		got, code := h.p5Run("worker", &a, c.arrange, apply)
		wantVal(t, "the answer "+c.what, got, code, c.answer, "")
		got, code = h.p5Then("worker", &a, apply, state, c.arrange...)
		wantVal(t, "the account "+c.what, got, code, c.state, "")
	}
	// The new number has been proved by nobody, and the person is told in the panel.
	told := fmt.Sprintf(`SELECT (SELECT (phone_verified_at IS NULL)::text FROM ctrlz.users WHERE id = '%[2]s') || '/' ||
		(SELECT count(*) FROM ctrlz.notifications WHERE tenant_id = '%[1]s' AND kind = 'admin_phone_changed' AND severity = 'critical')::text || '/' ||
		(SELECT count(*) FROM ctrlz.tenant_audit_log WHERE tenant_id = '%[1]s' AND action = 'phone.admin_change')::text || '/' ||
		(SELECT count(*) FROM ctrlz.alerts WHERE kind = 'user_phone_changed' AND params->>'tenant_id' = '%[1]s')::text`, a, au)
	got, code := h.p5Then("worker", &a, apply, told, due("-1 second", `UPDATE ctrlz.users SET phone_verified_at = now() WHERE id = '`+au+`'`)...)
	wantVal(t, "what an applied change leaves", got, code, "true/1/1/1", "")
	// Another tenant's context finds no such change.
	got, code = h.p5Run("worker", &b, due("-1 second"), apply)
	wantVal(t, "B's context applying A's change", got, code, "not_found", "")
}

// TestP8PhoneChangeCancel: any administrator and the person stop a waiting change, another tenant's context does not, and a stopped change
// is never made. Catches: a missing tenant predicate, and an apply that takes an ended row.
func TestP8PhoneChangeCancel(t *testing.T) {
	h := newHarness(t, testpg.Need(t, cluster))
	a, au := h.A.Tenant.String(), h.A.User.String()
	b := h.B.Tenant.String()
	wait := []string{phoneWaiting(a, au, phoneNew, "-1 second")}
	outcome := `SELECT coalesce(outcome, 'waiting') FROM ctrlz.admin_phone_changes WHERE id = '` + phoneWaitID + `'`
	for _, c := range []struct{ role, fn, ends string }{
		{"admin", "admin_phone_change_cancel", "cancelled_admin"},
		{"tenant", "tenant_phone_change_cancel", "cancelled_user"},
	} {
		call := fmt.Sprintf(`SELECT ctrlz_fn.%s('%s')::text`, c.fn, au)
		got, code := h.p5Then(c.role, &a, call, outcome, wait...)
		wantVal(t, "after "+c.fn, got, code, c.ends, "")
		got, code = h.p5Then(c.role, &b, call, outcome, wait...)
		wantVal(t, "after "+c.fn+" in B's context", got, code, "waiting", "")
	}
	// The change is due and then stopped. The apply names it by id: the worker cannot read the outcome column to look for it.
	ended := append(wait, `UPDATE ctrlz.admin_phone_changes SET ended_at = now(), outcome = 'cancelled_user' WHERE id = '`+phoneWaitID+`'`)
	got, code := h.p5Run("worker", &a, ended, `SELECT ctrlz_fn.worker_phone_change_apply('`+phoneWaitID+`', now())`)
	wantVal(t, "an apply of a cancelled change", got, code, "not_found", "")
}

// TestP8PhoneChangeHoldsTheOtherWaysIn: while a change waits and for a day after it is made, no reset and no re-issue: either would end the
// sessions the person cancels with, or hand the account to whoever asked. Catches: the check dropped from either function.
func TestP8PhoneChangeHoldsTheOtherWaysIn(t *testing.T) {
	h := newHarness(t, testpg.Need(t, cluster))
	a, au := h.A.Tenant.String(), h.A.User.String()
	totp := `UPDATE ctrlz.users SET totp_secret_ct = '\x01'::bytea, totp_enabled_at = now() WHERE id = '` + au + `'`
	issued := `UPDATE ctrlz.users SET must_reset = true, password_expires_at = now() + interval '72 hours', password_changed_at = now(), last_login_at = now() WHERE id = '` + au + `'`
	noKeys := `DELETE FROM ctrlz.webauthn_credentials WHERE tenant_id = '` + a + `'`
	reset := fmt.Sprintf(`SELECT outcome FROM ctrlz_fn.admin_user_reset('%s', 'totp', NULL)`, au)
	reissue := fmt.Sprintf(`SELECT outcome FROM ctrlz_fn.admin_reissue_one_time_password('%s', 'argon2id$new')`, au)
	for _, c := range []struct {
		what   string
		change string
		held   string
	}{
		{"one waits", phoneWaiting(a, au, phoneNew, "1 hour"), "too_soon"},
		{"one was made 23 hours ago", phoneEnded(a, au, "applied", "23 hours"), "too_soon"},
		{"one was made 25 hours ago", phoneEnded(a, au, "applied", "25 hours"), "ok"},
		{"one was cancelled", phoneEnded(a, au, "cancelled_admin", "1 hour"), "ok"},
	} {
		got, code := h.p5Run("admin", &a, []string{totp, c.change}, reset)
		wantVal(t, "a reset while "+c.what, got, code, c.held, "")
		got, code = h.p5Run("admin", &a, []string{noKeys, issued, c.change}, reissue)
		wantVal(t, "a re-issue while "+c.what, got, code, c.held, "")
	}
}

// TestP8PhoneChangeEndsWhenTheAccountStopsBeingActive: a suspended person cannot sign in to refuse, so the change ends with the status, and
// a writer that moves the status outside the tenant's context is refused and not left to skip it. Row level security already hides the
// account from such a writer today, so the trigger's refusal is shown with a policy that lets the write through. Catches: the trigger
// dropped, its refusal turned into silence, and a write of A's status from B's context.
func TestP8PhoneChangeEndsWhenTheAccountStopsBeingActive(t *testing.T) {
	h := newHarness(t, testpg.Need(t, cluster))
	a, au := h.A.Tenant.String(), h.A.User.String()
	b := h.B.Tenant.String()
	wait := []string{phoneWaiting(a, au, phoneNew, "1 hour")}
	suspend := `UPDATE ctrlz.tenants SET status = 'suspended' WHERE id = '` + a + `'`
	outcome := `SELECT coalesce(outcome, 'waiting') FROM ctrlz.admin_phone_changes WHERE id = '` + phoneWaitID + `'`
	got, code := h.p5Then("admin", &a, suspend, outcome, wait...)
	wantVal(t, "after a suspension", got, code, "cancelled_system", "")
	n, code := h.p5Rows("admin", &b, wait, suspend)
	if code != "" || n != 0 {
		t.Errorf("a suspension of A in B's context: %d rows, SQLSTATE %q, want no row and no error", n, code)
	}
	reached := append(wait, `CREATE POLICY test_reach ON ctrlz.tenants AS PERMISSIVE FOR UPDATE TO ctrlz_admin USING (true) WITH CHECK (true)`)
	_, code = h.p5Rows("admin", &b, reached, suspend)
	want(t, "a suspension of A that a policy let through from B's context", code, "42501")
}
