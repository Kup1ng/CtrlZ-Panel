package catalogtest_test

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/Kup1ng/CtrlZ-Panel/internal/testpg"
)

// Tests of migrations 0139, 0140, 0141 and 0142 (P7 B1, docs/specs/p7-admin-ops.md 3). Each guard has a case that must be refused and one that must pass,
// as the role that really calls it; the functions have two tenants. They need Postgres 18 and run on GitHub Actions (D69): nothing here was run
// when it was written.

// TestP7StatusMoves: the trigger tenants_status_moves says in the database who moves an account's status (3 item 1).
func TestP7StatusMoves(t *testing.T) {
	h := newHarness(t, testpg.Need(t, cluster))
	a, b := h.A.Tenant.String(), h.B.Tenant.String()
	// A tenant that is deleting from now (the trigger tenants_deleting_stamp stamps the clock), set by the superuser as a restore would.
	deleting := []string{`UPDATE ctrlz.tenants SET status = 'deleting' WHERE id = '` + b + `'`}
	old := append(append([]string{}, deleting...), `UPDATE ctrlz.tenants SET deleted_at = now() - interval '8 days' WHERE id = '`+b+`'`)
	phones := fmt.Sprintf(`INSERT INTO ctrlz.restore_phones (tenant_id, user_id, phone_e164) VALUES ('%s', '%s', '+989129990001')`, b, h.B.User)
	suspended := `UPDATE ctrlz.tenants SET status = 'suspended' WHERE id = '` + b + `'`
	// The seed gives every tenant a row in restore_phones, which is what 'unsettled' means; a case that expects an activation settles B first.
	settled := `DELETE FROM ctrlz.restore_phones WHERE tenant_id = '` + b + `'`

	// Active and suspended move both ways for the admin, in the tenant's own context.
	_, code := h.p5Rows("admin", &b, nil, `UPDATE ctrlz.tenants SET status = 'suspended' WHERE id = $1`, b)
	want(t, "the admin suspends an active account", code, "")
	n, code := h.p5Rows("admin", &b, []string{suspended, settled}, `UPDATE ctrlz.tenants SET status = 'active' WHERE id = $1`, b)
	if code != "" || n != 1 {
		t.Errorf("the admin activates a suspended account: %d rows, SQLSTATE %q", n, code)
	}
	// Nobody but a function of ctrlz_scoped begins an erasure, and an admin cannot leave 'deleting'.
	_, code = h.p5Rows("admin", &b, nil, `UPDATE ctrlz.tenants SET status = 'deleting' WHERE id = $1`, b)
	want(t, "the admin sets deleting", code, "42501")
	_, code = h.p5Rows("admin", &b, deleting, `UPDATE ctrlz.tenants SET status = 'active' WHERE id = $1`, b)
	want(t, "the admin brings a deleting account back", code, "42501")
	_, code = h.p5Rows("admin", &b, deleting, `UPDATE ctrlz.tenants SET status = 'suspended' WHERE id = $1`, b)
	want(t, "the admin moves a deleting account to suspended", code, "42501")
	// A superuser session (a restore, 9.7 and 9.9) may.
	// (p5Run, since the arrange and the statement stay the superuser's: the seeded row of restore_phones does not stop a restore.)
	got, code := h.p5Run("", nil, old, `UPDATE ctrlz.tenants SET status = 'active' WHERE id = $1 RETURNING id::text`, b)
	if code != "" || got != b {
		t.Errorf("a restore brings a deleting account back: row %q, SQLSTATE %q", got, code)
	}
	// 'active' is refused while the tenant has a number to settle (the seeded row, and a second one), and passes without one (above).
	_, code = h.p5Rows("admin", &b, []string{suspended, phones}, `UPDATE ctrlz.tenants SET status = 'active' WHERE id = $1`, b)
	want(t, "activation with a row in restore_phones", code, "23514")
	// ... and in no other tenant's context: row level security shows the admin only the row of the tenant of the call, so a statement
	// that names B under A's setting, or under none, changes no row and the trigger is never asked. (Its own test of the tenant of the call
	// is for a definer function that names another tenant, which no function of this package does.)
	n, code = h.p5Rows("admin", &a, []string{suspended, settled}, `UPDATE ctrlz.tenants SET status = 'active' WHERE id = $1`, b)
	if code != "" || n != 0 {
		t.Errorf("activation of B in A's context: %d rows, SQLSTATE %q, want none", n, code)
	}
	n, code = h.p5Rows("admin", nil, []string{suspended, settled}, `UPDATE ctrlz.tenants SET status = 'active' WHERE id = $1`, b)
	if code != "" || n != 0 {
		t.Errorf("activation with no tenant context: %d rows, SQLSTATE %q, want none", n, code)
	}
	// A's phone row does not stop B.
	n, code = h.p5Rows("admin", &b, []string{suspended, settled, fmt.Sprintf(`INSERT INTO ctrlz.restore_phones (tenant_id, user_id, phone_e164) VALUES ('%s', '%s', '+989129990002')`, a, h.A.User)},
		`UPDATE ctrlz.tenants SET status = 'active' WHERE id = $1`, b)
	if code != "" || n != 1 {
		t.Errorf("B is activated while only A has a row in restore_phones: %d rows, SQLSTATE %q", n, code)
	}
	// The tenant's own role never held UPDATE (status): the grant is what refuses, not the trigger.
	_, code = h.p5Rows("tenant", &b, nil, `UPDATE ctrlz.tenants SET status = 'suspended' WHERE id = $1`, b)
	want(t, "the tenant sets its status", code, "42501")
}

// TestP7UserReset: the outcomes of admin_user_reset, in the order of 5.3, and what each leaves.
func TestP7UserReset(t *testing.T) {
	h := newHarness(t, testpg.Need(t, cluster))
	a, b := h.A.Tenant.String(), h.B.Tenant.String()
	bu, au := h.B.User.String(), h.A.User.String()
	totp := fmt.Sprintf(`UPDATE ctrlz.users SET totp_secret_ct = '\x01'::bytea, totp_enabled_at = now() WHERE id = '%s'; INSERT INTO ctrlz.recovery_codes (tenant_id, user_id, code_hash) VALUES ('%s', '%s', '\x02'::bytea)`, bu, b, bu)
	call := func(kind string) string {
		return fmt.Sprintf(`SELECT outcome FROM ctrlz_fn.admin_user_reset('%s', '%s', 'argon2id$new')`, bu, kind)
	}

	// totp: the seed and the recovery codes go, the ticket, sessions and tokens end, and the trail is written.
	got, code := h.p5Then("admin", &b, call("totp"), fmt.Sprintf(`SELECT
		(SELECT (totp_enabled_at IS NULL AND totp_secret_ct IS NULL)::text FROM ctrlz.users WHERE id = '%[1]s') || '/' ||
		(SELECT count(*) FROM ctrlz.recovery_codes WHERE tenant_id = '%[2]s' AND user_id = '%[1]s')::text || '/' ||
		(SELECT count(*) FROM ctrlz.notifications WHERE tenant_id = '%[2]s' AND kind = 'admin_totp_reset' AND severity = 'critical')::text || '/' ||
		(SELECT count(*) FROM ctrlz.tenant_audit_log WHERE tenant_id = '%[2]s' AND action = 'admin.reset')::text || '/' ||
		(SELECT count(*) FROM ctrlz.user_resets WHERE tenant_id = '%[2]s' AND user_id = '%[1]s' AND kind = 'totp')::text || '/' ||
		(SELECT count(*) FROM ctrlz.alerts WHERE kind = 'user_reset_by_admin' AND params ->> 'tenant_id' = '%[2]s')::text || '/' ||
		(SELECT n FROM ctrlz.admin_action_days WHERE kind = 'reset' AND day = (now() AT TIME ZONE 'UTC')::date)::text`, bu, b), totp)
	wantVal(t, "a TOTP reset", got, code, "true/0/1/1/1/1/1", "")

	// A's user under B's setting is not found and nothing of A moves.
	got, code = h.p5Run("admin", &b, []string{totp}, fmt.Sprintf(`SELECT outcome FROM ctrlz_fn.admin_user_reset('%s', 'totp', NULL)`, au))
	wantVal(t, "A's user under B's setting", got, code, "not_found", "")

	// Nothing to reset: a user with no TOTP, and a user with no passkey and no Enforce.
	got, code = h.p5Run("admin", &b, nil, call("totp"))
	wantVal(t, "a TOTP reset of a user with none", got, code, "nothing_to_reset", "")
	got, code = h.p5Run("admin", &b, []string{`DELETE FROM ctrlz.webauthn_credentials WHERE tenant_id = '` + b + `'`, `UPDATE ctrlz.users SET enforce_passkey = false WHERE id = '` + bu + `'`}, call("passkeys"))
	wantVal(t, "a passkey reset of a user with none", got, code, "nothing_to_reset", "")

	// A password of the user's own, or none, is replaced only when the login asks for more than the password.
	own := fmt.Sprintf(`UPDATE ctrlz.users SET must_reset = false, password_expires_at = NULL, totp_enabled_at = NULL, totp_secret_ct = NULL, enforce_passkey = false WHERE id = '%s'; DELETE FROM ctrlz.webauthn_credentials WHERE tenant_id = '%s'`, bu, b)
	got, code = h.p5Run("admin", &b, []string{own}, call("password"))
	wantVal(t, "a password of the user's own with nothing else asked", got, code, "use_forgot_password", "")
	got, code = h.p5Run("admin", &b, []string{own, totp}, call("password"))
	wantVal(t, "a password of the user's own with TOTP on", got, code, "ok", "")
	// Enforce and passkeys never count as "the login asks for more than the password": the switch and the RP ID are admin-written
	// (PUT /settings/webauthn), so a password set here for such a user would alone open the account the moment an admin switched passkeys off
	// or moved the RP ID afterwards (P7B1-r3-3, P7B1-r1-2). Every case below answers use_forgot_password, with the passkey live included,
	// which is the case that answered ok before. The seed's passkey has the RP ID example.test.
	enforced := fmt.Sprintf(`UPDATE ctrlz.users SET must_reset = false, password_expires_at = NULL, totp_enabled_at = NULL, totp_secret_ct = NULL, enforce_passkey = true, enforce_lift_at = NULL WHERE id = '%s'`, bu)
	rp := func(enabled, id string) string {
		return fmt.Sprintf(`UPDATE ctrlz.webauthn_config SET enabled = %s, rp_id = %s`, enabled, id)
	}
	for _, c := range []struct {
		what, want string
		arrange    []string
	}{
		{"Enforce with a live passkey of the RP ID in force", "use_forgot_password", []string{enforced, rp("true", "'example.test'")}},
		{"Enforce with passkeys switched off", "use_forgot_password", []string{enforced, rp("false", "'example.test'")}},
		{"Enforce with no RP ID set", "use_forgot_password", []string{enforced, rp("true", "NULL")}},
		{"Enforce with a passkey of another RP ID", "use_forgot_password", []string{enforced, rp("true", "'other.test'")}},
		{"Enforce with a stale passkey", "use_forgot_password", []string{enforced, rp("true", "'example.test'"),
			`UPDATE ctrlz.webauthn_credentials SET stale_at = now() WHERE tenant_id = '` + b + `'`}},
		// A lift time that is set keeps the conservative answer: the login may still ask for the passkey, but the function does not rely on it.
		{"Enforce with a lift time", "use_forgot_password", []string{enforced, rp("true", "'example.test'"), `UPDATE ctrlz.users SET enforce_lift_at = now() + interval '1 day' WHERE id = '` + bu + `'`}},
	} {
		got, code = h.p5Run("admin", &b, c.arrange, call("password"))
		wantVal(t, "a password reset of a user's own password, "+c.what, got, code, c.want, "")
	}
	// A password reset needs TOTP, and with it goes through whatever the passkey switch says: the TOTP step does not depend on it.
	got, code = h.p5Run("admin", &b, []string{enforced, totp, rp("false", "'example.test'")}, call("password"))
	wantVal(t, "a password reset of a user with TOTP and Enforce, passkeys switched off", got, code, "ok", "")
	// Refused, nothing moved: no hash, no new row, no day count. The seed's own password reset is a month old, so only the last day is counted.
	got, code = h.p5Then("admin", &b, call("password"), `SELECT (SELECT password_hash FROM ctrlz.users WHERE id = '`+bu+`') || '/' || (SELECT count(*) FROM ctrlz.user_resets WHERE user_id = '`+bu+`' AND kind = 'password' AND at > now() - interval '1 day')::text`,
		enforced, rp("false", "'example.test'"))
	wantVal(t, "the refused reset with passkeys off left the password and the log", got, code, "argon2id$seed/0", "")
	// An admin-issued password of a user with no second factor is AUTH 10.7's re-issue.
	oneTime := fmt.Sprintf(`UPDATE ctrlz.users SET must_reset = true, password_expires_at = now() + interval '72 hours', totp_enabled_at = NULL, totp_secret_ct = NULL, enforce_passkey = false WHERE id = '%s'; DELETE FROM ctrlz.webauthn_credentials WHERE tenant_id = '%s'`, bu, b)
	got, code = h.p5Run("admin", &b, []string{oneTime}, call("password"))
	wantVal(t, "an admin-issued password with no second factor", got, code, "use_reissue", "")
	// An admin-issued password with Enforce or a passkey and no TOTP is not replaced by another admin password either (P7B1-r1-2): the
	// login asks for the passkey only while the switch and the RP ID allow it, so the user takes forgot password. With TOTP on it goes through.
	issuedPw := fmt.Sprintf(`UPDATE ctrlz.users SET must_reset = true, password_expires_at = now() + interval '72 hours', totp_enabled_at = NULL, totp_secret_ct = NULL WHERE id = '%s'`, bu)
	got, code = h.p5Run("admin", &b, []string{issuedPw, `UPDATE ctrlz.users SET enforce_passkey = true WHERE id = '` + bu + `'`}, call("password"))
	wantVal(t, "an admin-issued password with Enforce and no TOTP", got, code, "use_forgot_password", "")
	got, code = h.p5Run("admin", &b, []string{issuedPw, `UPDATE ctrlz.users SET enforce_passkey = false WHERE id = '` + bu + `'`}, call("password"))
	wantVal(t, "an admin-issued password with a passkey and no TOTP", got, code, "use_forgot_password", "")
	got, code = h.p5Run("admin", &b, []string{issuedPw, totp}, call("password"))
	wantVal(t, "an admin-issued password with TOTP on", got, code, "ok", "")

	// too_soon: a reset of another kind in the last day (5.3 step 2). The same kind again is not, and the seeded row (a password reset a month
	// ago) is outside the day.
	soon := fmt.Sprintf(`INSERT INTO ctrlz.user_resets (tenant_id, user_id, kind) VALUES ('%s', '%s', 'password')`, b, bu)
	got, code = h.p5Run("admin", &b, []string{totp, soon}, call("totp"))
	wantVal(t, "a TOTP reset a few minutes after a password reset", got, code, "too_soon", "")
	got, code = h.p5Run("admin", &b, []string{totp, soon, `UPDATE ctrlz.user_resets SET kind = 'totp' WHERE at > now() - interval '1 hour'`}, call("totp"))
	wantVal(t, "a TOTP reset a few minutes after a TOTP reset", got, code, "ok", "")
	got, code = h.p5Run("admin", &b, []string{totp, soon, `UPDATE ctrlz.user_resets SET kind = 'passkeys' WHERE at > now() - interval '1 hour'`}, call("totp"))
	wantVal(t, "a TOTP reset a few minutes after a passkeys reset", got, code, "too_soon", "")
	got, code = h.p5Run("admin", &b, []string{totp}, call("totp"))
	wantVal(t, "a TOTP reset with only an old password reset in the log", got, code, "ok", "")

	// An admin-issued password lives 72 hours, longer than the day of too_soon: the reset of the password that made it is old by then, and a
	// TOTP or passkeys reset must still wait, or the admin who set the password would be the only party able to open the account (5.3 step 3,
	// AUTH 10.7; P7B1-r1-8). The seed holds a passkey, so both second factors are there to take.
	issued := func(expires string) []string {
		return []string{totp, fmt.Sprintf(`UPDATE ctrlz.users SET must_reset = true, password_expires_at = %s WHERE id = '%s'`, expires, bu),
			fmt.Sprintf(`INSERT INTO ctrlz.user_resets (tenant_id, user_id, kind, at) VALUES ('%s', '%s', 'password', now() - interval '30 hours')`, b, bu)}
	}
	for _, kind := range []string{"totp", "passkeys"} {
		got, code = h.p5Run("admin", &b, issued("now() + interval '42 hours'"), call(kind))
		wantVal(t, "a "+kind+" reset while the admin-issued password is live", got, code, "too_soon", "")
	}
	got, code = h.p5Run("admin", &b, issued("now() + interval '42 hours'"), fmt.Sprintf(`SELECT (retry_at > now() + interval '41 hours')::text FROM ctrlz_fn.admin_user_reset('%s', 'totp', NULL)`, bu))
	wantVal(t, "the retry time of that refusal is the end of the password", got, code, "true", "")
	got, code = h.p5Then("admin", &b, call("totp"), fmt.Sprintf(`SELECT (SELECT count(*) FROM ctrlz.recovery_codes WHERE user_id = '%[1]s')::text || '/' || (SELECT (totp_enabled_at IS NOT NULL)::text FROM ctrlz.users WHERE id = '%[1]s')`, bu), issued("now() + interval '42 hours'")...)
	wantVal(t, "the refused reset left the second factor and its codes (the seed's and the arranged one)", got, code, "2/true", "")
	// The password is still the admin's after its 72 hours, until the user replaces it (P7B1-r2-1): a reset of the second factor then is
	// refused too, with the sentence that the user takes forgot password, and nothing moves. Without this, the chain "reset the password,
	// wait 72 hours, reset TOTP, wait a day, re-issue" ends with a password the admin knows as the only way in.
	for _, kind := range []string{"totp", "passkeys"} {
		got, code = h.p5Run("admin", &b, issued("now() - interval '1 hour'"), call(kind))
		wantVal(t, "a "+kind+" reset once the admin-issued password has ended", got, code, "use_forgot_password", "")
	}
	got, code = h.p5Then("admin", &b, call("totp"), fmt.Sprintf(`SELECT (SELECT count(*) FROM ctrlz.recovery_codes WHERE user_id = '%[1]s')::text || '/' || (SELECT (totp_enabled_at IS NOT NULL)::text FROM ctrlz.users WHERE id = '%[1]s') || '/' ||
		(SELECT count(*) FROM ctrlz.user_resets WHERE user_id = '%[1]s' AND kind = 'totp')::text`, bu), issued("now() - interval '1 hour'")...)
	wantVal(t, "the refused reset after the end of the password left the factor, its codes and the log", got, code, "2/true/0", "")
	// The user has replaced the password (must_reset false): the reset goes through again.
	got, code = h.p5Run("admin", &b, append(issued("now() - interval '1 hour'"), fmt.Sprintf(`UPDATE ctrlz.users SET must_reset = false, password_expires_at = NULL WHERE id = '%s'`, bu)), call("totp"))
	wantVal(t, "a totp reset once the user has replaced the password", got, code, "ok", "")

	// The re-issue asks the same thing again (P7B1-r2-1): a TOTP or passkeys reset newer than the user's last own password change keeps it
	// from handing out a password that alone opens the account, whatever made the second factor go.
	reissue := fmt.Sprintf(`SELECT outcome FROM ctrlz_fn.admin_reissue_one_time_password('%s', 'argon2id$new')`, bu)
	gone := fmt.Sprintf(`INSERT INTO ctrlz.user_resets (tenant_id, user_id, kind, at) VALUES ('%s', '%s', 'totp', now() - interval '30 hours')`, b, bu)
	chose := func(ago string) string {
		return fmt.Sprintf(`UPDATE ctrlz.users SET password_changed_at = now() - interval '%s' WHERE id = '%s'`, ago, bu)
	}
	expired := fmt.Sprintf(`UPDATE ctrlz.users SET password_expires_at = now() - interval '1 hour' WHERE id = '%s'`, bu)
	got, code = h.p5Run("admin", &b, []string{oneTime, expired, gone, chose("40 hours")}, reissue)
	wantVal(t, "a re-issue after a totp reset that came after the user's own password", got, code, "not_one_time", "")
	got, code = h.p5Run("admin", &b, []string{oneTime, expired, gone, `UPDATE ctrlz.users SET password_changed_at = NULL WHERE id = '` + bu + `'`}, reissue)
	wantVal(t, "a re-issue after a totp reset for a user who never chose a password", got, code, "not_one_time", "")
	got, code = h.p5Run("admin", &b, []string{oneTime, expired, gone, chose("20 hours")}, reissue)
	wantVal(t, "a re-issue after a totp reset that the user's own password followed", got, code, "ok", "")
	// Its alert names the account it acted on, as the reset's does above, so that the banner links to it (S46r4-3): B's, never A's.
	got, code = h.p5Then("admin", &b, reissue, `SELECT string_agg(params ->> 'tenant_id', ',') FROM ctrlz.alerts WHERE kind = 'user_reset_by_admin'`,
		oneTime, expired, `UPDATE ctrlz.users SET last_login_at = now() WHERE id = '`+bu+`'`)
	wantVal(t, "the alert of a re-issue names the account", got, code, b, "")

	// daily_limit: the 51st of the day, and the whole body is undone (the seed is still there).
	full := `INSERT INTO ctrlz.admin_action_days (day, kind, n) VALUES ((now() AT TIME ZONE 'UTC')::date, 'reset', 50)`
	got, code = h.p5Then("admin", &b, call("totp"), fmt.Sprintf(`SELECT (SELECT totp_enabled_at IS NOT NULL FROM ctrlz.users WHERE id = '%s')::text || '/' ||
		(SELECT count(*) FROM ctrlz.user_resets WHERE tenant_id = '%s' AND kind = 'totp')::text || '/' || (SELECT count(*) FROM ctrlz.notifications WHERE kind = 'admin_totp_reset')::text`, bu, b), totp, full)
	wantVal(t, "the 51st reset of a day (the reset is undone)", got, code, "true/0/0", "")
	_ = a

	// Only the admin role calls it.
	for _, role := range []string{"tenant", "worker", "hub", "compiler", "keytool", "domain_apply"} {
		_, code := h.p5Run(role, &b, []string{totp}, call("totp"))
		want(t, role+" calls admin_user_reset", code, "42501")
	}
}

// TestP7BeginAndUndoDelete: admin_begin_delete and admin_undo_delete (5.5), the 20 a day, and the open row the purge waits on.
func TestP7BeginAndUndoDelete(t *testing.T) {
	h := newHarness(t, testpg.Need(t, cluster))
	a, b := h.A.Tenant.String(), h.B.Tenant.String()
	begin := `SELECT ctrlz_fn.admin_begin_delete(true)`
	got, code := h.p5Then("admin", &b, begin, fmt.Sprintf(`SELECT
		(SELECT status || '/' || (deleted_at IS NOT NULL)::text || '/' || delete_analytics::text FROM ctrlz.tenants WHERE id = '%[1]s') || '/' ||
		(SELECT count(*) FROM ctrlz.account_erasures WHERE tenant_id = '%[1]s' AND requested_by = 'admin' AND keep_analytics = false)::text || '/' ||
		(SELECT count(*) FROM ctrlz.notifications WHERE tenant_id = '%[1]s' AND kind = 'admin_account_delete' AND severity = 'critical')::text || '/' ||
		(SELECT count(*) FROM ctrlz.tenant_audit_log WHERE tenant_id = '%[1]s' AND action = 'account.delete')::text || '/' ||
		(SELECT count(*) FROM ctrlz.sessions WHERE tenant_id = '%[1]s' AND revoked_at IS NULL)::text || '/' ||
		(SELECT status FROM ctrlz.tenants WHERE id = '%[2]s')`, b, a))
	wantVal(t, "admin_begin_delete", got, code, "deleting/true/true/1/1/1/0/active", "")
	// The links of the account end with it, and only that account's: the seed gives each tenant a share link and a download link. The
	// key-ordered deletes lock their rows FOR UPDATE, which asks UPDATE on a column of the table (P7B1-r3-1), so a missing grant shows here.
	links := func(tenant string) string {
		return fmt.Sprintf("(SELECT count(*) FROM ctrlz.setup_share_tokens WHERE tenant_id = '%[1]s')::text || '/' || (SELECT count(*) FROM ctrlz.profile_download_tokens WHERE tenant_id = '%[1]s')::text", tenant)
	}
	got, code = h.p5Then("admin", &b, begin, `SELECT `+links(b)+` || '|' || `+links(a))
	if code == "" && (!strings.HasPrefix(got, "0/0|") || strings.HasSuffix(got, "|0/0")) {
		t.Errorf("the links after admin_begin_delete of B: %q, want none of B's and A's still there", got)
	}
	wantVal(t, "admin_begin_delete with links", "", code, "", "")

	// From deleting it answers tenant_state; with the 20 of the day spent it answers daily_limit and the account stays whole.
	got, code = h.p5Run("admin", &b, []string{`UPDATE ctrlz.tenants SET status = 'deleting' WHERE id = '` + b + `'`}, begin)
	wantVal(t, "a deleting account", got, code, "tenant_state", "")
	full := `INSERT INTO ctrlz.admin_action_days (day, kind, n) VALUES ((now() AT TIME ZONE 'UTC')::date, 'delete', 20)`
	got, code = h.p5Then("admin", &b, begin, `SELECT status FROM ctrlz.tenants WHERE id = '`+b+`'`, full)
	wantVal(t, "the 21st deletion of a day (the account stays active)", got, code, "active", "")

	// Undo: a deletion inside its seven days goes back, the administrator's and the user's own; an older one does not.
	// The seed leaves B a row in restore_phones, which would refuse the activation (9.7): the arrange settles it.
	deletingBy := func(by, ago string) []string {
		return []string{`DELETE FROM ctrlz.restore_phones WHERE tenant_id = '` + b + `'`, `UPDATE ctrlz.tenants SET status = 'deleting' WHERE id = '` + b + `'`,
			`UPDATE ctrlz.tenants SET deleted_at = now() - interval '` + ago + `' WHERE id = '` + b + `'`,
			`INSERT INTO ctrlz.account_erasures (tenant_id, requested_by, keep_analytics, requested_at) VALUES ('` + b + `', '` + by + `', true, now() - interval '` + ago + `')`}
	}
	undo := `SELECT ctrlz_fn.admin_undo_delete()`
	got, code = h.p5Then("admin", &b, undo, fmt.Sprintf(`SELECT status || '/' || (deleted_at IS NULL)::text || '/' ||
		(SELECT count(*) FROM ctrlz.account_erasures WHERE tenant_id = '%[1]s' AND undone_at IS NOT NULL)::text || '/' ||
		(SELECT count(*) FROM ctrlz.tenant_audit_log WHERE tenant_id = '%[1]s' AND action = 'account.undelete')::text FROM ctrlz.tenants WHERE id = '%[1]s'`, b), deletingBy("admin", "1 hour")...)
	wantVal(t, "admin_undo_delete", got, code, "active/true/1/1", "")
	got, code = h.p5Run("admin", &b, deletingBy("user", "1 hour"), undo)
	wantVal(t, "undoing the user's own deletion", got, code, "ok", "")
	got, code = h.p5Run("admin", &b, deletingBy("admin", "144 hours"), undo)
	wantVal(t, "undoing a deletion six days old", got, code, "ok", "")
	got, code = h.p5Run("admin", &b, deletingBy("admin", "169 hours"), undo)
	wantVal(t, "undoing a deletion past its seven days", got, code, "not_undoable", "")
	got, code = h.p5Run("admin", &b, nil, undo)
	wantVal(t, "undoing nothing", got, code, "not_undoable", "")

	// The purge waits on an open erasure row.
	ready := `UPDATE ctrlz.tenants SET status = 'deleting' WHERE id = '` + b + `'; UPDATE ctrlz.tenants SET deleted_at = now() - interval '8 days', purge_seq = 7 WHERE id = '` + b + `'`
	row := `INSERT INTO ctrlz.account_erasures (tenant_id, requested_by, keep_analytics) VALUES ('` + b + `', 'user', true)`
	purge := `SELECT ctrlz_fn.worker_purge_tenant('` + b + `')`
	got, code = h.p5Run("worker", nil, []string{ready}, purge)
	wantVal(t, "a purge with no erasure row", got, code, "", "CZ003")
	got, code = h.p5Run("worker", nil, []string{ready, row, `UPDATE ctrlz.account_erasures SET undone_at = now()`}, purge)
	wantVal(t, "a purge of an undone erasure", got, code, "", "CZ003")
	got, code = h.p5Run("worker", nil, []string{ready, row}, purge)
	wantVal(t, "a purge with an open row", got, code, "true", "")
	// tenant_begin_delete writes the row of the user's own deletion.
	got, code = h.p5Then("tenant", &b, `SELECT ctrlz_fn.tenant_begin_delete(false)`, `SELECT count(*)::text FROM ctrlz.account_erasures WHERE tenant_id = '`+b+`' AND requested_by = 'user' AND keep_analytics`)
	wantVal(t, "the user's own deletion", got, code, "1", "")
}

// TestP7SetNodeTarget: the refusals of admin_set_node_target that need no node, and the roles. The rules of a raise with several nodes
// (the 180 seconds, the 10 minutes, a node below its target) need rows of nodes with a version_info and are not here.
func TestP7SetNodeTarget(t *testing.T) {
	h := newHarness(t, testpg.Need(t, cluster))
	got, code := h.p5Run("admin", nil, nil, fmt.Sprintf(`SELECT ctrlz_fn.admin_set_node_target('%s', 5)`, uuid.New()))
	wantVal(t, "a node that does not exist", got, code, "not_found", "")
	got, code = h.p5Run("admin", nil, nil, fmt.Sprintf(`SELECT ctrlz_fn.admin_set_node_target('%s', 0)`, uuid.New()))
	wantVal(t, "a version of zero", got, code, "not_found", "")
	for _, role := range []string{"tenant", "worker", "hub", "compiler", "keytool", "domain_apply"} {
		_, code := h.p5Run(role, nil, nil, fmt.Sprintf(`SELECT ctrlz_fn.admin_set_node_target('%s', 5)`, uuid.New()))
		want(t, role+" calls admin_set_node_target", code, "42501")
	}
	// No role writes the two columns but the function.
	_, code = h.p5Rows("admin", nil, nil, `UPDATE ctrlz.nodes SET target_version = 5`)
	want(t, "the admin writes target_version", code, "42501")
	_, code = h.p5Rows("hub", nil, nil, `UPDATE ctrlz.nodes SET target_set_at = now()`)
	want(t, "the hub writes target_set_at", code, "42501")
}

// TestP7AnnouncementsForPlan: an announcement for a plan reaches the tenants of that plan and no others, and a cancelled one nobody.
func TestP7AnnouncementsForPlan(t *testing.T) {
	h := newHarness(t, testpg.Need(t, cluster))
	b := h.B.Tenant.String()
	plan := uuid.New().String()
	arrange := []string{
		fmt.Sprintf(`INSERT INTO ctrlz.plans (id, name, max_profiles, max_endpoints, max_clients_per_endpoint, max_authorized_ips, max_api_tokens, max_rules_per_request,
			max_rules_per_profile, max_wildcards_per_profile, max_realtime_sessions, max_publishes_per_hour, max_ip_claims, description)
			VALUES ('%s', 'p7-plan', 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 'd')`, plan),
		fmt.Sprintf(`UPDATE ctrlz.tenants SET plan_id = '%s' WHERE id = '%s'`, plan, b),
		fmt.Sprintf(`INSERT INTO ctrlz.announcements (audience, plan_id, body, title) VALUES ('plan', '%s', 'for-plan', 'T')`, plan),
		fmt.Sprintf(`INSERT INTO ctrlz.announcements (audience, plan_id, body, cancelled_at) VALUES ('plan', '%s', 'cancelled', now())`, plan),
	}
	count := `SELECT count(*)::text FROM ctrlz_fn.announcements_for_tenant() WHERE body IN ('for-plan', 'cancelled')`
	got, code := h.p5Run("tenant", &b, arrange, count)
	wantVal(t, "B, on the plan", got, code, "1", "")
	a := h.A.Tenant.String()
	got, code = h.p5Run("tenant", &a, arrange, count)
	wantVal(t, "A, on another plan", got, code, "0", "")
	// A plan row with a plan_id and no audience of plan, and the reverse, are refused by the CHECK.
	_, code = h.p5Rows("admin", nil, nil, fmt.Sprintf(`INSERT INTO ctrlz.announcements (audience, plan_id, body) VALUES ('all', '%s', 'x')`, plan))
	want(t, "an announcement for all with a plan", code, "23514")
	_, code = h.p5Rows("admin", nil, nil, `INSERT INTO ctrlz.announcements (audience, body) VALUES ('plan', 'x')`)
	want(t, "an announcement for a plan with none", code, "23514")
}

// TestP7DailyBoundHoldsUnderRace: 60 callers of the re-issue at once spend the 50 of a day exactly: 50 answer ok, 10 daily_limit. The count is
// one upsert whose WHERE holds the bound, so the row lock orders the callers and no one passes it.
func TestP7DailyBoundHoldsUnderRace(t *testing.T) {
	h := newHarness(t, testpg.Need(t, cluster))
	const callers = 60
	// One account to a user (users_one_owner_uq: a tenant has one owner), so each caller has a tenant of its own, and the day's count is the
	// one row they all meet.
	users := make([]uuid.UUID, callers)
	tenants := make([]string, callers)
	for i := range users {
		tenant := uuid.New()
		users[i], tenants[i] = uuid.New(), tenant.String()
		h.exec(`INSERT INTO ctrlz.tenants (id, plan_id) SELECT $1::uuid, p.id FROM ctrlz.plans p WHERE p.is_default`, tenant)
		h.exec(`INSERT INTO ctrlz.users (tenant_id, id, phone_e164, password_hash, must_reset, password_expires_at) VALUES ($1, $2, $3, 'x', true, now() + interval '72 hours')`,
			tenant, users[i], fmt.Sprintf("+98912555%04d", i))
	}
	t.Cleanup(func() {
		h.exec(`DELETE FROM ctrlz.admin_action_days WHERE kind = 'reset'`)
		for _, tenant := range tenants {
			h.exec(`DELETE FROM ctrlz.tenants WHERE id = $1`, tenant)
		}
	})
	outcomes := make([]string, callers)
	conns := make([]*pgx.Conn, callers)
	for i := range conns {
		conns[i] = h.fresh() // opened here: a failure to connect is the test's, not a goroutine's
	}
	var wg sync.WaitGroup
	for i := range users {
		wg.Add(1)
		go func() {
			defer wg.Done()
			h.inTx(conns[i], "admin", &tenants[i], func(tx pgx.Tx) {
				if err := tx.QueryRow(h.ctx, `SELECT outcome FROM ctrlz_fn.admin_reissue_one_time_password($1, 'argon2id$new')`, users[i]).Scan(&outcomes[i]); err != nil {
					outcomes[i] = "error: " + err.Error()
					return
				}
				if err := tx.Commit(h.ctx); err != nil {
					outcomes[i] = "error: " + err.Error()
				}
			})
		}()
	}
	wg.Wait()
	counts := map[string]int{}
	for _, o := range outcomes {
		counts[o]++
	}
	if counts["ok"] != 50 || counts["daily_limit"] != 10 {
		t.Errorf("60 racing re-issues answered %v, want 50 ok and 10 daily_limit", counts)
	}
}

// TestP7NoticeSMSOfAdminActs: tenant_notice_sms counts the notices of a kind from the last day in ctrlz.notifications, a column that
// ctrlz_scoped had no privilege on until 0139 (P7B1-r1-1), so every reset or deletion of an account whose phone is verified raised 42501.
// The seed's users have no verified phone, which is why no other case reached the count.
func TestP7NoticeSMSOfAdminActs(t *testing.T) {
	h := newHarness(t, testpg.Need(t, cluster))
	b := h.B.Tenant.String()
	bu := h.B.User.String()
	verified := fmt.Sprintf(`UPDATE ctrlz.users SET phone_verified_at = now() WHERE id = '%s'`, bu)
	totp := fmt.Sprintf(`UPDATE ctrlz.users SET totp_secret_ct = '\x01'::bytea, totp_enabled_at = now() WHERE id = '%s'`, bu)

	got, code := h.p5Then("admin", &b, fmt.Sprintf(`SELECT outcome FROM ctrlz_fn.admin_user_reset('%s', 'totp', NULL)`, bu),
		`SELECT (SELECT count(*) FROM ctrlz.sms_outbox WHERE kind = 'notice' AND template_key = 'notice_admin_reset')::text || '/' ||
			(SELECT severity FROM ctrlz.alerts WHERE kind = 'user_reset_by_admin')`, verified, totp)
	wantVal(t, "a TOTP reset of a user with a verified phone queues one message", got, code, "1/warning", "")

	got, code = h.p5Then("admin", &b, `SELECT ctrlz_fn.admin_begin_delete(true)`,
		`SELECT (SELECT count(*) FROM ctrlz.sms_outbox WHERE kind = 'notice' AND template_key = 'notice_admin_delete')::text || '/' ||
			(SELECT params ->> 'sms' FROM ctrlz.alerts WHERE kind = 'account_delete_by_admin')`, verified)
	wantVal(t, "the deletion of an account whose first user has a verified phone queues one message", got, code, "1/true", "")
}

// TestP7B2FWorkerAlertCloseTakesPlanChange: migration 0164 adds plan_change to the kinds the worker may close, by the key it raised the
// alert with, and still no other kind: a plan_change alert of another key stays, a neighbouring kind of the hub stays, and only the worker
// may call it.
func TestP7B2FWorkerAlertCloseTakesPlanChange(t *testing.T) {
	h := newHarness(t, testpg.Need(t, cluster))
	alert := func(kind, key string) {
		h.exec(`INSERT INTO ctrlz.alerts (severity, kind, params) VALUES ('critical', $1, jsonb_build_object('key', $2::text))`, kind, key)
	}
	// call commits when the function runs: h.texts rolls back, so a second close would meet the alert the first one closed as still open.
	call := func(role, kind, key string) string {
		tx, err := h.super.Begin(h.ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback(context.Background())
		if _, err := tx.Exec(h.ctx, "SET LOCAL ROLE "+pgx.Identifier{"ctrlz_" + role}.Sanitize()); err != nil {
			t.Fatalf("set role %s: %v", role, err)
		}
		var n string
		if err := tx.QueryRow(h.ctx, fmt.Sprintf(`SELECT ctrlz_fn.worker_alert_close('%s', '%s')::text`, kind, key)).Scan(&n); err != nil {
			if pe := pgErr(err); pe != nil {
				return pe.Code
			}
			t.Fatalf("worker_alert_close as %s: %v", role, err)
		}
		if err := tx.Commit(h.ctx); err != nil {
			t.Fatal(err)
		}
		return n
	}
	alert("plan_change", "job_stuck:one")
	alert("plan_change", "job_stuck:two")
	alert("pair_change", "job_stuck:one") // a P4 job kind: an admin acknowledges it, the worker does not close it
	if got := call("worker", "plan_change", "job_stuck:one"); got != "1" {
		t.Errorf("the worker closes %s plan_change alerts of its key, want 1", got)
	}
	if got := call("worker", "plan_change", "job_stuck:one"); got != "0" {
		t.Errorf("a second close touched %s rows, want 0", got)
	}
	if got := call("worker", "pair_change", "job_stuck:one"); got != "0" {
		t.Errorf("the worker closed %s pair_change alerts, which are not its kind", got)
	}
	var open int
	if err := h.super.QueryRow(h.ctx, `SELECT count(*) FROM ctrlz.alerts WHERE resolved_at IS NULL`).Scan(&open); err != nil || open != 2 {
		t.Errorf("%d alerts are open (%v), want the other plan_change key and the pair_change one", open, err)
	}
	for _, r := range []string{"admin", "hub", "tenant"} {
		if got := call(r, "plan_change", "job_stuck:two"); got != "42501" {
			t.Errorf("%s calls worker_alert_close: %q, want 42501", r, got)
		}
	}
}

// TestInt24WorkerAlertCloseKeepsEveryList: at the end of the chain worker_alert_close must still close a kind of each
// migration that ever replaced it. Package B2F (0164, plan_change) and package B6 (0169 and 0170, the kinds of the backup watch) each wrote
// the whole list from the one before them, so a chain that stopped at 0170 lost plan_change; this fails when a later replacement drops a
// kind of 0117, 0121, 0164, 0169 or 0219, or when it puts backup_recipients_changed (only an ack ends it) back.
func TestInt24WorkerAlertCloseKeepsEveryList(t *testing.T) {
	h := newHarness(t, testpg.Need(t, cluster))
	closes := []string{
		"update_failed", "host_firewall", // 0117
		"catalog_source_stale", "catalog_failed", // 0121
		"plan_change",                                                                   // 0164
		"backup_status_stale", "upgrade_failed", "audit_chain_broken", "rehearsal_late", // 0169 and 0170
		"locations_changed", // 0219
	}
	stays := []string{"backup_recipients_changed", "pair_change", "job_failed"}
	for _, kind := range append(append([]string{}, closes...), stays...) {
		h.exec(`INSERT INTO ctrlz.alerts (severity, kind, params) VALUES ('critical', $1, jsonb_build_object('key', 'panel'))`, kind)
	}
	for _, kind := range append(append([]string{}, closes...), stays...) {
		tx, err := h.super.Begin(h.ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(h.ctx, "SET LOCAL ROLE ctrlz_worker"); err != nil {
			t.Fatalf("set role: %v", err)
		}
		var n int
		if err := tx.QueryRow(h.ctx, `SELECT ctrlz_fn.worker_alert_close($1::text, 'panel')`, kind).Scan(&n); err != nil {
			tx.Rollback(context.Background())
			t.Fatalf("worker_alert_close(%s): %v", kind, err)
		}
		if err := tx.Commit(h.ctx); err != nil {
			t.Fatal(err)
		}
		want := 0
		for _, c := range closes {
			if c == kind {
				want = 1
			}
		}
		if n != want {
			t.Errorf("worker_alert_close(%s) closed %d alerts, want %d", kind, n, want)
		}
	}
}
