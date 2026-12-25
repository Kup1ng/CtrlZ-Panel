package adminapi

import (
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
)

// The tests of package B2 (p7-admin-ops 5, 14, 15.1): the routes that act on one account. Each route has a flow that leaves exactly one
// audit row, a refusal that leaves none and moves nothing, and a two-tenant case: a path on one tenant with the child id of the other is 404
// and the other tenant is as it was. They run on the rig of the other admin tests (a real database, the real pipeline).

const (
	reasonBody = "support"
	noteBody   = "the user called"
)

// act is the body of an act that takes a reason and a note.
func act() map[string]any { return map[string]any{"reason": reasonBody, "note": noteBody} }

// refused checks a 4xx whose exact number is the pipeline's business (a value outside an enum of the query).
func refused(t *testing.T, res *aresp) {
	t.Helper()
	if res.Code < 400 || res.Code >= 500 {
		t.Fatalf("got %d %q, want a 4xx", res.Code, res.Body)
	}
}

func tpath(t uuid.UUID, rest string) string { return "/tenants/" + t.String() + rest }

// eventCount is how many rows of tenant_admin_events a tenant holds for an action.
func (r *rig) eventCount(t *testing.T, tenant uuid.UUID, action string) int {
	t.Helper()
	return r.count(t, `SELECT count(*) FROM ctrlz.tenant_admin_events WHERE tenant_id = $1 AND action = $2`, tenant, action)
}

// liveCreds counts what lets a user in or keeps them in: sessions, refresh tokens and API tokens that are not revoked, open tickets, and the
// recovery codes (they are not a way in by themselves, but a reset of any kind but TOTP must leave them).
type liveCreds struct{ Sessions, Refresh, Tokens, Tickets, Codes int }

// seeded is what seedLiveCredentials makes: one of each.
var seeded = liveCreds{Sessions: 1, Refresh: 1, Tokens: 1, Tickets: 1, Codes: 1}

// seedLiveCredentials gives the user exactly one live credential of each kind (and one recovery code), after deleting what an earlier case
// left. It writes as the superuser of the test database, so what it makes is what the login would have made.
func (r *rig) seedLiveCredentials(t *testing.T, tn, user uuid.UUID) {
	t.Helper()
	r.env.Exec(t, `DELETE FROM ctrlz.refresh_tokens WHERE user_id = $1`, user)
	r.env.Exec(t, `DELETE FROM ctrlz.sessions WHERE user_id = $1`, user)
	r.env.Exec(t, `DELETE FROM ctrlz.api_tokens WHERE user_id = $1`, user)
	r.env.Exec(t, `DELETE FROM ctrlz.auth_tickets WHERE subject_user = $1`, user)
	r.env.Exec(t, `DELETE FROM ctrlz.recovery_codes WHERE user_id = $1`, user)
	var session uuid.UUID
	r.env.Scan(t, `INSERT INTO ctrlz.sessions (tenant_id, user_id, token_hash, idle_expires_at, absolute_expires_at, last_seen_at)
	  VALUES ($1, $2, sha256(convert_to(gen_random_uuid()::text, 'UTF8')), now() + interval '1 hour', now() + interval '1 day', now()) RETURNING id`,
		[]any{tn, user}, &session)
	r.env.Exec(t, `INSERT INTO ctrlz.refresh_tokens (tenant_id, user_id, session_id, family_id, token_hash, expires_at)
	  VALUES ($1, $2, $3, gen_random_uuid(), sha256(convert_to(gen_random_uuid()::text, 'UTF8')), now() + interval '1 day')`, tn, user, session)
	r.env.Exec(t, `INSERT INTO ctrlz.api_tokens (tenant_id, user_id, name, kind, token_hash, token_prefix, allowed_ips, expires_at)
	  VALUES ($1, $2, 'reset-seed', 'read', sha256(convert_to(gen_random_uuid()::text, 'UTF8')), 'czt_x', '{198.51.100.0/24}', now() + interval '30 days')`, tn, user)
	r.env.Exec(t, `INSERT INTO ctrlz.auth_tickets (token_hash, kind, subject_tenant, subject_user, expires_at)
	  VALUES (sha256(convert_to(gen_random_uuid()::text, 'UTF8')), 'mfa', $1, $2, now() + interval '5 minutes')`, tn, user)
	r.env.Exec(t, `INSERT INTO ctrlz.recovery_codes (tenant_id, user_id, code_hash) VALUES ($1, $2, '\x02'::bytea)`, tn, user)
}

func (r *rig) liveCredentials(t *testing.T, user uuid.UUID) liveCreds {
	t.Helper()
	var c liveCreds
	r.env.Scan(t, `SELECT
	  (SELECT count(*) FROM ctrlz.sessions WHERE user_id = $1 AND revoked_at IS NULL)::int,
	  (SELECT count(*) FROM ctrlz.refresh_tokens WHERE user_id = $1 AND revoked_at IS NULL)::int,
	  (SELECT count(*) FROM ctrlz.api_tokens WHERE user_id = $1 AND revoked_at IS NULL)::int,
	  (SELECT count(*) FROM ctrlz.auth_tickets WHERE subject_user = $1 AND consumed_at IS NULL)::int,
	  (SELECT count(*) FROM ctrlz.recovery_codes WHERE user_id = $1)::int`,
		[]any{user}, &c.Sessions, &c.Refresh, &c.Tokens, &c.Tickets, &c.Codes)
	return c
}

func (r *rig) statusOf(t *testing.T, tenant uuid.UUID) string {
	t.Helper()
	var s string
	r.env.Scan(t, `SELECT status FROM ctrlz.tenants WHERE id = $1`, []any{tenant}, &s)
	return s
}

// clearMarks empties the outbox, so that what the next request marks is all there is.
func (r *rig) clearMarks(t *testing.T) {
	t.Helper()
	r.env.Exec(t, `DELETE FROM ctrlz.policy_outbox`)
}

// wantMark fails unless the outbox holds exactly the row that makes the compiler read this account again. The rig runs no
// compiler, so nothing drains it, and a row of any other tenant fails the count.
func (r *rig) wantMark(t *testing.T, tenant uuid.UUID, what string) {
	t.Helper()
	var all, own int
	r.env.Scan(t, `SELECT count(*), count(*) FILTER (WHERE tenant_id = $1 AND aggregate_type = 'endpoint_set' AND aggregate_id = $1)
FROM ctrlz.policy_outbox`, []any{tenant}, &all, &own)
	if all != 1 || own != 1 {
		t.Fatalf("%s left %d outbox rows, %d of them the account's endpoint_set, want that one row", what, all, own)
	}
}

// wantNoMark fails on any outbox row: a refused request marks nothing.
func (r *rig) wantNoMark(t *testing.T, what string) {
	t.Helper()
	if n := r.count(t, `SELECT count(*) FROM ctrlz.policy_outbox`); n != 0 {
		t.Fatalf("%s left %d outbox rows", what, n)
	}
}

// TestSuspendActivateFlow is 5.2: one UPDATE each way, the hold with the suspension unless stop_dns is false, one audit row and one row of
// tenant_admin_events each, and a second call in the same state is 409 with nothing written.
func TestSuspendActivateFlow(t *testing.T) {
	r := newRig(t)
	b, _ := r.admin(t)
	u := r.newOTUser(t, b)

	var view struct {
		Status    string `json:"status"`
		AdminHold bool   `json:"admin_hold"`
	}
	r.clearMarks(t)
	b.post(tpath(u.Tenant, ":suspend"), act()).want(200, "").json(&view)
	r.wantMark(t, u.Tenant, "the suspension")
	if view.Status != "suspended" || !view.AdminHold {
		t.Fatalf("suspend answered %+v, want suspended with the hold (stop_dns defaults to true)", view)
	}
	if r.statusOf(t, u.Tenant) != "suspended" || r.auditCount(t, "tenant.suspend") != 1 || r.eventCount(t, u.Tenant, "tenant.suspend") != 1 {
		t.Fatal("suspend left the wrong rows")
	}
	// A second suspension is a state conflict and writes nothing.
	r.clearMarks(t)
	b.post(tpath(u.Tenant, ":suspend"), act()).want(409, "tenant_state")
	r.wantNoMark(t, "a refused suspension")
	if r.auditCount(t, "tenant.suspend") != 1 || r.eventCount(t, u.Tenant, "tenant.suspend") != 1 {
		t.Fatal("a refused suspension wrote a row")
	}
	// The note is in tenant_admin_events and never in the chained row.
	if n := r.count(t, `SELECT count(*) FROM ctrlz.audit_log WHERE action = 'tenant.suspend' AND params::text LIKE '%' || $1 || '%'`, noteBody); n != 0 {
		t.Fatal("the note reached the audit log")
	}

	b.post(tpath(u.Tenant, ":activate"), act()).want(200, "").json(&view)
	r.wantMark(t, u.Tenant, "the activation")
	if view.Status != "active" || view.AdminHold {
		t.Fatalf("activate answered %+v", view)
	}
	r.clearMarks(t)
	b.post(tpath(u.Tenant, ":activate"), act()).want(409, "tenant_state")
	r.wantNoMark(t, "a refused activation")
	if r.auditCount(t, "tenant.activate") != 1 {
		t.Fatal("activate wrote the wrong number of audit rows")
	}

	// stop_dns false: the panel is closed and the DNS keeps answering.
	b.post(tpath(u.Tenant, ":suspend"), map[string]any{"reason": "payment", "stop_dns": false}).want(200, "").json(&view)
	r.wantMark(t, u.Tenant, "a suspension that keeps the DNS")
	if view.Status != "suspended" || view.AdminHold {
		t.Fatalf("a suspension without stop_dns answered %+v", view)
	}
	// Unknown tenant, bad reason: 404 and 422, nothing written.
	r.clearMarks(t)
	b.post(tpath(uuid.New(), ":suspend"), act()).want(404, "")
	b.post(tpath(u.Tenant, ":suspend"), map[string]any{"reason": "because"}).want(400, "bad_request") // an enum of the schema: refused before the handler
	r.wantNoMark(t, "a suspension that was not found or not valid")
}

// TestActivateRefusedWhileNumbersAreUnsettled is 5.2's phone_unsettled: the seeded tenants carry a number to settle after a restore.
func TestActivateRefusedWhileNumbersAreUnsettled(t *testing.T) {
	r := newRig(t)
	b, _ := r.admin(t)
	tn := r.env.B.Tenant
	r.env.Exec(t, `UPDATE ctrlz.tenants SET status = 'suspended' WHERE id = $1`, tn)
	b.post(tpath(tn, ":activate"), act()).want(409, "phone_unsettled")
	if r.statusOf(t, tn) != "suspended" || r.auditCount(t, "tenant.activate") != 0 {
		t.Fatal("a refused activation moved the tenant or wrote an audit row")
	}
	r.env.Exec(t, `DELETE FROM ctrlz.restore_phones WHERE tenant_id = $1`, tn)
	b.post(tpath(tn, ":activate"), act()).want(200, "")
	if r.statusOf(t, tn) != "active" {
		t.Fatal("the activation did not move the tenant")
	}
}

// TestUndeleteRefusedWhileNumbersAreUnsettled: an account that would come back `active` with a number that a restore left unsettled is refused
// by the status trigger, and the admin is told the same as at :activate, not that the panel failed. Both accounts are being deleted; A has
// nothing to settle and comes back, B stays as it was.
func TestUndeleteRefusedWhileNumbersAreUnsettled(t *testing.T) {
	r := newRig(t)
	b, _ := r.admin(t)
	a, tn := r.env.A.Tenant, r.env.B.Tenant
	for _, id := range []uuid.UUID{a, tn} {
		r.env.Exec(t, `UPDATE ctrlz.tenants SET status = 'deleting', deleted_at = now() WHERE id = $1`, id)
		r.env.Exec(t, `INSERT INTO ctrlz.account_erasures (tenant_id, requested_by, keep_analytics) VALUES ($1, 'user', true)`, id)
	}
	r.env.Exec(t, `DELETE FROM ctrlz.restore_phones WHERE tenant_id = $1`, a)

	b.post(fmt.Sprintf("/tenants/%s:undelete", tn), act()).want(409, "phone_unsettled")
	open := r.count(t, `SELECT count(*) FROM ctrlz.account_erasures WHERE tenant_id = $1 AND done_at IS NULL AND undone_at IS NULL`, tn)
	if r.statusOf(t, tn) != "deleting" || open != 1 || r.auditCount(t, "tenant.undelete") != 0 || r.eventCount(t, tn, "tenant.undelete") != 0 {
		t.Fatal("a refused undelete moved the account or wrote a row")
	}
	b.post(fmt.Sprintf("/tenants/%s:undelete", a), act()).want(200, "")
	if r.statusOf(t, a) != "active" || r.statusOf(t, tn) != "deleting" {
		t.Fatal("the other account did not come back alone")
	}
}

// TestEndpointHoldFlowAndTenantScope is 5.2's hold and the two-tenant case: the Endpoint of tenant B named under tenant A is 404 and B is as it was.
func TestEndpointHoldFlowAndTenantScope(t *testing.T) {
	r := newRig(t)
	b, _ := r.admin(t)
	a, bb := r.env.A, r.env.B
	hold := func(tn uuid.UUID, ep uuid.UUID, held bool) *aresp {
		return b.put(tpath(tn, "/endpoints/"+ep.String()+"/hold"), map[string]any{"held": held, "reason": "abuse", "note": noteBody})
	}
	held := func(ep uuid.UUID) bool {
		var h bool
		r.env.Scan(t, `SELECT admin_hold FROM ctrlz.endpoints WHERE id = $1`, []any{ep}, &h)
		return h
	}
	// B's Endpoint through A's path.
	hold(a.Tenant, bb.Endpoint, true).want(404, "")
	if held(bb.Endpoint) || r.auditCount(t, "endpoint.hold") != 0 || r.eventCount(t, a.Tenant, "endpoint.hold") != 0 {
		t.Fatal("a hold named under the wrong tenant changed something")
	}
	var row struct {
		AdminHold bool   `json:"admin_hold"`
		ID        string `json:"id"`
	}
	hold(bb.Tenant, bb.Endpoint, true).want(200, "").json(&row)
	if !row.AdminHold || row.ID != bb.Endpoint.String() || !held(bb.Endpoint) {
		t.Fatalf("hold answered %+v", row)
	}
	if r.auditCount(t, "endpoint.hold") != 1 || r.eventCount(t, bb.Tenant, "endpoint.hold") != 1 {
		t.Fatal("a hold leaves one audit row and one event row")
	}
	// The hold marks the endpoint set for the hub (5.2).
	if n := r.count(t, `SELECT count(*) FROM ctrlz.policy_outbox WHERE tenant_id = $1 AND aggregate_type = 'endpoint_set'`, bb.Tenant); n == 0 {
		t.Fatal("a hold did not mark the endpoint set")
	}
	hold(bb.Tenant, bb.Endpoint, false).want(200, "")
	if held(bb.Endpoint) {
		t.Fatal("the release did not clear the hold")
	}
}

// assertOthersKept: the owner of tenant A, seeded with the same credentials as the user being reset in tenant B, still holds every one of them,
// recovery code included. An admin reset acts on one user (5.3 item 4).
func (r *rig) assertOthersKept(t *testing.T) {
	t.Helper()
	if got := r.liveCredentials(t, r.env.A.User); got != seeded {
		t.Fatalf("a reset of the user of tenant B moved the credentials of the owner of tenant A: %+v", got)
	}
}

// TestResetOutcomes is the X4-style table of 5.3: for each situation of a user, the answer of a reset and what stayed. A refused reset moves no
// column, writes no audit row and no row of the log; an accepted one writes exactly one audit row and never the password in it.
func TestResetOutcomes(t *testing.T) {
	r := newRig(t)
	b, _ := r.admin(t)
	tn, user := r.env.B.Tenant, r.env.B.User
	const (
		own     = `must_reset = false, password_expires_at = NULL`
		live    = `must_reset = true, password_expires_at = now() + interval '40 hours'`
		expired = `must_reset = true, password_expires_at = now() - interval '1 hour'`
		// Every column a TOTP reset must clear (5.3 item 3) is set, so a function that skips one is seen.
		totp      = `totp_enabled_at = now(), totp_secret_ct = 'ct', totp_last_step = 5, totp_pending_at = now()`
		noTOTP    = `totp_enabled_at = NULL, totp_secret_ct = NULL, totp_last_step = NULL, totp_pending_at = NULL`
		enforced  = `enforce_passkey = true, enforce_lift_at = NULL`
		unenforce = `enforce_passkey = false, enforce_lift_at = NULL`
		lifted    = `enforce_passkey = true, enforce_lift_at = now() + interval '1 day'`
	)
	passkey := func(on bool) string {
		if !on {
			return `DELETE FROM ctrlz.webauthn_credentials WHERE tenant_id = '` + tn.String() + `'`
		}
		return `INSERT INTO ctrlz.webauthn_credentials (tenant_id, user_id, credential_id, public_key, rp_id)
		  VALUES ('` + tn.String() + `', '` + user.String() + `', convert_to('x4-' || gen_random_uuid()::text, 'UTF8'), '\x01'::bytea, 'example.test')`
	}
	cases := []struct {
		name    string
		kind    string
		set     string // the user's columns
		passkey bool
		status  int
		code    string
	}{
		{"own password, no second factor", "password", own + "," + noTOTP + "," + unenforce, false, 409, "use_forgot_password"},
		{"own password, TOTP on", "password", own + "," + totp + "," + unenforce, false, 200, ""},
		{"own password, TOTP on and a passkey", "password", own + "," + totp + "," + unenforce, true, 200, ""},
		{"own password, Enforce with a live passkey", "password", own + "," + noTOTP + "," + enforced, true, 409, "use_forgot_password"},
		{"own password, Enforce with a lift time", "password", own + "," + noTOTP + "," + lifted, true, 409, "use_forgot_password"},
		{"own password, a passkey alone", "password", own + "," + noTOTP + "," + unenforce, true, 409, "use_forgot_password"},
		{"live one-time password, no second factor", "password", live + "," + noTOTP + "," + unenforce, false, 409, "use_reissue"},
		{"expired one-time password, no second factor", "password", expired + "," + noTOTP + "," + unenforce, false, 409, "use_reissue"},
		{"live one-time password, TOTP on", "password", live + "," + totp + "," + unenforce, false, 200, ""},
		{"expired one-time password, TOTP on", "password", expired + "," + totp + "," + unenforce, false, 200, ""},
		{"live one-time password, Enforce and no TOTP", "password", live + "," + noTOTP + "," + enforced, true, 409, "use_forgot_password"},
		{"TOTP reset of a user with none", "totp", own + "," + noTOTP + "," + unenforce, false, 409, "nothing_to_reset"},
		{"TOTP reset while the one-time password is live", "totp", live + "," + totp + "," + unenforce, false, 409, "reset_too_soon"},
		{"TOTP reset after the one-time password ended", "totp", expired + "," + totp + "," + unenforce, false, 409, "use_forgot_password"},
		{"TOTP reset of a user with TOTP", "totp", own + "," + totp + "," + unenforce, false, 200, ""},
		{"TOTP reset of a user with TOTP and a passkey", "totp", own + "," + totp + "," + unenforce, true, 200, ""},
		{"passkeys reset of a user with none", "passkeys", own + "," + noTOTP + "," + unenforce, false, 409, "nothing_to_reset"},
		{"passkeys reset of a user with one", "passkeys", own + "," + noTOTP + "," + unenforce, true, 200, ""},
		{"passkeys reset of a user with Enforce and a lift time", "passkeys", own + "," + noTOTP + "," + lifted, true, 200, ""},
		{"passkeys reset of a user with a passkey and TOTP", "passkeys", own + "," + totp + "," + unenforce, true, 200, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r.env.Exec(t, `DELETE FROM ctrlz.user_resets WHERE user_id = $1`, user)
			r.env.Exec(t, passkey(false))
			r.env.Exec(t, fmt.Sprintf(`UPDATE ctrlz.users SET %s WHERE id = $1`, c.set), user)
			if c.passkey {
				r.env.Exec(t, passkey(true))
			}
			// A live session, refresh token, API token, recovery code and open ticket of the user: 5.3 item 4 says an accepted reset ends
			// all of them, and a refused one leaves them alone. They are made fresh for each case so a case cannot lean on the last one.
			r.seedLiveCredentials(t, tn, user)
			// The same for the owner of tenant A, who is nobody's business in this call: a reset that reached further than the one user (a revoke
			// keyed on the tenant, or on nothing) would end these too.
			r.seedLiveCredentials(t, r.env.A.Tenant, r.env.A.User)
			var hash string
			r.env.Scan(t, `SELECT md5(password_hash) FROM ctrlz.users WHERE id = $1`, []any{user}, &hash)
			audits := r.auditCount(t, "user.reset")
			res := b.post(tpath(tn, "/users/"+user.String()+":reset"), map[string]any{"kind": c.kind, "reason": "security", "note": noteBody})
			res.want(c.status, c.code)
			var after string
			r.env.Scan(t, `SELECT md5(password_hash) FROM ctrlz.users WHERE id = $1`, []any{user}, &after)
			logRows := r.count(t, `SELECT count(*) FROM ctrlz.user_resets WHERE user_id = $1`, user)
			creds := r.liveCredentials(t, user)
			if c.status == 200 {
				if r.auditCount(t, "user.reset") != audits+1 || logRows != 1 {
					t.Fatalf("an accepted reset left %d audit rows more and %d rows of the log", r.auditCount(t, "user.reset")-audits, logRows)
				}
				// Nothing that lets the user in is left; only the recovery codes, which a TOTP reset takes and the other kinds leave.
				wantCodes := 1
				if c.kind == "totp" {
					wantCodes = 0
				}
				if creds != (liveCreds{Codes: wantCodes}) {
					t.Fatalf("an accepted %s reset left live credentials of the user or took recovery codes wrongly (5.3 items 3 and 4): %+v", c.kind, creds)
				}
				// What each kind takes, read from the rows themselves (5.3 item 3): the kind takes its own factor and no other. Each of the four
				// TOTP columns is read on its own, so one that is not cleared cannot hide behind the others. The expiry is coalesced: a TOTP or
				// passkeys reset leaves password_expires_at NULL, and a NULL comparison would not scan into an int.
				var st struct{ Enabled, Secret, LastStep, Pending, Passkeys, Enforce, Lift, MustReset, Expiry int }
				r.env.Scan(t, `SELECT (totp_enabled_at IS NOT NULL)::int, (totp_secret_ct IS NOT NULL)::int, (totp_last_step IS NOT NULL)::int, (totp_pending_at IS NOT NULL)::int,
				  (SELECT count(*) FROM ctrlz.webauthn_credentials WHERE user_id = $1)::int,
				  enforce_passkey::int, (enforce_lift_at IS NOT NULL)::int, must_reset::int,
				  coalesce(password_expires_at > now() + interval '71 hours' AND password_expires_at <= now() + interval '72 hours', false)::int
				  FROM ctrlz.users WHERE id = $1`, []any{user}, &st.Enabled, &st.Secret, &st.LastStep, &st.Pending, &st.Passkeys, &st.Enforce, &st.Lift, &st.MustReset, &st.Expiry)
				hadTOTP, hadPasskey := 0, 0
				if strings.Contains(c.set, "totp_secret_ct = 'ct'") {
					hadTOTP = 1
				}
				if c.passkey {
					hadPasskey = 1
				}
				totpCols := []int{st.Enabled, st.Secret, st.LastStep, st.Pending}
				switch c.kind {
				case "totp":
					if st.Enabled != 0 || st.Secret != 0 || st.LastStep != 0 || st.Pending != 0 {
						t.Fatalf("a TOTP reset left one of the four TOTP columns: %+v", st)
					}
					if st.Passkeys != hadPasskey {
						t.Fatalf("a TOTP reset changed the passkeys: %d, had %d", st.Passkeys, hadPasskey)
					}
				case "passkeys":
					if st.Passkeys != 0 || st.Enforce != 0 || st.Lift != 0 {
						t.Fatalf("a passkeys reset left a credential, Enforce or its lift time: %+v", st)
					}
					for _, v := range totpCols {
						if v != hadTOTP {
							t.Fatalf("a passkeys reset changed the TOTP columns (had TOTP %d): %+v", hadTOTP, st)
						}
					}
				case "password":
					if st.MustReset != 1 || st.Expiry != 1 {
						t.Fatalf("a password reset must make a one-time password of 72 hours: %+v", st)
					}
					for _, v := range totpCols {
						if v != hadTOTP {
							t.Fatalf("a password reset changed the TOTP columns (had TOTP %d): %+v", hadTOTP, st)
						}
					}
					if st.Passkeys != hadPasskey {
						t.Fatalf("a password reset changed the passkeys: %d, had %d", st.Passkeys, hadPasskey)
					}
				}
				r.assertOthersKept(t)
				if c.kind == "password" {
					var out struct {
						Password string `json:"one_time_password"`
						Expires  string `json:"expires_at"`
					}
					res.json(&out)
					if out.Password == "" || out.Expires == "" || after == hash {
						t.Fatalf("a password reset answered %+v and left the hash alone", out)
					}
					// The password is in the response and nowhere else.
					if n := r.count(t, `SELECT count(*) FROM ctrlz.audit_log WHERE action = 'user.reset' AND params::text LIKE '%' || $1 || '%'`, out.Password); n != 0 {
						t.Fatal("the one-time password reached the audit log")
					}
					r.assertQuiet(t, out.Password)
				}
				return
			}
			r.assertOthersKept(t)
			if r.auditCount(t, "user.reset") != audits || logRows != 0 || after != hash {
				t.Fatalf("a refused reset (%s) wrote %d audit rows, %d log rows, and the hash moved: %v", c.code, r.auditCount(t, "user.reset")-audits, logRows, after != hash)
			}
			if creds != seeded {
				t.Fatalf("a refused reset (%s) ended some of the user's credentials: %+v", c.code, creds)
			}
		})
	}
}

// TestResetTenantScope: the user of tenant B named under tenant A is 404, for a reset and for a forced logout, and B is as it was.
func TestResetTenantScope(t *testing.T) {
	r := newRig(t)
	b, _ := r.admin(t)
	a, bb := r.env.A, r.env.B
	var hash string
	r.env.Scan(t, `SELECT md5(password_hash) FROM ctrlz.users WHERE id = $1`, []any{bb.User}, &hash)
	sessions := r.count(t, `SELECT count(*) FROM ctrlz.sessions WHERE user_id = $1 AND revoked_at IS NULL`, bb.User)
	r.env.Exec(t, `UPDATE ctrlz.users SET totp_enabled_at = now(), totp_secret_ct = 'ct' WHERE id = $1`, bb.User)

	b.post(tpath(a.Tenant, "/users/"+bb.User.String()+":reset"), map[string]any{"kind": "password", "reason": "support"}).want(404, "")
	b.post(tpath(a.Tenant, "/users/"+bb.User.String()+":logout"), map[string]any{"tokens": true, "reason": "support"}).want(404, "")
	var after string
	r.env.Scan(t, `SELECT md5(password_hash) FROM ctrlz.users WHERE id = $1`, []any{bb.User}, &after)
	if after != hash || r.count(t, `SELECT count(*) FROM ctrlz.sessions WHERE user_id = $1 AND revoked_at IS NULL`, bb.User) != sessions {
		t.Fatal("a path on tenant A moved a user of tenant B")
	}
	for _, action := range []string{"user.reset", "user.logout"} {
		if r.auditCount(t, action) != 0 {
			t.Fatalf("a refused %s wrote an audit row", action)
		}
	}
	if r.count(t, `SELECT count(*) FROM ctrlz.user_resets WHERE user_id = $1 AND at > now() - interval '1 hour'`, bb.User) != 0 {
		t.Fatal("a refused reset wrote the log")
	}
}

// TestLogoutUserFlow is 5.4: the user's sessions end, the API tokens only when asked, one audit row.
func TestLogoutUserFlow(t *testing.T) {
	r := newRig(t)
	b, _ := r.admin(t)
	u := r.newOTUser(t, b)
	if _, res := r.tenantLogin(u.Phone, u.Password, false); res.Code != 200 {
		t.Fatalf("login: %d %s", res.Code, res.Body)
	}
	if r.liveSessions(t, u) == 0 {
		t.Fatal("the user has no session to end")
	}
	r.env.Exec(t, `INSERT INTO ctrlz.api_tokens (tenant_id, user_id, name, kind, token_hash, token_prefix, allowed_ips, expires_at)
	  VALUES ($1, $2, 'ci', 'read', convert_to($3, 'UTF8'), 'czt_x', '{198.51.100.0/24}', now() + interval '30 days')`, u.Tenant, u.User, "token-"+u.User.String())
	var out struct {
		Sessions int `json:"revoked_sessions"`
		Tokens   int `json:"revoked_tokens"`
	}
	b.post(tpath(u.Tenant, "/users/"+u.User.String()+":logout"), map[string]any{"tokens": false, "reason": "security"}).want(200, "").json(&out)
	if out.Sessions == 0 || out.Tokens != 0 || r.liveSessions(t, u) != 0 {
		t.Fatalf("logout answered %+v, live sessions %d", out, r.liveSessions(t, u))
	}
	if r.count(t, `SELECT count(*) FROM ctrlz.api_tokens WHERE user_id = $1 AND revoked_at IS NULL`, u.User) != 1 {
		t.Fatal("a logout without tokens revoked the token")
	}
	b.post(tpath(u.Tenant, "/users/"+u.User.String()+":logout"), map[string]any{"tokens": true, "reason": "security"}).want(200, "").json(&out)
	if out.Tokens != 1 || r.count(t, `SELECT count(*) FROM ctrlz.api_tokens WHERE user_id = $1 AND revoked_at IS NULL`, u.User) != 0 {
		t.Fatalf("logout with tokens answered %+v", out)
	}
	if r.auditCount(t, "user.logout") != 2 {
		t.Fatalf("two logouts left %d audit rows", r.auditCount(t, "user.logout"))
	}
	b.post(tpath(u.Tenant, "/users/"+uuid.NewString()+":logout"), map[string]any{"tokens": false, "reason": "security"}).want(404, "")
	if r.auditCount(t, "user.logout") != 2 {
		t.Fatal("a logout of an unknown user wrote a row")
	}
}

// TestDeleteUndeleteFlow is 5.5 and 5.11: the number must be the account's, the account moves to deleting once, the erasure is listed, the admin
// takes it back inside the seven days and not after, a user's own deletion like an admin's, and the answers carry the server's dates.
func TestDeleteUndeleteFlow(t *testing.T) {
	r := newRig(t)
	b, _ := r.admin(t)
	u := r.newOTUser(t, b)
	del := func(phone string) *aresp {
		return b.post(tpath(u.Tenant, ":delete"), map[string]any{"phone": phone, "keep_analytics": true, "reason": "user_request", "note": noteBody})
	}
	// A different number: 422 on /phone with the field code mismatch, and nothing moved.
	r.clearMarks(t)
	res := del("09120000000")
	res.want(422, "")
	r.wantNoMark(t, "a deletion with the wrong number")
	if !strings.Contains(string(res.Body), "mismatch") || !strings.Contains(string(res.Body), "phone") {
		t.Fatalf("the wrong number answered %s", res.Body)
	}
	if r.statusOf(t, u.Tenant) != "active" || r.auditCount(t, "tenant.delete") != 0 {
		t.Fatal("a refused deletion moved the tenant or wrote an audit row")
	}
	var er struct {
		ID          string `json:"id"`
		TenantID    string `json:"tenant_id"`
		RequestedBy string `json:"requested_by"`
	}
	del(u.Phone).want(202, "").json(&er)
	// The deletion and the undo mark inside their SQL functions, not in the handler.
	r.wantMark(t, u.Tenant, "the deletion")
	if er.TenantID != u.Tenant.String() || er.RequestedBy != "admin" || r.statusOf(t, u.Tenant) != "deleting" {
		t.Fatalf("delete answered %+v, status %s", er, r.statusOf(t, u.Tenant))
	}
	if r.auditCount(t, "tenant.delete") != 1 || r.eventCount(t, u.Tenant, "tenant.delete") != 1 {
		t.Fatal("a deletion leaves one audit row and one event row")
	}
	// The number typed is never stored.
	if n := r.count(t, `SELECT count(*) FROM ctrlz.audit_log WHERE action = 'tenant.delete' AND params::text LIKE '%' || $1 || '%'`, u.Phone[1:]); n != 0 {
		t.Fatal("the number reached the audit log")
	}
	r.clearMarks(t)
	del(u.Phone).want(409, "tenant_state")
	r.wantNoMark(t, "a second deletion")
	if r.auditCount(t, "tenant.delete") != 1 {
		t.Fatal("a second deletion wrote an audit row")
	}
	// The erasure page lists it, open.
	var page struct {
		Items []struct {
			TenantID string `json:"tenant_id"`
		} `json:"items"`
	}
	b.get("/erasures?state=open").want(200, "").json(&page)
	found := false
	for _, it := range page.Items {
		found = found || it.TenantID == u.Tenant.String()
	}
	if !found {
		t.Fatalf("the open erasures do not hold the account: %+v", page)
	}
	b.get("/erasures?state=done").want(200, "").json(&page)
	for _, it := range page.Items {
		if it.TenantID == u.Tenant.String() {
			t.Fatal("an open erasure is listed as done")
		}
	}
	refused(t, b.get("/erasures?state=other"))

	// The page of the account gives both dates, seven days ahead on the database clock (catches: undo_until left at a day, or absent).
	var dates struct {
		DeleteUndoUntil time.Time `json:"delete_undo_until"`
		Erasure         struct {
			RequestedAt time.Time  `json:"requested_at"`
			UndoUntil   *time.Time `json:"undo_until"`
		} `json:"erasure"`
	}
	b.get(tpath(u.Tenant, "")).want(200, "").json(&dates)
	const week = 168 * time.Hour
	if d := dates.DeleteUndoUntil.Sub(dates.Erasure.RequestedAt); d < week || d > week+time.Hour {
		t.Fatalf("delete_undo_until is %v after the request, want seven days and the little the test took", d)
	}
	if dates.Erasure.UndoUntil == nil || dates.Erasure.UndoUntil.Sub(dates.Erasure.RequestedAt).Round(time.Second) != week {
		t.Fatalf("undo_until = %v for a deletion asked at %v, want seven days later", dates.Erasure.UndoUntil, dates.Erasure.RequestedAt)
	}

	// Past its seven days the admin cannot take it back: 409 and the account stays deleting.
	r.env.Exec(t, `UPDATE ctrlz.tenants SET deleted_at = now() - interval '169 hours' WHERE id = $1`, u.Tenant)
	b.post(tpath(u.Tenant, ":undelete"), act()).want(409, "tenant_state")
	r.wantNoMark(t, "a late undelete")
	if r.statusOf(t, u.Tenant) != "deleting" || r.auditCount(t, "tenant.undelete") != 0 {
		t.Fatal("a late undelete moved the tenant or wrote an audit row")
	}
	// On the sixth day it is still taken back (catches: a day left in the function or in the status trigger).
	r.env.Exec(t, `UPDATE ctrlz.tenants SET deleted_at = now() - interval '144 hours' WHERE id = $1`, u.Tenant)
	var view struct {
		Status string `json:"status"`
	}
	b.post(tpath(u.Tenant, ":undelete"), act()).want(200, "").json(&view)
	r.wantMark(t, u.Tenant, "the undelete")
	if view.Status != "active" || r.statusOf(t, u.Tenant) != "active" || r.auditCount(t, "tenant.undelete") != 1 || r.eventCount(t, u.Tenant, "tenant.undelete") != 1 {
		t.Fatalf("undelete answered %+v", view)
	}
	b.post(tpath(u.Tenant, ":undelete"), act()).want(409, "tenant_state")

	// A user's own deletion is taken back the same way, for a deletion made by mistake (catches: requested_by = 'admin' put back).
	r.env.Exec(t, `UPDATE ctrlz.tenants SET status = 'deleting', deleted_at = now() WHERE id = $1`, u.Tenant)
	r.env.Exec(t, `INSERT INTO ctrlz.account_erasures (tenant_id, requested_by, keep_analytics) VALUES ($1, 'user', true)`, u.Tenant)
	b.post(tpath(u.Tenant, ":undelete"), act()).want(200, "")
	if r.statusOf(t, u.Tenant) != "active" || r.auditCount(t, "tenant.undelete") != 2 {
		t.Fatal("a user's own deletion was not taken back")
	}
}

// TestDeleteAndResetBounds is the bound of 5.3 step 2 and 5.5: 50 resets and 20 deletions a day, counted in the database. The count of the day
// is set one short of the bound, so the test spends the last one and meets the refusal; two callers at once for the last one get exactly one.
func TestDeleteAndResetBounds(t *testing.T) {
	r := newRig(t)
	b, seed := r.admin(t)
	day := `(now() AT TIME ZONE 'UTC')::date`
	set := func(kind string, n int) {
		r.env.Exec(t, fmt.Sprintf(`INSERT INTO ctrlz.admin_action_days (day, kind, n) VALUES (%s, $1, $2) ON CONFLICT (day, kind) DO UPDATE SET n = $2`, day), kind, n)
	}

	// Resets: the 50th goes through, the 51st is reset_daily_limit and moves nothing.
	tn, user := r.env.B.Tenant, r.env.B.User
	r.env.Exec(t, `UPDATE ctrlz.users SET must_reset = false, password_expires_at = NULL, totp_enabled_at = now(), totp_secret_ct = 'ct' WHERE id = $1`, user)
	r.env.Exec(t, `DELETE FROM ctrlz.user_resets WHERE user_id = $1`, user)
	set("reset", 49)
	body := map[string]any{"kind": "password", "reason": "security"}
	b.post(tpath(tn, "/users/"+user.String()+":reset"), body).want(200, "")
	r.env.Exec(t, `UPDATE ctrlz.users SET must_reset = false, password_expires_at = NULL WHERE id = $1`, user)
	var hash string
	r.env.Scan(t, `SELECT md5(password_hash) FROM ctrlz.users WHERE id = $1`, []any{user}, &hash)
	audits := r.auditCount(t, "user.reset")
	b.post(tpath(tn, "/users/"+user.String()+":reset"), body).want(409, "reset_daily_limit")
	var after string
	r.env.Scan(t, `SELECT md5(password_hash) FROM ctrlz.users WHERE id = $1`, []any{user}, &after)
	if after != hash || r.auditCount(t, "user.reset") != audits {
		t.Fatal("the reset past the bound moved the hash or wrote an audit row")
	}

	// Deletions: two accounts race for the last place of the day; one wins, one is delete_daily_limit and its account is untouched.
	u1, u2 := r.newOTUser(t, b), r.newOTUser(t, b)
	set("delete", 19)
	// Two sessions, because a browser keeps one cookie jar and the two calls run at once.
	b2 := r.browser()
	r.freeStep(t)
	b2.mustLogin(seed)
	var wg sync.WaitGroup
	codes := make([]int, 2)
	for i, u := range []otUser{u1, u2} {
		caller := []*browser{b, b2}[i]
		wg.Add(1)
		go func() {
			defer wg.Done()
			codes[i] = caller.post(tpath(u.Tenant, ":delete"), map[string]any{"phone": u.Phone, "keep_analytics": true, "reason": "test"}).Code
		}()
	}
	wg.Wait()
	if !(codes[0] == 202 && codes[1] == 409 || codes[0] == 409 && codes[1] == 202) {
		t.Fatalf("two deletions for the last place answered %v", codes)
	}
	deleting := 0
	for _, u := range []otUser{u1, u2} {
		if r.statusOf(t, u.Tenant) == "deleting" {
			deleting++
		}
	}
	if deleting != 1 || r.auditCount(t, "tenant.delete") != 1 {
		t.Fatalf("%d accounts are deleting and %d audit rows were written", deleting, r.auditCount(t, "tenant.delete"))
	}
}

// TestUnlockProfileFlow is 5.7 and its two-tenant case: the profile of B under A's path is 404 and stays locked.
func TestUnlockProfileFlow(t *testing.T) {
	r := newRig(t)
	b, _ := r.admin(t)
	a, bb := r.env.A, r.env.B
	lock := func(id uuid.UUID, tn, user uuid.UUID) {
		r.env.Exec(t, `UPDATE ctrlz.profiles SET lock_state = 'locked', lock_password_hash = 'argon2id$seed', lock_message = 'm', locked_by = $3, locked_at = now() WHERE tenant_id = $1 AND id = $2`, tn, id, user)
	}
	locked := func(id uuid.UUID) bool {
		var s string
		r.env.Scan(t, `SELECT lock_state FROM ctrlz.profiles WHERE id = $1`, []any{id}, &s)
		return s == "locked"
	}
	lock(bb.Profile, bb.Tenant, bb.User)
	b.post(tpath(a.Tenant, "/profiles/"+bb.Profile.String()+":unlock"), act()).want(404, "")
	if !locked(bb.Profile) || r.auditCount(t, "profile.unlock_admin") != 0 {
		t.Fatal("an unlock under the wrong tenant changed something")
	}
	// 5.7: a lock has no effect on a node, so the unlock moves no version and writes no outbox row (P2 7.3). The marks and the version
	// are read before and after the 204; a statement that also bumped the version or marked the profile would change one of them.
	versionOf := func(id uuid.UUID) int64 {
		var v int64
		r.env.Scan(t, `SELECT version FROM ctrlz.profiles WHERE id = $1`, []any{id}, &v)
		return v
	}
	verBefore, verOtherBefore := versionOf(bb.Profile), versionOf(a.Profile)
	outboxB := r.count(t, `SELECT count(*) FROM ctrlz.policy_outbox WHERE tenant_id = $1`, bb.Tenant)
	outboxAll := r.count(t, `SELECT count(*) FROM ctrlz.policy_outbox`)
	b.post(tpath(bb.Tenant, "/profiles/"+bb.Profile.String()+":unlock"), act()).want(204, "")
	if v := versionOf(bb.Profile); v != verBefore {
		t.Fatalf("the unlock moved the profile version from %d to %d", verBefore, v)
	}
	if versionOf(a.Profile) != verOtherBefore {
		t.Fatal("the unlock moved the version of the other tenant's profile")
	}
	if n := r.count(t, `SELECT count(*) FROM ctrlz.policy_outbox WHERE tenant_id = $1`, bb.Tenant); n != outboxB {
		t.Fatalf("the unlock wrote %d outbox rows for the tenant (a lock has no effect on a node)", n-outboxB)
	}
	if n := r.count(t, `SELECT count(*) FROM ctrlz.policy_outbox`); n != outboxAll {
		t.Fatalf("the unlock wrote %d outbox rows in all", n-outboxAll)
	}
	if locked(bb.Profile) {
		t.Fatal("the profile is still locked")
	}
	var left int
	r.env.Scan(t, `SELECT count(*) FILTER (WHERE lock_password_hash IS NOT NULL OR lock_message IS NOT NULL OR locked_by IS NOT NULL OR locked_at IS NOT NULL) FROM ctrlz.profiles WHERE id = $1`, []any{bb.Profile}, &left)
	if left != 0 {
		t.Fatal("the unlock left a lock column")
	}
	if r.auditCount(t, "profile.unlock_admin") != 1 || r.eventCount(t, bb.Tenant, "profile.unlock_admin") != 1 {
		t.Fatal("an unlock leaves one audit row and one event row")
	}
	if r.count(t, `SELECT count(*) FROM ctrlz.notifications WHERE tenant_id = $1 AND kind = 'profile_unlocked_by_admin'`, bb.Tenant) != 1 {
		t.Fatal("the tenant was not told")
	}
	if r.count(t, `SELECT count(*) FROM ctrlz.notifications WHERE tenant_id = $1 AND kind = 'profile_unlocked_by_admin'`, a.Tenant) != 0 {
		t.Fatal("the other tenant was told")
	}
	// An unlocked profile is 409 conflict; no version moved and no outbox row for it.
	b.post(tpath(bb.Tenant, "/profiles/"+bb.Profile.String()+":unlock"), act()).want(409, "conflict")
	if r.auditCount(t, "profile.unlock_admin") != 1 {
		t.Fatal("a refused unlock wrote an audit row")
	}
	b.post(tpath(bb.Tenant, "/profiles/"+uuid.NewString()+":unlock"), act()).want(404, "")
}

// TestGetTenantIsOneTenantsFacts: the page of one account holds that account and nothing of another, and no secret.
func TestGetTenantIsOneTenantsFacts(t *testing.T) {
	r := newRig(t)
	b, _ := r.admin(t)
	a, bb := r.env.A, r.env.B
	res := b.get(tpath(bb.Tenant, ""))
	res.want(200, "")
	body := string(res.Body)
	var v struct {
		PhoneE164 string           `json:"phone_e164"`
		Status    string           `json:"status"`
		Limits    []map[string]any `json:"limits"`
		Endpoints []struct {
			ID string `json:"id"`
		} `json:"endpoints"`
		Claims []struct {
			TenantID string `json:"tenant_id"`
		} `json:"claims"`
	}
	res.json(&v)
	if v.PhoneE164 != bb.Phone || v.Status != "active" || len(v.Limits) != 12 || len(v.Endpoints) != 1 || v.Endpoints[0].ID != bb.Endpoint.String() {
		t.Fatalf("the page of tenant B is %+v", v)
	}
	for _, other := range []string{a.Phone, a.Tenant.String(), a.User.String(), a.Endpoint.String(), a.Profile.String()} {
		if strings.Contains(body, other) {
			t.Fatalf("the page of tenant B holds %q of tenant A", other)
		}
	}
	for _, secret := range []string{"password_hash", "totp_secret", "token_hash", "argon2id"} {
		if strings.Contains(body, secret) {
			t.Fatalf("the page of an account holds %q", secret)
		}
	}
	b.get(tpath(uuid.New(), "")).want(404, "")
}

// TestUsersListFilters is 5.1: the filters, the order and the counts of the list.
func TestUsersListFilters(t *testing.T) {
	r := newRig(t)
	b, _ := r.admin(t)
	u := r.newOTUser(t, b)
	r.env.Exec(t, `UPDATE ctrlz.tenants SET status = 'suspended', admin_hold = true WHERE id = $1`, u.Tenant)
	type row struct {
		TenantID      string `json:"tenant_id"`
		AdminHold     bool   `json:"admin_hold"`
		PlanName      string `json:"plan_name"`
		ProfileCount  int    `json:"profile_count"`
		EndpointCount int    `json:"endpoint_count"`
		TenantStatus  string `json:"tenant_status"`
	}
	list := func(q string) []row {
		var page struct {
			Items []row `json:"items"`
		}
		b.get("/users"+q).want(200, "").json(&page)
		return page.Items
	}
	rows := list("?status=suspended")
	if len(rows) != 1 || rows[0].TenantID != u.Tenant.String() || !rows[0].AdminHold || rows[0].PlanName == "" {
		t.Fatalf("the suspended filter gave %+v", rows)
	}
	if rows = list("?held=true"); len(rows) != 1 || rows[0].TenantID != u.Tenant.String() {
		t.Fatalf("the held filter gave %+v", rows)
	}
	if rows = list("?q=" + u.User.String()); len(rows) != 1 || rows[0].TenantID != u.Tenant.String() {
		t.Fatalf("the id search gave %+v", rows)
	}
	if rows = list("?q=" + u.Tenant.String()); len(rows) != 1 {
		t.Fatalf("the tenant id search gave %+v", rows)
	}
	// The seeded tenant B has one Endpoint and two profiles.
	for _, x := range list("?q=" + r.env.B.User.String()) {
		if x.EndpointCount != 1 || x.ProfileCount != 2 {
			t.Fatalf("the counts of tenant B are %+v", x)
		}
	}
	// A plan filter: a plan nobody is on is an empty page.
	if rows = list("?plan_id=" + uuid.NewString()); len(rows) != 0 {
		t.Fatalf("an unknown plan gave %+v", rows)
	}
	// The order: oldest first and newest first are each other's reverse; a page of one has a cursor that continues it.
	newest, oldest := list("?sort=created_desc"), list("?sort=created_asc")
	if len(newest) < 3 || len(newest) != len(oldest) || newest[0].TenantID != oldest[len(oldest)-1].TenantID {
		t.Fatalf("the two orders disagree: %d and %d rows", len(newest), len(oldest))
	}
	var page struct {
		Items []row  `json:"items"`
		Next  string `json:"next_cursor"`
	}
	b.get("/users?sort=last_login_desc&limit=1").want(200, "").json(&page)
	if len(page.Items) != 1 || page.Next == "" {
		t.Fatalf("a page of one: %+v", page)
	}
	first := page.Items[0].TenantID
	b.get("/users?sort=last_login_desc&limit=1&cursor="+page.Next).want(200, "").json(&page)
	if len(page.Items) != 1 || page.Items[0].TenantID == first {
		t.Fatalf("the cursor did not continue the list: %+v", page)
	}
	refused(t, b.get("/users?status=gone"))
}

// TestCreateUserWithPlan is 5.6: plan_id puts the new account on that plan; an unknown plan is refused and nothing is made.
func TestCreateUserWithPlan(t *testing.T) {
	r := newRig(t)
	b, _ := r.admin(t)
	var plan uuid.UUID
	// A second plan with the default plan's limits. The seed holds the default only, so there is nothing to look up first: a lookup that finds
	// no row fails the scan, and an insert that follows it never runs.
	r.env.Scan(t, `INSERT INTO ctrlz.plans (name, max_profiles, max_endpoints, max_clients_per_endpoint, max_authorized_ips, max_api_tokens, max_rules_per_request,
	  max_rules_per_profile, max_wildcards_per_profile, max_realtime_sessions, max_publishes_per_hour, max_ip_claims)
	  SELECT 'b2-test-plan', max_profiles, max_endpoints, max_clients_per_endpoint, max_authorized_ips, max_api_tokens, max_rules_per_request,
	  max_rules_per_profile, max_wildcards_per_profile, max_realtime_sessions, max_publishes_per_hour, max_ip_claims FROM ctrlz.plans WHERE is_default RETURNING id`, nil, &plan)
	before := r.count(t, `SELECT count(*) FROM ctrlz.tenants`)
	b.post("/users", map[string]any{"phone": nextPhone(), "plan_id": uuid.NewString()}).want(404, "not_found")
	if r.count(t, `SELECT count(*) FROM ctrlz.tenants`) != before {
		t.Fatal("a user with an unknown plan was made")
	}
	var out struct {
		Tenant uuid.UUID `json:"tenant_id"`
	}
	b.post("/users", map[string]any{"phone": nextPhone(), "plan_id": plan.String()}).want(201, "").json(&out)
	var got uuid.UUID
	r.env.Scan(t, `SELECT plan_id FROM ctrlz.tenants WHERE id = $1`, []any{out.Tenant}, &got)
	if got != plan {
		t.Fatalf("the new account is on plan %s, not %s", got, plan)
	}
	// P7B2F: the plan is written by the function that makes the account, and the audit row of the same transaction names it, so the account
	// and its plan cannot part (P7B2-r1-4, r1-8). The row of an account on the default plan names the default plan.
	audited := func(tenant uuid.UUID) string {
		var p string
		r.env.Scan(t, `SELECT params ->> 'plan_id' FROM ctrlz.audit_log WHERE action = 'user.create' AND target = $1`, []any{"tenant:" + tenant.String()}, &p)
		return p
	}
	if p := audited(out.Tenant); p != plan.String() {
		t.Fatalf("the audit row of the account on a named plan holds plan %q, want %s", p, plan)
	}
	var def uuid.UUID
	r.env.Scan(t, `SELECT id FROM ctrlz.plans WHERE is_default`, nil, &def)
	var onDefault struct {
		Tenant uuid.UUID `json:"tenant_id"`
	}
	b.post("/users", map[string]any{"phone": nextPhone()}).want(201, "").json(&onDefault)
	if p := audited(onDefault.Tenant); p != def.String() {
		t.Fatalf("the audit row of an account with no plan named holds plan %q, want the default %s", p, def)
	}
	// A taken phone on a plan that exists is a conflict, not a missing plan, and nothing is made: no tenant, no audit row.
	taken := nextPhone()
	b.post("/users", map[string]any{"phone": taken}).want(201, "")
	tenants, rows := r.count(t, `SELECT count(*) FROM ctrlz.tenants`), r.count(t, `SELECT count(*) FROM ctrlz.audit_log WHERE action = 'user.create'`)
	b.post("/users", map[string]any{"phone": taken, "plan_id": plan.String()}).want(409, "phone_unavailable")
	if r.count(t, `SELECT count(*) FROM ctrlz.tenants`) != tenants || r.count(t, `SELECT count(*) FROM ctrlz.audit_log WHERE action = 'user.create'`) != rows {
		t.Fatal("a refused creation left a tenant or an audit row")
	}
	// Every account made has its audit row, the plan write included: none stands without one.
	if n := r.count(t, `SELECT count(*) FROM ctrlz.tenants t WHERE t.plan_id = $1 AND NOT EXISTS (SELECT 1 FROM ctrlz.audit_log a WHERE a.action = 'user.create' AND a.target = 'tenant:' || t.id)`, plan); n != 0 {
		t.Fatalf("%d accounts on the named plan have no user.create row", n)
	}
}

// TestInviteRenewAndStates is 5.6: the state filter, the link to the account of a used invite, and the renewal in one transaction.
func TestInviteRenewAndStates(t *testing.T) {
	r := newRig(t)
	b, _ := r.admin(t)
	mk := func(phone string) string {
		var inv struct {
			ID string `json:"id"`
		}
		b.post("/invites", map[string]any{"phone": phone}).want(201, "").json(&inv)
		return inv.ID
	}
	stateOf := func(id string) string {
		var s string
		for _, st := range []string{"pending", "used", "revoked", "expired"} {
			var page struct {
				Items []struct {
					ID string `json:"id"`
				} `json:"items"`
			}
			b.get("/invites?limit=100&state="+st).want(200, "").json(&page)
			for _, it := range page.Items {
				if it.ID == id {
					s = st
				}
			}
		}
		return s
	}
	old := mk("09125559911")
	var renewed struct {
		ID   string `json:"id"`
		Link string `json:"link"`
	}
	b.post("/invites/"+old+":renew", nil).want(201, "").json(&renewed)
	if renewed.ID == "" || renewed.ID == old || !strings.Contains(renewed.Link, "/invite#") {
		t.Fatalf("renew answered %+v", renewed)
	}
	if stateOf(old) != "revoked" || stateOf(renewed.ID) != "pending" {
		t.Fatalf("after the renewal the old invite is %q and the new one %q", stateOf(old), stateOf(renewed.ID))
	}
	if r.auditCount(t, "invite.renew") != 1 {
		t.Fatalf("a renewal leaves one audit row, not %d", r.auditCount(t, "invite.renew"))
	}
	if n := r.count(t, `SELECT count(*) FROM ctrlz.audit_log WHERE action = 'invite.renew' AND params::text LIKE '%' || $1 || '%'`, "invite#"); n != 0 {
		t.Fatal("the link reached the audit log")
	}
	r.assertQuiet(t, strings.TrimPrefix(renewed.Link[strings.Index(renewed.Link, "#"):], "#"))
	// An invite that was revoked is not renewed again; an unknown one is 404.
	b.post("/invites/"+old+":renew", nil).want(409, "conflict")
	b.post("/invites/"+uuid.NewString()+":renew", nil).want(404, "")
	// An expired one is renewed.
	exp := mk("09125559912")
	r.env.Exec(t, `UPDATE ctrlz.invites SET expires_at = now() - interval '1 hour' WHERE id = $1`, exp)
	if stateOf(exp) != "expired" {
		t.Fatalf("the invite is %q, want expired", stateOf(exp))
	}
	b.post("/invites/"+exp+":renew", nil).want(201, "")
	// When the number has an account by now, the renewal is refused and the old invite stands (one transaction).
	taken := mk("09125559913")
	e164 := "+989125559913"
	tn := uuid.New()
	r.env.Exec(t, `INSERT INTO ctrlz.tenants (id, plan_id) SELECT $1, p.id FROM ctrlz.plans p WHERE p.is_default`, tn)
	r.env.Exec(t, `INSERT INTO ctrlz.users (tenant_id, phone_e164, password_hash) VALUES ($1, $2, 'argon2id$seed')`, tn, e164)
	b.post("/invites/"+taken+":renew", nil).want(409, "phone_unavailable")
	if stateOf(taken) != "pending" {
		t.Fatalf("a refused renewal left the invite %q, want pending", stateOf(taken))
	}
	// A used invite shows the account it made.
	used := mk("09125559914")
	r.env.Exec(t, `UPDATE ctrlz.invites SET used_at = now(), accepted_tenant_id = $2 WHERE id = $1`, used, tn)
	var page struct {
		Items []struct {
			ID               string `json:"id"`
			AcceptedTenantID string `json:"accepted_tenant_id"`
		} `json:"items"`
	}
	b.get("/invites?state=used").want(200, "").json(&page)
	ok := false
	for _, it := range page.Items {
		ok = ok || it.ID == used && it.AcceptedTenantID == tn.String()
	}
	if !ok {
		t.Fatalf("the used invite does not show its account: %+v", page)
	}
	b.post("/invites/"+used+":renew", nil).want(409, "conflict")
	refused(t, b.get("/invites?state=weird"))
}

// TestUserListByLoginKeepsItsPlaceWhenTheCursorRowChanges is 5.1's last_login_desc order: the cursor carries the key of the last row, so the
// row it names changing its last sign-in (or being purged) between two requests neither ends the list nor repeats a row.
func TestUserListByLoginKeepsItsPlaceWhenTheCursorRowChanges(t *testing.T) {
	r := newRig(t)
	b, _ := r.admin(t)
	u := r.newOTUser(t, b)
	r.env.Exec(t, `UPDATE ctrlz.users SET last_login_at = now() - interval '3 days' WHERE id = $1`, r.env.A.User)
	r.env.Exec(t, `UPDATE ctrlz.users SET last_login_at = now() - interval '2 days' WHERE id = $1`, r.env.B.User)
	r.env.Exec(t, `UPDATE ctrlz.users SET last_login_at = now() - interval '1 day' WHERE id = $1`, u.User)
	var page struct {
		Items []struct {
			UserID string `json:"user_id"`
		} `json:"items"`
		Next string `json:"next_cursor"`
	}
	b.get("/users?sort=last_login_desc&limit=1").want(200, "").json(&page)
	if len(page.Items) != 1 || page.Items[0].UserID != u.User.String() || page.Next == "" {
		t.Fatalf("the first page is %+v, want the user who signed in last", page)
	}
	// The row of the cursor loses its sign-in time before the next request: a cursor that looked the row up again would now sort it last.
	r.env.Exec(t, `UPDATE ctrlz.users SET last_login_at = NULL WHERE id = $1`, u.User)
	b.get("/users?sort=last_login_desc&limit=1&cursor="+page.Next).want(200, "").json(&page)
	if len(page.Items) != 1 || page.Items[0].UserID != r.env.B.User.String() {
		t.Fatalf("the second page is %+v, want tenant B's user", page)
	}
	b.get("/users?sort=last_login_desc&cursor="+encodeKey("not-a-uuid", "-")).want(400, "bad_request")
}
