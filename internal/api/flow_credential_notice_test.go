package api

import (
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/secret"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store/catalogtest"
)

// Flow tests of D167 item 7 (p1-auth 12.4): a change of the password and turning the authenticator on or off are security
// notices, told by one SMS for one act. They need Postgres and run on GitHub Actions (D69).

// noticeKinds is the security notices of a change of one's own credentials a tenant holds, sorted and joined, so one comparison
// says both what was written and how many times.
func (f *frig) noticeKinds(tenant uuid.UUID) string {
	f.t.Helper()
	var s string
	f.env.Scan(f.t, `SELECT coalesce(string_agg(kind, ',' ORDER BY kind), '') FROM ctrlz.notifications
		WHERE tenant_id = $1 AND kind IN ('password_changed', 'totp_enabled', 'totp_disabled', 'recovery_codes_regenerated')`, []any{tenant}, &s)
	return s
}

// smsKeys is the templates queued for a phone, sorted and joined.
func (f *frig) smsKeys(phone string) string {
	f.t.Helper()
	var s string
	f.env.Scan(f.t, `SELECT coalesce(string_agg(template_key, ',' ORDER BY template_key), '') FROM ctrlz.sms_outbox WHERE phone_e164 = $1`, []any{phone}, &s)
	return s
}

// wantToldOnce checks that the account was sent exactly one message since the outbox was last cleared: the one of its notice of
// kind, with the template tmpl.
func (f *frig) wantToldOnce(who catalogtest.SeedIDs, kind, tmpl string) {
	f.t.Helper()
	if got := f.smsKeys(who.Phone); got != tmpl {
		f.t.Fatalf("after %s: messages %q, want %q once", kind, got, tmpl)
	}
	var id string
	f.env.Scan(f.t, `SELECT id::text FROM ctrlz.sms_outbox WHERE phone_e164 = $1`, []any{who.Phone}, &id)
	if want := f.noticeID(who.Tenant, kind); id != want {
		f.t.Fatalf("the message is keyed on %s, want the %s notice %s", id, kind, want)
	}
}

// verifiedAccounts gives both seeded accounts a proved phone and no recovery code, so that a first enrolment is a first one.
func (f *frig) verifiedAccounts() {
	f.t.Helper()
	f.env.Exec(f.t, `DELETE FROM ctrlz.sms_outbox`)
	for _, s := range []catalogtest.SeedIDs{f.env.A, f.env.B} {
		f.dropSeedCodes(s.Tenant, s.User)
		f.env.Exec(f.t, `UPDATE ctrlz.users SET phone_verified_at = now() WHERE id = $1`, s.User)
	}
}

// TestAChangeOfTheAuthenticatorIsASecurityNotice: a first enrolment, a disable and a set-up again each write their notice and
// send one message, the set-up again (which also replaces the recovery codes) the more important of its two, the session that
// did it cannot clear it, and the other tenant sees and receives nothing of it. Catches: a route that writes no notice, a first
// enrolment left untold, two messages for one act, the less important one chosen, and a notice written in another tenant.
func TestAChangeOfTheAuthenticatorIsASecurityNotice(t *testing.T) {
	f := newFrig(t, frigOpts{})
	A, B := f.env.A, f.env.B
	f.verifiedAccounts()
	a, b := f.client(), f.client()
	a.mustLogin(A.Phone, pwA)
	b.mustLogin(B.Phone, pwB)
	untouched := func() {
		t.Helper()
		if k, m := f.noticeKinds(B.Tenant), f.smsKeys(B.Phone); k != "" || m != "" {
			t.Fatalf("B holds the notices %q and was sent %q for what A did", k, m)
		}
	}

	seed, _ := a.enrolTOTP(A.Tenant, pwA)
	if got := f.noticeKinds(A.Tenant); got != "totp_enabled" {
		t.Fatalf("after the first enrolment: %q", got)
	}
	f.wantToldOnce(A, "totp_enabled", "notice_credential")
	a.post("/notifications/"+f.noticeID(A.Tenant, "totp_enabled")+"/read", nil).want(409, "conflict")
	untouched()

	f.env.Exec(t, `DELETE FROM ctrlz.sms_outbox`)
	a.disableTOTP(A.Tenant, pwA, seed)
	if got := f.noticeKinds(A.Tenant); got != "totp_disabled,totp_enabled" {
		t.Fatalf("after the disable: %q", got)
	}
	f.wantToldOnce(A, "totp_disabled", "notice_credential")
	a.post("/notifications/"+f.noticeID(A.Tenant, "totp_disabled")+"/read", nil).want(409, "conflict")
	untouched()

	f.env.Exec(t, `DELETE FROM ctrlz.sms_outbox`)
	a.enrolTOTP(A.Tenant, pwA)
	if got := f.noticeKinds(A.Tenant); got != "recovery_codes_regenerated,totp_disabled,totp_enabled,totp_enabled" {
		t.Fatalf("after the set-up again: %q", got)
	}
	f.wantToldOnce(A, "recovery_codes_regenerated", "notice_recovery")
	untouched()

	// B's own change is B's alone.
	before := f.noticeKinds(A.Tenant)
	f.env.Exec(t, `DELETE FROM ctrlz.sms_outbox`)
	b.enrolTOTP(B.Tenant, pwB)
	if got := f.noticeKinds(B.Tenant); got != "totp_enabled" {
		t.Fatalf("B after its own enrolment: %q", got)
	}
	f.wantToldOnce(B, "totp_enabled", "notice_credential")
	if k, m := f.noticeKinds(A.Tenant), f.smsKeys(A.Phone); k != before || m != "" {
		t.Fatalf("A holds %q and was sent %q for what B did", k, m)
	}
}

// TestAChangeOfThePasswordIsASecurityNotice: a change is told in the panel and by SMS; choosing one's own password in place of
// one an administrator issued is the set-up that was asked for and is not told; the change after that is. Catches: a change that
// writes no notice, the one-time set-up reported as a change (or every change taken for one), and a notice in another tenant.
func TestAChangeOfThePasswordIsASecurityNotice(t *testing.T) {
	f := newFrig(t, frigOpts{})
	A, B := f.env.A, f.env.B
	f.verifiedAccounts()

	a := f.client()
	a.mustLogin(A.Phone, pwA)
	a.post("/account/password", map[string]any{"new_password": "Cobalt-meadow-Falcon-4417"}).want(204, "")
	if got := f.noticeKinds(A.Tenant); got != "password_changed" {
		t.Fatalf("after the change: %q", got)
	}
	f.wantToldOnce(A, "password_changed", "notice_credential")
	a.post("/notifications/"+f.noticeID(A.Tenant, "password_changed")+"/read", nil).want(409, "conflict")
	if k, m := f.noticeKinds(B.Tenant), f.smsKeys(B.Phone); k != "" || m != "" {
		t.Fatalf("B holds the notices %q and was sent %q for what A did", k, m)
	}

	const oneTime = "One-Time-Pass-8842x"
	h, err := f.hasher.Hash(f.env.Ctx, secret.New(oneTime))
	if err != nil {
		t.Fatal(err)
	}
	f.env.Exec(t, `UPDATE ctrlz.users SET password_hash = $3, must_reset = true, password_expires_at = now() + interval '72 hours' WHERE tenant_id = $1 AND id = $2`,
		B.Tenant, B.User, h.Reveal())
	b := f.client()
	b.mustLogin(B.Phone, oneTime)
	b.post("/account/password", map[string]any{"new_password": pwA}).want(204, "")
	if k, m := f.noticeKinds(B.Tenant), f.smsKeys(B.Phone); k != "" || m != "" {
		t.Fatalf("the set-up from a one-time password wrote %q and sent %q", k, m)
	}
	if n := f.count(`SELECT count(*) FROM ctrlz.tenant_audit_log WHERE tenant_id = $1 AND action = 'password.change'`, B.Tenant); n != 1 {
		t.Fatalf("%d password.change rows for the set-up, want 1", n)
	}

	f.ck.add(time.Minute)
	f.clearThrottle()
	b.post("/account/password", map[string]any{"new_password": "Cobalt-meadow-Falcon-4417"}).want(204, "")
	if got := f.noticeKinds(B.Tenant); got != "password_changed" {
		t.Fatalf("the change after the set-up: %q", got)
	}
	f.wantToldOnce(B, "password_changed", "notice_credential")
	if got := f.noticeKinds(A.Tenant); got != "password_changed" {
		t.Fatalf("A holds %q after what B did", got)
	}
}

// TestWithNoGatewayTheChangeStandsInThePanelAlone: an install with no SMS gateway is a supported state (D167 item 16). The
// authenticator is turned on and off, each is a notice in the panel, and nothing is queued. Catches: a route that needs a
// message to go, and a row queued for a gateway that does not exist.
func TestWithNoGatewayTheChangeStandsInThePanelAlone(t *testing.T) {
	f := newFrig(t, frigOpts{})
	A := f.env.A
	f.env.ResetSMS(t) // no gateway at all, before any request reads the configuration
	f.dropSeedCodes(A.Tenant, A.User)
	f.env.Exec(t, `UPDATE ctrlz.users SET phone_verified_at = now() WHERE id = $1`, A.User)
	a := f.client()
	a.mustLogin(A.Phone, pwA)
	seed, _ := a.enrolTOTP(A.Tenant, pwA)
	a.disableTOTP(A.Tenant, pwA, seed)
	if got := f.noticeKinds(A.Tenant); got != "totp_disabled,totp_enabled" {
		t.Fatalf("notices %q", got)
	}
	if n := len(a.notices("").SecurityItems); n != 2 {
		t.Fatalf("%d security notices stand in the panel, want 2", n)
	}
	if n := f.count(`SELECT count(*) FROM ctrlz.sms_outbox`); n != 0 {
		t.Fatalf("%d messages queued with no gateway", n)
	}
}
