package api

import (
	"testing"
	"time"
)

// p1-auth 12.5, D167 item 16: an installation with no SMS gateway is a supported state, not a fault. This walks the flows of an
// account through the panel's API in that state: what needs no message works as with a gateway, and what needs one is refused
// before anything is written or counted, with the same answer whoever the number belongs to. The admin's side of the same
// state is internal/adminapi (flow_no_gateway_test.go). Needs Postgres; GitHub Actions runs it (D69).

// TestEveryFlowOfAnAccountWorksWithNoSMSGateway. Catches: a flow that waits for a message that will never go, a route that
// spends a send cap or keeps a challenge for one, an answer that tells a known number from an unknown one, and one tenant's
// flow leaving a mark on the other.
func TestEveryFlowOfAnAccountWorksWithNoSMSGateway(t *testing.T) {
	f := newFrig(t, frigOpts{mode: "open"})
	A, B := f.env.A, f.env.B
	f.env.ResetSMS(t) // no gateway at all, before any request reads the configuration
	f.env.Exec(t, `DELETE FROM ctrlz.sms_outbox`)
	f.dropSeedCodes(A.Tenant, A.User)
	f.env.Exec(t, `UPDATE ctrlz.users SET phone_verified_at = now() WHERE id IN ($1, $2)`, A.User, B.User)
	invite := f.plantInvite("+989125558801", time.Hour, false)

	// The public configuration says so: it is what the pages hide their controls by.
	var cfg struct {
		SMSAvailable bool `json:"sms_available"`
	}
	cfg.SMSAvailable = true
	f.client().get("/auth/config").want(200, "").json(&cfg)
	if cfg.SMSAvailable {
		t.Fatal("sms_available is true with no gateway")
	}

	// Signed out: sign-in by code, Forgot Password, sign-up and an invite. A known and an unknown number are answered alike.
	for _, c := range []struct {
		flow string
		body map[string]any
	}{
		{"sign-in by code", map[string]any{"purpose": "login", "phone": A.Phone}},
		{"sign-in by code, unknown number", map[string]any{"purpose": "login", "phone": "09125558802"}},
		{"Forgot Password", map[string]any{"purpose": "reset", "phone": A.Phone}},
		{"Forgot Password, unknown number", map[string]any{"purpose": "reset", "phone": "09125558803"}},
		{"sign-up", map[string]any{"purpose": "signup", "phone": "09125558804"}},
		{"invite", map[string]any{"purpose": "invite", "phone": "09125558801", "invite_token": invite}},
	} {
		r := f.client().post("/auth/otp/request", c.body)
		if r.Code != 503 || r.code() != "sms_unavailable" {
			t.Fatalf("%s: %d %q, want 503 sms_unavailable", c.flow, r.Code, r.code())
		}
	}

	// Signed in with a password, which needs no message.
	a, b := f.client(), f.client()
	a.mustLogin(A.Phone, pwA)
	b.mustLogin(B.Phone, pwB)

	// The number cannot be changed by its owner: it takes a code to each number. It stays as it was.
	a.reauthPassword(pwA).want(204, "")
	a.post("/account/phone/change", map[string]any{"new_phone": "09125558805"}).want(503, "sms_unavailable")

	// The password changes, proved by the password, and is told in the panel.
	const newPW = "Cobalt-meadow-Falcon-4417"
	a.post("/account/password", map[string]any{"new_password": newPW}).want(204, "")

	// An authenticator can be set up and taken off: it is what lets an administrator reset a password here.
	f.ck.add(time.Minute)
	f.clearThrottle()
	seed, _ := a.enrolTOTP(A.Tenant, newPW)
	a.disableTOTP(A.Tenant, newPW, seed)
	if got := f.noticeKinds(A.Tenant); got != "password_changed,totp_disabled,totp_enabled" {
		t.Fatalf("A's notices %q", got)
	}

	// An account that has only its number to confirm with is told there is no code to send, not left waiting for one.
	f.env.Exec(t, `UPDATE ctrlz.users SET password_hash = NULL WHERE tenant_id = $1 AND id = $2`, B.Tenant, B.User)
	// Taking the password moved the credential generation and so ended the session above: this is a session of the account as it is.
	only := f.makeSession(B.Tenant, B.User)
	only.post("/auth/reauth/otp/request", nil).want(503, "sms_unavailable")
	only.get("/me").want(200, "")

	// Nothing was queued, no challenge was kept and no send cap was spent by any of it.
	for _, table := range []string{"sms_outbox", "otp_challenges", "sms_counters"} {
		if n := f.count(`SELECT count(*) FROM ctrlz.` + table); n != 0 {
			t.Fatalf("%d rows in %s with no gateway", n, table)
		}
	}
	// Neither number moved, and B holds none of what A did.
	if n := f.count(`SELECT count(*) FROM ctrlz.users WHERE (id = $1 AND phone_e164 = $2) OR (id = $3 AND phone_e164 = $4)`, A.User, A.Phone, B.User, B.Phone); n != 2 {
		t.Fatalf("%d of the two accounts kept their number", n)
	}
	if got := f.noticeKinds(B.Tenant); got != "" {
		t.Fatalf("B holds the notices %q for what A did", got)
	}
	// The invite is still good: it was refused for the message, and was not used up by the refusal.
	f.client().post("/auth/invites/lookup", map[string]any{"token": invite}).want(200, "")
}
