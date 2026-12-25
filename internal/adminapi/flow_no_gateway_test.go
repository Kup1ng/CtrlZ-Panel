package adminapi

import (
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/authtest"
)

// The console on an installation that sends no text messages (D167 item 16, p1-auth 12.5). They need Postgres and run on GitHub
// Actions (D69). The panel side of the same state is internal/api TestEveryFlowOfAnAccountWorksWithNoSMSGateway.

// TestAdminMeSaysWhetherSMSCanBeSent: GET /me carries the predicate the panel's public configuration uses, so the console knows not
// to offer an invite. Catches: a field that is always true, a disabled or unusable gateway counted, the fallback alone not counted,
// and a field left out of the answer.
func TestAdminMeSaysWhetherSMSCanBeSent(t *testing.T) {
	r := newRig(t)
	b, _ := r.admin(t)
	want := func(state string, available bool) {
		t.Helper()
		var me struct {
			SMS *bool `json:"sms_available"`
		}
		b.get("/me").want(200, "").json(&me)
		if me.SMS == nil || *me.SMS != available {
			t.Fatalf("%s: sms_available = %v, want %v", state, me.SMS, available)
		}
	}
	r.env.ResetSMS(t)
	want("no gateway", false)
	r.env.AddGateway(t, nil, authtest.Gateway{Provider: "noop", Role: "primary"})
	want("a primary", true)
	// unusable_now is generated: what makes it true is the worker's judgement of the credentials the row holds, here none.
	r.env.Exec(t, `UPDATE ctrlz.sms_gateways SET unusable_ct_sum = sha256(coalesce(credentials_ct, ''::bytea))`)
	want("a primary that cannot be used", false)
	r.env.Exec(t, `UPDATE ctrlz.sms_gateways SET unusable_ct_sum = NULL, role = 'disabled'`)
	want("a disabled gateway", false)
	r.env.Exec(t, `UPDATE ctrlz.sms_gateways SET role = 'fallback'`)
	want("a fallback alone", true)
}

// TestAPasswordResetWithoutASecondFactorIsRefusedWithAndWithoutSMS: with no gateway the refusal stands (p1-auth 10.7 and 19 item 49:
// an administrator does not reset the password of a user who has no second factor), so the console's words, not the server, are what
// change. A user of another tenant is created and left alone. Catches: a refusal lifted when there is no gateway, which only the
// owner may decide, and a reset that reaches past its tenant.
func TestAPasswordResetWithoutASecondFactorIsRefusedWithAndWithoutSMS(t *testing.T) {
	r := newRig(t)
	b, _ := r.admin(t)
	u, other := r.newOTUser(t, b), r.newOTUser(t, b)
	r.ownPassword(t, u)
	r.ownPassword(t, other)
	before, untouched := r.hashOf(t, u), r.hashOf(t, other)
	reset := func() {
		t.Helper()
		b.post(tpath(u.Tenant, "/users/"+u.User.String()+":reset"), map[string]any{"kind": "password", "reason": "support"}).want(409, "use_forgot_password")
	}
	r.env.ResetSMS(t)
	reset()
	r.env.AddGateway(t, nil, authtest.Gateway{Provider: "noop", Role: "primary"})
	reset()
	if r.hashOf(t, u) != before || r.hashOf(t, other) != untouched || r.auditCount(t, "user.reset") != 0 {
		t.Fatal("a refused reset changed an account or wrote an audit row")
	}
}

// TestAUserMadeByAnAdminSignsInWithNoSMSGateway: with no gateway this is how a person is added. The admin makes the user, who signs
// in with the one-time password, chooses their own and signs in with it, and nothing was ever queued or asked by code. A second
// user of another tenant is made and left alone. Catches: a step of the way in that waits for a message, and one user's set-up
// reaching the other's account.
func TestAUserMadeByAnAdminSignsInWithNoSMSGateway(t *testing.T) {
	r := newRig(t)
	b, _ := r.admin(t)
	r.env.ResetSMS(t)
	r.env.Exec(t, `DELETE FROM ctrlz.sms_outbox`)
	u, other := r.newOTUser(t, b), r.newOTUser(t, b)
	untouched := r.hashOf(t, other)

	first, res := r.tenantLogin(u.Phone, u.Password, false)
	res.want(200, "")
	first.tenant("POST", "/account/password", map[string]any{"new_password": userPW}).want(204, "")
	_, res = r.tenantLogin(u.Phone, userPW, false)
	res.want(200, "")

	var queued int
	r.env.Scan(t, `SELECT (SELECT count(*) FROM ctrlz.sms_outbox) + (SELECT count(*) FROM ctrlz.otp_challenges)`, nil, &queued)
	if queued != 0 {
		t.Fatalf("%d messages or challenges with no gateway", queued)
	}
	if r.hashOf(t, other) != untouched {
		t.Fatal("the other tenant's user was changed")
	}
}
