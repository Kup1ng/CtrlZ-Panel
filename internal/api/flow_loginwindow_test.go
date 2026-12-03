package api

import (
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/auth/passkey/passkeytest"
)

// TestPasswordAndCodeLoginOpensTheReauthWindow is D88 over HTTP for the main two-factor path. The window is opened by
// /auth/login/totp, not by the password step (which gives no session), so a swapped flag in that one call would lose D88
// for every account with an authenticator while every other test passed: the default client closes the window of every
// login it makes. This one keeps it.
func TestPasswordAndCodeLoginOpensTheReauthWindow(t *testing.T) {
	f := newFrig(t, frigOpts{})
	A := f.env.A
	seed := f.enableTOTP(A.Tenant, A.User)

	c := f.client()
	c.keepLoginWindow = true
	c.mustLoginTOTP(A.Phone, pwA, seed, f)
	// The gate passes and the route answers: no password and no new code was asked after the login.
	c.post("/account/totp/setup", nil).want(409, "totp_already_enabled")

	// The same login by a client that closes the window is refused, so the answer above is the window's doing.
	d := f.client()
	d.mustLoginTOTP(A.Phone, pwA, seed, f)
	d.post("/account/totp/setup", nil).want(403, "reauth_required")
}

// TestPasskeyLoginOpensTheReauthWindow is the same for /auth/passkey/login/finish: an assertion with user verification
// is every factor the account has, so a user who has just signed in with it is not asked again.
func TestPasskeyLoginOpensTheReauthWindow(t *testing.T) {
	f := newFrig(t, frigOpts{passkey: true})
	A := f.env.A
	aKey := passkeytest.New(pkOrigin, pkRP)

	owner := f.client()
	owner.mustLogin(A.Phone, pwA)
	owner.reauthPassword(pwA).want(204, "")
	owner.addPasskey(aKey).want(201, "")

	c := f.client()
	c.keepLoginWindow = true
	c.passkeyLogin(aKey).want(200, "")
	c.post("/account/totp/disable", nil).want(409, "totp_not_enabled")

	d := f.client()
	d.passkeyLogin(aKey).want(200, "")
	d.post("/account/totp/disable", nil).want(403, "reauth_required")
}

// TestRegistrationWindowFollowsTheFactorRule pins what a registration does to the reauth window (AU1-r2-2). The
// registration session is opened by an SMS code (LoginSMS), so it earns the window exactly when the new account has
// neither a password nor an authenticator: a reauth of such an account would ask the same SMS code. With a password the
// code is not what a reauth asks, so no window opens. The default client closes the window of a 201 as well as of a
// 200, which is what keeps the older flow tests (written before D88) valid.
func TestRegistrationWindowFollowsTheFactorRule(t *testing.T) {
	f := newFrig(t, frigOpts{})
	f.setMode("open")
	windowOf := func(e164 string) int {
		return f.count(`SELECT count(*) FROM ctrlz.sessions s JOIN ctrlz.users u ON u.id = s.user_id
WHERE u.phone_e164 = $1 AND s.reauth_at IS NOT NULL`, e164)
	}
	register := func(c *client, phone string, body map[string]any) {
		var iss issued
		c.requestOTP(phone, "signup", nil).want(202, "").json(&iss)
		body["phone"], body["challenge_id"], body["code"] = phone, iss.ID, f.codes.Last()
		c.post("/auth/register", body).want(201, "")
	}

	keep := f.client()
	keep.keepLoginWindow = true
	register(keep, "09125550011", map[string]any{})
	if windowOf("+989125550011") != 1 {
		t.Fatal("a registration with neither factor must open the window")
	}

	closed := f.client()
	register(closed, "09125550012", map[string]any{})
	if windowOf("+989125550012") != 0 {
		t.Fatal("the default client must close the window of a registration (status 201)")
	}

	withPassword := f.client()
	withPassword.keepLoginWindow = true
	register(withPassword, "09125550013", map[string]any{"password": "Marble-Island-Copper-6620"})
	if windowOf("+989125550013") != 0 {
		t.Fatal("a registration with a password proved less than a reauth asks and must open no window")
	}
}

// TestOlderSessionWithALoginWindowCanEndANewerOne states what D88 did to DELETE /account/sessions/{id} (AU1-r2-1).
// The guard reads the same window as the reauth class, and a login now opens it, so a session that signed in less
// than two hours ago can end a newer one with no further proof. A stolen cookie in that state can already change the
// phone, enrol an authenticator and make API tokens, which is worse than this, so the guard is no weaker than the
// class it sits beside. Whether the guard should ask for a reauth made after the session began is an owner question
// (reported with AU1); this test makes the present answer visible instead of leaving it to the helper that hides it.
func TestOlderSessionWithALoginWindowCanEndANewerOne(t *testing.T) {
	f := newFrig(t, frigOpts{})
	A := f.env.A

	old := f.client()
	old.keepLoginWindow = true
	old.mustLogin(A.Phone, pwA)
	newer := f.client()
	newer.mustLogin(A.Phone, pwA)
	newRow := current(newer.sessions())

	old.do("DELETE", "/account/sessions/"+newRow.ID, nil).want(204, "")
	newer.get("/me").want(401, "session_expired")
}
