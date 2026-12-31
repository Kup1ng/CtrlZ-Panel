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
	c.probeWindow(A.Phone).want(422, "validation_failed")

	d := f.client()
	d.passkeyLogin(aKey).want(200, "")
	d.probeWindow(A.Phone).want(403, "reauth_required")
}

// TestRegistrationWindowFollowsTheFactorRule pins what a registration does to the reauth window (AU1-r2-2, D89 (1)). The
// registration session opens with the proof the request carried: an SMS code alone for an account with neither factor (a reauth of
// such an account would ask the same code), and the password when the same request set one, because the account is new and the
// SIM-swap reason of D88 has no earlier owner to protect (AU2 changed this: before, a password registration opened no window).
// The default client closes the window of a 201 as well as of a 200, which is what keeps the older flow tests (written before
// D88) valid.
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
	if windowOf("+989125550013") != 1 {
		t.Fatal("a registration that set a password in the same request opens the window as a password login does (D89 (1))")
	}
}

// TestRegisterWithAPasswordOpensTheReauthWindow is D89 (1) over HTTP: a person who has just signed up with a password reaches a
// window route at once, with no password asked a second time.
func TestRegisterWithAPasswordOpensTheReauthWindow(t *testing.T) {
	f := newFrig(t, frigOpts{})
	f.setMode("open")
	c := f.client()
	c.keepLoginWindow = true
	const phone = "09125550021"
	var iss issued
	c.requestOTP(phone, "signup", nil).want(202, "").json(&iss)
	c.post("/auth/register", map[string]any{"phone": phone, "challenge_id": iss.ID, "code": f.codes.Last(), "password": "Marble-Island-Copper-6620"}).want(201, "")
	// A phone change to another number sends two codes and answers 202: the gate passed with no reauth.
	c.post("/account/phone/change", map[string]any{"new_phone": "09125550022"}).want(202, "")

	// The same registration by a client that closes the window is refused, so the answer above is the window's doing.
	d := f.client()
	const phone2 = "09125550023"
	d.requestOTP(phone2, "signup", nil).want(202, "").json(&iss)
	d.post("/auth/register", map[string]any{"phone": phone2, "challenge_id": iss.ID, "code": f.codes.Last(), "password": "Marble-Island-Copper-6620"}).want(201, "")
	d.post("/account/phone/change", map[string]any{"new_phone": "09125550024"}).want(403, "reauth_required")
}

// TestEndingANewerSessionReadsTheLoginWindow is D89 (2), which keeps what D88 did to DELETE /account/sessions/{id}: the guard reads
// the same window as the reauth class, and a login now opens it, so a session that signed in less than two hours ago can end a
// newer one with no further proof. A stolen cookie in that state can already change the phone, enrol an authenticator and read
// the account, which is worse than this, and a stricter rule (a reauth made after the session began) would need a schema change:
// created_at is the database clock and reauth_at the application's. The route is not on D88's every-time list.
func TestEndingANewerSessionReadsTheLoginWindow(t *testing.T) {
	f := newFrig(t, frigOpts{})
	A, B := f.env.A, f.env.B

	old := f.client()
	old.keepLoginWindow = true
	old.mustLogin(A.Phone, pwA)
	oldRow := current(old.sessions())

	newer := f.client()
	newer.mustLogin(A.Phone, pwA)
	newRow := current(newer.sessions())
	old.do("DELETE", "/account/sessions/"+newRow.ID, nil).want(204, "")
	newer.get("/me").want(401, "session_expired")

	// With the window aged past ProofWindow the same call needs a reauth, and a reauth opens it again.
	again := f.client()
	again.mustLogin(A.Phone, pwA)
	againRow := current(again.sessions())
	f.env.Exec(t, `UPDATE ctrlz.sessions SET reauth_at = reauth_at - interval '3 hours' WHERE id = $1`, oldRow.ID)
	old.do("DELETE", "/account/sessions/"+againRow.ID, nil).want(403, "reauth_required")
	old.reauthPassword(pwA).want(204, "")
	old.do("DELETE", "/account/sessions/"+againRow.ID, nil).want(204, "")

	// Another tenant's session is no row of this one.
	b := f.client()
	b.mustLogin(B.Phone, pwB)
	old.do("DELETE", "/account/sessions/"+current(b.sessions()).ID, nil).want(404, "")
}
