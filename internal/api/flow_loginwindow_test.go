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
