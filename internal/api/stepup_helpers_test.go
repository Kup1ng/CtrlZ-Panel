package api

import (
	"errors"
	"strings"

	"github.com/Kup1ng/CtrlZ-Panel/internal/apispec"
	"github.com/Kup1ng/CtrlZ-Panel/internal/auth/session"
	"github.com/Kup1ng/CtrlZ-Panel/internal/auth/token"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

const stepUpHeader = "X-Ctrlz-Step-Up"

// autoStepUp is the test client's stand-in for the dialog a browser opens (p1-auth 3.5a). The flow tests of the routes on D88's
// every-time list were written when a reauth window served them, and what they test is the route (its rules, its rows, its rotation),
// not the proof. So for a request that names one of those routes, from a live and unrestricted session, the client writes the token
// straight into the session's slot with the manager and sends it, exactly as the pipeline expects it. The proof itself (a factor
// asked for, throttled, spent once, bound to a request, a session and a tenant) is tested by the tests of 3.5a that set noStepUp and
// make the token the way a user does.
//
// A restricted session gets none, so the waived path of changePassword (4.4) is still walked as it is.
func (c *client) autoStepUp(method, path string) string {
	if c.noStepUp {
		return ""
	}
	p, _, _ := strings.Cut(path, "?")
	op, ok := apispec.MatchTarget(c.f.srv.stepOps, method, p)
	if !ok {
		return ""
	}
	ck := c.jar[session.CookieSession]
	if ck == nil {
		return ""
	}
	info, found, err := c.f.m.Lookup(c.f.env.Ctx, ck.Value)
	if err != nil || !found || c.f.m.Check(info, session.Gate{Auth: apispec.Session}) != nil {
		return ""
	}
	var tok string
	err = c.f.st.WithTenant(c.f.env.Ctx, info.TenantID, store.TxOpts{}, func(tx store.Tx) error {
		t, _, err := c.f.m.StepUp(tx, info.SessionID, token.HashString(ck.Value), op.Method+" "+p)
		tok = t.Reveal()
		return err
	})
	if errors.Is(err, session.ErrGone) {
		// The cookie in the jar is no longer the session's: another request of a twin client rotated it first (the race tests send two
		// requests on one cookie). A user's dialog would fail the same way, so the request goes out with no token and the server answers.
		return ""
	}
	if err != nil {
		// Errorf and not Fatalf: a request made from a goroutine (a race test) reaches here, and FailNow off the test goroutine ends the
		// goroutine without a word and leaves the test waiting for it until the package times out.
		c.f.t.Errorf("the test client could not make a step-up token: %v", err)
		return ""
	}
	return tok
}

// probeWindow asks whether the reauth window is open, through a route the every-time list does not touch: a phone change to the
// account's own number. 422 validation_failed says the gate passed (nothing is sent), 403 reauth_required says it did not. The flow
// tests that used a route of the list for this (totp/disable answering 409 inside the window) cannot any more, because such a route
// never reads the window (p1-auth 3.5a).
func (c *client) probeWindow(ownPhone string) *resp {
	return c.post("/account/phone/change", map[string]any{"new_phone": ownPhone})
}

// stepUpToken makes a token for one request the way a user does: POST /auth/reauth with the factors and `for`. The answer is the 201.
func (c *client) stepUpToken(method, path string, proof map[string]any) *resp {
	body := map[string]any{"for": map[string]any{"method": method, "path": path}}
	for k, v := range proof {
		body[k] = v
	}
	return c.post("/auth/reauth", body)
}

// mustStepUp is stepUpToken that expects the 201 and returns the token.
func (c *client) mustStepUp(method, path string, proof map[string]any) string {
	c.f.t.Helper()
	var tok struct {
		Token string `json:"token"`
	}
	c.stepUpToken(method, path, proof).want(201, "").json(&tok)
	if tok.Token == "" {
		c.f.t.Fatal("a step-up proof returned no token")
	}
	return tok.Token
}

// withToken sends a request with the step-up header the caller made.
func (c *client) withToken(method, path, tok string, body any) *resp {
	return c.do(method, path, body, map[string]string{stepUpHeader: tok})
}
