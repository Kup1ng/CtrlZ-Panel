package api

import (
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/auth/passkey/passkeytest"
	"github.com/Kup1ng/CtrlZ-Panel/internal/auth/session"
	"github.com/Kup1ng/CtrlZ-Panel/internal/secret"
)

// newKeys returns the ids of the passkeys the client holds that are not in old: the ones a test has just added, whatever order the
// list is in and whatever the seed already held.
func newKeys(c *client, old map[string]bool) []string {
	var out []string
	for _, k := range c.passkeys() {
		if !old[k.ID] {
			out = append(out, k.ID)
		}
	}
	return out
}

func idSet(rows []pkRow) map[string]bool {
	m := map[string]bool{}
	for _, r := range rows {
		m[r.ID] = true
	}
	return m
}

// The tests of p1-auth 3.5a (D88, second half). Every client of these tests sets noStepUp: the proof is made the way a user makes
// it, with the factors, and nothing makes it by the back door.

// proofClient is a client of tenant A that signed in with the password and a code (so the window of D88 is open), with the
// test's own proofs only.
func proofClient(t *testing.T, f *frig, seed secret.Bytes) *client {
	t.Helper()
	c := f.client()
	c.noStepUp = true
	c.keepLoginWindow = true
	c.mustLoginTOTP(f.env.A.Phone, pwA, seed, f)
	return c
}

// withCode is the proof of a TOTP user: the password and the current code (the step is freed first, since a test makes several
// proofs inside one 30 seconds).
func withCode(f *frig, seed secret.Bytes) map[string]any {
	f.freeStep(f.env.A.Tenant)
	return map[string]any{"password": pwA, "totp_code": codeAt(seed, time.Now())}
}

func sessionStamp(f *frig, c *client) string {
	f.t.Helper()
	var at string
	f.env.Scan(f.t, `SELECT COALESCE(reauth_at::text, '') FROM ctrlz.sessions WHERE id = $1`, []any{current(c.sessions()).ID}, &at)
	return at
}

// TestEachTimeRoutesAskForAProofInsideAnOpenWindow: for the routes of D88's list a live window is no proof. Each one, with the window
// open and no header, is 403 step_up_required and changes nothing; a token made for it serves it once; the call that made the
// token wrote no window, set no cookie and left the old cookie working.
func TestEachTimeRoutesAskForAProofInsideAnOpenWindow(t *testing.T) {
	f := newFrig(t, frigOpts{passkey: true})
	A := f.env.A
	seed := f.enableTOTP(A.Tenant, A.User)
	aKey := passkeytest.New(pkOrigin, pkRP)

	// A passkey to delete, added before the client that is under test signs in (adding one ends the other sessions).
	setup := f.client()
	setup.mustLoginTOTP(A.Phone, pwA, seed, f)
	old := idSet(setup.passkeys())
	setup.addPasskey(aKey).want(201, "")
	keyID := newKeys(setup, old)[0]

	c := proofClient(t, f, seed)
	c.probeWindow(A.Phone).want(422, "validation_failed") // the login opened the window

	step := func(method, path string, body any, proof func() map[string]any, wantStatus int) {
		t.Helper()
		// A step is up to four requests of the sensitive class of the session (10 a minute, charged whatever the answer); a minute passes
		// between steps so the next one meets a full bucket. The TOTP check reads the process clock, not this one.
		f.ck.add(time.Minute)
		// Inside an open window and with no header: refused, and nothing happened.
		c.do(method, path, body).want(403, "step_up_required")
		before := sessionStamp(f, c)
		r := c.stepUpToken(method, path, proof()).want(201, "")
		if len(r.cookies()) != 0 {
			t.Fatalf("%s %s: a proof set a cookie", method, path)
		}
		var made struct {
			Token     string `json:"token"`
			ExpiresAt string `json:"expires_at"`
		}
		r.json(&made)
		if len(made.Token) != 43 || made.ExpiresAt == "" {
			t.Fatalf("%s %s: the proof answered %s", method, path, r.Body)
		}
		if sessionStamp(f, c) != before {
			t.Fatalf("%s %s: a proof moved the reauth window", method, path)
		}
		c.get("/me").want(200, "") // the old cookie still works
		c.withToken(method, path, made.Token, body).want(wantStatus, "")
		// The token is spent.
		c.withToken(method, path, made.Token, body).want(403, "step_up_required")
	}

	t.Run("recovery codes", func(t *testing.T) {
		step("POST", "/account/totp/recovery-codes", nil, func() map[string]any { return withCode(f, seed) }, 200)
	})
	t.Run("api token", func(t *testing.T) {
		step("POST", "/api-tokens", map[string]any{"name": "each time", "kind": "read"}, func() map[string]any { return withCode(f, seed) }, 201)
	})
	t.Run("delete passkey", func(t *testing.T) {
		step("DELETE", "/account/passkeys/"+keyID, nil, func() map[string]any { return withCode(f, seed) }, 204)
	})
	t.Run("turn the second factor off", func(t *testing.T) {
		step("POST", "/account/totp/disable", nil, func() map[string]any { return withCode(f, seed) }, 200)
	})
	t.Run("change the password", func(t *testing.T) {
		// The user has no authenticator now: the password is the proof.
		c.keepLoginWindow = true
		step("POST", "/account/password", map[string]any{"new_password": "Cobalt-meadow-Falcon-4417"}, func() map[string]any {
			return map[string]any{"password": pwA}
		}, 204)
	})
}

// TestAProofNeverOpensOrExtendsTheWindow: a token moves neither end of the window.
func TestAProofNeverOpensOrExtendsTheWindow(t *testing.T) {
	f := newFrig(t, frigOpts{})
	A := f.env.A
	forTokens := map[string]any{"password": pwA}

	t.Run("a session with no window", func(t *testing.T) {
		c := f.client()
		c.noStepUp = true
		c.mustLogin(A.Phone, pwA) // the default client closes the window of a login
		c.probeWindow(A.Phone).want(403, "reauth_required")
		c.mustStepUp("POST", "/api-tokens", forTokens)
		c.probeWindow(A.Phone).want(403, "reauth_required")
		if c.me().Security.ReauthUntil != "" {
			t.Fatal("a proof opened the window")
		}
	})
	t.Run("a window that is nearly over", func(t *testing.T) {
		c := f.client()
		c.noStepUp = true
		c.keepLoginWindow = true
		c.mustLogin(A.Phone, pwA)
		f.env.Exec(t, `UPDATE ctrlz.sessions SET reauth_at = reauth_at - interval '110 minutes' WHERE id = $1`, current(c.sessions()).ID)
		until := c.me().Security.ReauthUntil
		if until == "" {
			t.Fatal("the window should still be open")
		}
		c.mustStepUp("POST", "/api-tokens", forTokens)
		if got := c.me().Security.ReauthUntil; got != until {
			t.Fatalf("a proof moved the end of the window: %s to %s", until, got)
		}
		f.ck.add(11 * time.Minute)
		c.probeWindow(A.Phone).want(403, "reauth_required")
	})
}

// TestAProofServesOnlyTheRequestItNames: a token is for one method and one path.
func TestAProofServesOnlyTheRequestItNames(t *testing.T) {
	f := newFrig(t, frigOpts{passkey: true})
	A := f.env.A
	seed := f.enableTOTP(A.Tenant, A.User)
	x, y := passkeytest.New(pkOrigin, pkRP), passkeytest.New(pkOrigin, pkRP)

	setup := f.client()
	setup.mustLoginTOTP(A.Phone, pwA, seed, f)
	old := idSet(setup.passkeys())
	setup.addPasskey(x).want(201, "")
	setup.addPasskey(y).want(201, "")
	added := newKeys(setup, old)
	if len(added) != 2 {
		t.Fatalf("the passkeys added are %v", added)
	}
	idX, idY := added[0], added[1]
	total := len(setup.passkeys())

	c := proofClient(t, f, seed)
	tok := c.mustStepUp("DELETE", "/account/passkeys/"+idX, withCode(f, seed))
	c.withToken("DELETE", "/account/passkeys/"+idY, tok, nil).want(403, "step_up_required")
	if len(c.passkeys()) != total {
		t.Fatal("a token for one passkey deleted another")
	}
	// The refused call did not spend it.
	c.withToken("DELETE", "/account/passkeys/"+idX, tok, nil).want(204, "")

	// Another route of the list.
	tok = c.mustStepUp("POST", "/api-tokens", withCode(f, seed))
	c.withToken("POST", "/account/totp/recovery-codes", tok, nil).want(403, "step_up_required")
	// A route that does not ask for one ignores the header and does not spend it.
	c.withToken("GET", "/me", tok, nil).want(200, "")
	c.withToken("POST", "/api-tokens", tok, map[string]any{"name": "named", "kind": "read"}).want(201, "")
}

// TestAProofIsBoundToItsSession: another session of the same user cannot use it.
func TestAProofIsBoundToItsSession(t *testing.T) {
	f := newFrig(t, frigOpts{})
	A := f.env.A
	one, two := f.client(), f.client()
	one.noStepUp, two.noStepUp = true, true
	one.mustLogin(A.Phone, pwA)
	two.mustLogin(A.Phone, pwA)
	body := map[string]any{"name": "bound", "kind": "read"}

	tok := one.mustStepUp("POST", "/api-tokens", map[string]any{"password": pwA})
	two.withToken("POST", "/api-tokens", tok, body).want(403, "step_up_required")
	// Session one's token is still its own, once.
	one.withToken("POST", "/api-tokens", tok, body).want(201, "")

	// A change of the password in the other session ends this one, and its token with it.
	tok = one.mustStepUp("POST", "/api-tokens", map[string]any{"password": pwA})
	tw := two.mustStepUp("POST", "/account/password", map[string]any{"password": pwA})
	two.withToken("POST", "/account/password", tw, map[string]any{"new_password": "Cobalt-meadow-Falcon-4417"}).want(204, "")
	one.withToken("POST", "/api-tokens", tok, body).want(401, "session_expired")
}

// TestAProofDoesNotCrossTenants is the Cross call of 18.1 for the proof: tenant A's real token for A's own target, sent with B's
// session to B's own instance of each route, is refused and leaves B's rows as they were; A's token then still serves A.
func TestAProofDoesNotCrossTenants(t *testing.T) {
	f := newFrig(t, frigOpts{passkey: true})
	A, B := f.env.A, f.env.B
	aSeed, bSeed := f.enableTOTP(A.Tenant, A.User), f.enableTOTP(B.Tenant, B.User)
	bKey := passkeytest.New(pkOrigin, pkRP)

	a := f.client()
	a.noStepUp = true
	a.mustLoginTOTP(A.Phone, pwA, aSeed, f)
	b := f.client()
	b.noStepUp = true
	f.env.Exec(t, `UPDATE ctrlz.users SET totp_last_step = NULL WHERE tenant_id = $1`, B.Tenant)
	b.mfaLoginComplete(B.Phone, pwB, codeAt(bSeed, time.Now()))

	snapshot := func() []int {
		return []int{
			f.count(`SELECT count(*) FROM ctrlz.webauthn_credentials WHERE tenant_id = $1`, B.Tenant),
			f.count(`SELECT count(*) FROM ctrlz.api_tokens WHERE tenant_id = $1`, B.Tenant),
			f.count(`SELECT count(*) FROM ctrlz.recovery_codes WHERE tenant_id = $1`, B.Tenant),
			f.count(`SELECT count(*) FROM ctrlz.users WHERE tenant_id = $1 AND totp_enabled_at IS NOT NULL`, B.Tenant),
			f.count(`SELECT count(*) FROM ctrlz.users WHERE tenant_id = $1 AND password_changed_at IS NOT NULL`, B.Tenant),
		}
	}
	before := snapshot()
	proofA := func() map[string]any {
		f.env.Exec(t, `UPDATE ctrlz.users SET totp_last_step = NULL WHERE tenant_id = $1`, A.Tenant)
		return map[string]any{"password": pwA, "totp_code": codeAt(aSeed, time.Now())}
	}
	someID := "0193f0e2-7c1a-7d00-8000-000000000001"
	for _, rt := range []struct {
		method, path string
		body         any
	}{
		{"POST", "/account/password", map[string]any{"new_password": "Cobalt-meadow-Falcon-4417"}},
		{"POST", "/account/totp/disable", nil},
		{"POST", "/account/totp/recovery-codes", nil},
		{"DELETE", "/account/passkeys/" + someID, nil},
		{"POST", "/api-tokens", map[string]any{"name": "cross", "kind": "read"}},
	} {
		tok := a.mustStepUp(rt.method, rt.path, proofA())
		b.withToken(rt.method, rt.path, tok, rt.body).want(403, "step_up_required")
		if got := snapshot(); fmt.Sprint(got) != fmt.Sprint(before) {
			t.Fatalf("%s %s: B's rows changed: %v then %v", rt.method, rt.path, before, got)
		}
		// A's slot was not spent by B's attempt.
		if f.count(`SELECT count(*) FROM ctrlz.sessions WHERE tenant_id = $1 AND step_up_hash IS NOT NULL`, A.Tenant) != 1 {
			t.Fatalf("%s %s: B's attempt spent A's token", rt.method, rt.path)
		}
		if rt.path == "/api-tokens" {
			a.withToken(rt.method, rt.path, tok, rt.body).want(201, "")
		} else {
			// Make room for the next route's token.
			a.withToken("GET", "/me", tok, nil).want(200, "")
		}
	}

	// The passkey finish, with B's own ceremony and A's token.
	tok := a.mustStepUp("POST", "/account/passkeys/finish", proofA())
	var cer ceremonyBody
	b.post("/account/passkeys/begin", nil).want(200, "").json(&cer)
	body, err := bKey.Create(cer.Options)
	if err != nil {
		t.Fatal(err)
	}
	b.do("POST", "/account/passkeys/finish", body, map[string]string{"X-Ctrlz-Ticket": cer.Ticket, stepUpHeader: tok}).want(403, "step_up_required")
	if f.count(`SELECT count(*) FROM ctrlz.webauthn_credentials WHERE tenant_id = $1`, B.Tenant) != before[0] {
		t.Fatal("A's token added a passkey to B")
	}
}

// TestAProofExpires: five minutes, on the manager's clock.
func TestAProofExpires(t *testing.T) {
	f := newFrig(t, frigOpts{})
	A := f.env.A
	c := f.client()
	c.noStepUp = true
	c.mustLogin(A.Phone, pwA)
	body := map[string]any{"name": "late", "kind": "read"}

	tok := c.mustStepUp("POST", "/api-tokens", map[string]any{"password": pwA})
	f.ck.add(session.StepUpLife - time.Second)
	c.withToken("POST", "/api-tokens", tok, body).want(201, "")

	f.clearThrottle()
	tok = c.mustStepUp("POST", "/api-tokens", map[string]any{"password": pwA})
	f.ck.add(session.StepUpLife)
	c.withToken("POST", "/api-tokens", tok, body).want(403, "step_up_required")
}

// TestAProofSpendsOnceUnderARace: six requests with one token, on the small pool of a test: one passes, five are refused, none
// fails with a server error or stalls.
func TestAProofSpendsOnceUnderARace(t *testing.T) {
	f := newFrig(t, frigOpts{})
	A := f.env.A
	c := f.client()
	c.noStepUp = true
	c.mustLogin(A.Phone, pwA)
	tok := c.mustStepUp("POST", "/api-tokens", map[string]any{"password": pwA})

	var wg sync.WaitGroup
	var mu sync.Mutex
	codes := map[int]int{}
	for i := 0; i < 6; i++ {
		// One client for each request: a client is a cookie jar and is not meant for two goroutines.
		cl := f.client()
		cl.noStepUp = true
		cl.jar[session.CookieSession] = c.jar[session.CookieSession]
		wg.Add(1)
		go func() {
			defer wg.Done()
			r := cl.withToken("POST", "/api-tokens", tok, map[string]any{"name": "race", "kind": "read"})
			mu.Lock()
			codes[r.Code]++
			mu.Unlock()
		}()
	}
	wg.Wait()
	if codes[http.StatusCreated] != 1 || codes[http.StatusForbidden] != 5 || len(codes) != 2 {
		t.Fatalf("six requests with one token answered %v, want one 201 and five 403", codes)
	}
}

// TestAPasskeyProofIsMadeForTheNamedRequest: the begin keeps `for` in the ticket and the finish makes what it asked for.
func TestAPasskeyProofIsMadeForTheNamedRequest(t *testing.T) {
	f := newFrig(t, frigOpts{passkey: true})
	A := f.env.A
	aKey := passkeytest.New(pkOrigin, pkRP)

	owner := f.client()
	owner.mustLogin(A.Phone, pwA)
	owner.addPasskey(aKey).want(201, "")

	c := f.client()
	c.noStepUp = true
	c.mustLogin(A.Phone, pwA)
	finish := func(forTarget map[string]any) *resp {
		var cer ceremonyBody
		var body any
		if forTarget != nil {
			body = map[string]any{"for": forTarget}
		}
		c.post("/auth/reauth/passkey/begin", body).want(200, "").json(&cer)
		assertion, err := aKey.Get(cer.Options)
		if err != nil {
			t.Fatal(err)
		}
		return c.postT("/auth/reauth/passkey/finish", cer.Ticket, assertion)
	}

	before := sessionStamp(f, c)
	r := finish(map[string]any{"method": "POST", "path": "/api-tokens"}).want(201, "")
	if len(r.cookies()) != 0 || sessionStamp(f, c) != before {
		t.Fatal("a passkey proof for a request opened the window or rotated the cookie")
	}
	var made struct {
		Token string `json:"token"`
	}
	r.json(&made)
	c.withToken("POST", "/api-tokens", made.Token, map[string]any{"name": "pk", "kind": "read"}).want(201, "")
	c.withToken("POST", "/api-tokens", made.Token, map[string]any{"name": "pk", "kind": "read"}).want(403, "step_up_required")

	// A begin without `for` is the reauth of before: 204 and the window.
	finish(nil).want(204, "")
	if sessionStamp(f, c) == before {
		t.Fatal("a passkey reauth without for opened no window")
	}

	// A target off the list makes no ticket.
	c.post("/auth/reauth/passkey/begin", map[string]any{"for": map[string]any{"method": "POST", "path": "/account/phone/change"}}).want(422, "validation_failed")
}

// TestAProofForATargetOffTheListIsRefused: the named request is judged before any proof is looked at.
func TestAProofForATargetOffTheListIsRefused(t *testing.T) {
	f := newFrig(t, frigOpts{})
	A := f.env.A
	c := f.client()
	c.noStepUp = true
	c.mustLogin(A.Phone, pwA)
	runs := f.hasher.Runs()
	for name, target := range map[string]map[string]any{
		"a read":                  {"method": "POST", "path": "/me"},
		"a window route":          {"method": "POST", "path": "/account/phone/change"},
		"a malformed path":        {"method": "POST", "path": "/account/passkeys/../password"},
		"an escaped slash":        {"method": "DELETE", "path": "/account/passkeys/a%2Fb"},
		"a path of the admin api": {"method": "PUT", "path": "/settings/webauthn"},
		"no path":                 {"method": "POST", "path": ""},
	} {
		r := c.post("/auth/reauth", map[string]any{"password": pwA, "for": target})
		if r.Code != 422 && r.Code != 400 {
			t.Errorf("%s: %d %s", name, r.Code, r.Body)
		}
	}
	// A path that is well formed and names nothing on the list is the 422 of the spec.
	c.post("/auth/reauth", map[string]any{"password": pwA, "for": map[string]any{"method": "POST", "path": "/account/phone/change"}}).want(422, "validation_failed")
	if got := f.hasher.Runs() - runs; got != 0 {
		t.Errorf("refused targets cost %d Argon2 runs", got)
	}
	if f.count(`SELECT count(*) FROM ctrlz.sessions WHERE step_up_hash IS NOT NULL`) != 0 {
		t.Error("a token was written for a target off the list")
	}
	if f.count(`SELECT count(*) FROM ctrlz.tenant_audit_log WHERE action = 'reauth.ok'`) != 0 {
		t.Error("a refused target left a reauth.ok row")
	}
}

// TestAWeakPasswordKeepsTheProof: the change spends the token inside its own transaction, after the strength check.
func TestAWeakPasswordKeepsTheProof(t *testing.T) {
	f := newFrig(t, frigOpts{})
	A := f.env.A
	c := f.client()
	c.noStepUp = true
	c.mustLogin(A.Phone, pwA)
	tok := c.mustStepUp("POST", "/account/password", map[string]any{"password": pwA})
	c.withToken("POST", "/account/password", tok, map[string]any{"new_password": "short"}).want(422, "password_weak")
	c.withToken("POST", "/account/password", tok, map[string]any{"new_password": "Cobalt-meadow-Falcon-4417"}).want(204, "")
	// The rotation of the change is what spends the token (it clears the slot in the statement that moves token_hash); a slot left behind
	// would be a second change on the same proof.
	if f.count(`SELECT count(*) FROM ctrlz.sessions WHERE tenant_id = $1 AND step_up_hash IS NOT NULL`, A.Tenant) != 0 {
		t.Error("a password change left the step-up token in the slot")
	}
	c.withToken("POST", "/account/password", tok, map[string]any{"new_password": "Cobalt-meadow-Falcon-4418"}).want(403, "step_up_required")
}

// TestAMadeUpTokenCostsNoHash: the password change looks at the token before it pays for the strength check and the Argon2 hash (rule
// proof-before-work, AU2-r1-2): a value that is no live token for this route, or a live one made for another route, is refused at once,
// and the real token of the same session still works afterwards.
func TestAMadeUpTokenCostsNoHash(t *testing.T) {
	f := newFrig(t, frigOpts{})
	A := f.env.A
	c := f.client()
	c.noStepUp = true
	c.mustLogin(A.Phone, pwA)
	other := c.mustStepUp("POST", "/api-tokens", map[string]any{"password": pwA})
	f.clearThrottle()
	before := f.hasher.Runs()
	body := map[string]any{"new_password": "Cobalt-meadow-Falcon-4417"}
	c.withToken("POST", "/account/password", strings.Repeat("A", 43), body).want(403, "step_up_required")
	c.withToken("POST", "/account/password", other, body).want(403, "step_up_required")
	if runs := f.hasher.Runs() - before; runs != 0 {
		t.Fatalf("a refused token cost %d Argon2 runs", runs)
	}
	// The token made for the other route is still its own: a peek spends nothing.
	c.withToken("POST", "/api-tokens", other, map[string]any{"name": "x", "kind": "read"}).want(201, "")
}

// TestPasskeyAddAsksOnce: the begin is class session (no window, no proof), and the proof is asked for at finish.
func TestPasskeyAddAsksOnce(t *testing.T) {
	f := newFrig(t, frigOpts{passkey: true})
	A := f.env.A
	aKey := passkeytest.New(pkOrigin, pkRP)
	c := f.client()
	c.noStepUp = true
	c.mustLogin(A.Phone, pwA) // no window

	var cer ceremonyBody
	c.post("/account/passkeys/begin", nil).want(200, "").json(&cer)
	body, err := aKey.Create(cer.Options)
	if err != nil {
		t.Fatal(err)
	}
	c.postT("/account/passkeys/finish", cer.Ticket, body).want(403, "step_up_required")
	tok := c.mustStepUp("POST", "/account/passkeys/finish", map[string]any{"password": pwA})
	// The ticket was not taken by the refused finish: the same ceremony completes.
	c.do("POST", "/account/passkeys/finish", body, map[string]string{"X-Ctrlz-Ticket": cer.Ticket, stepUpHeader: tok}).want(201, "")
}

// TestMeCarriesTheEndOfTheWindow: security.reauth_until is the window's end while it is open and absent otherwise.
func TestMeCarriesTheEndOfTheWindow(t *testing.T) {
	f := newFrig(t, frigOpts{})
	A := f.env.A

	pw := f.client()
	pw.keepLoginWindow = true
	pw.noStepUp = true
	pw.mustLogin(A.Phone, pwA)
	until := pw.me().Security.ReauthUntil
	if until == "" {
		t.Fatal("a password login opened a window and /me does not say when it ends")
	}
	end, err := time.Parse(time.RFC3339Nano, until)
	if err != nil || end.Sub(f.ck.now()) < session.ProofWindow-time.Minute || end.Sub(f.ck.now()) > session.ProofWindow+time.Minute {
		t.Fatalf("reauth_until = %q (%v), want about two hours from now", until, err)
	}
	// A proof does not move it.
	pw.mustStepUp("POST", "/api-tokens", map[string]any{"password": pwA})
	if got := pw.me().Security.ReauthUntil; got != until {
		t.Fatalf("a proof moved reauth_until: %s to %s", until, got)
	}
	// A reauth that opens the window does.
	f.ck.add(time.Minute)
	pw.reauthPassword(pwA).want(204, "")
	if got := pw.me().Security.ReauthUntil; got == until || got == "" {
		t.Fatalf("a reauth did not move reauth_until: %s to %s", until, got)
	}
	// The window aged past its end is absent.
	f.env.Exec(t, `UPDATE ctrlz.sessions SET reauth_at = reauth_at - interval '3 hours' WHERE id = $1`, current(pw.sessions()).ID)
	if got := pw.me().Security.ReauthUntil; got != "" {
		t.Fatalf("a window past its end is shown: %s", got)
	}

	// An SMS login of a password account opens no window.
	sms := f.client()
	sms.keepLoginWindow = true
	var iss issued
	sms.requestOTP(A.Phone, "login", nil).want(202, "").json(&iss)
	sms.post("/auth/login/otp", map[string]any{"phone": A.Phone, "challenge_id": iss.ID, "code": f.codes.Last()}).want(200, "")
	if got := sms.me().Security.ReauthUntil; got != "" {
		t.Fatalf("an SMS login of a password account shows a window: %s", got)
	}
}

// TestARequestThePipelineTurnsAwayKeepsItsToken (AU2-r2-1): the spend is the last step before the handler, so a refusal of the pipeline
// itself (here the day budget of token-create, the x-ctrlz-rate-also class of createApiToken) leaves the token in the slot. Spent before
// it, the client would have to make the proof again, and for an account with TOTP that is a new code.
func TestARequestThePipelineTurnsAwayKeepsItsToken(t *testing.T) {
	f := newFrig(t, frigOpts{})
	A := f.env.A
	f.env.Exec(t, `UPDATE ctrlz.tenant_entitlements SET max_api_tokens = 1000 WHERE tenant_id = $1`, A.Tenant)
	c := f.client()
	c.mustLogin(A.Phone, pwA)
	for i := 0; i < 40; i++ {
		f.ck.add(10 * time.Second) // sensitive is 10 a minute for a session
		resp := c.post("/api-tokens", map[string]any{"name": fmt.Sprintf("loop %d", i), "kind": "read"})
		switch resp.Code {
		case 201:
			var out tokenCreated
			resp.json(&out)
			c.do("DELETE", "/api-tokens/"+out.Token.ID, nil).want(204, "")
		case 429:
			// The client made a token for this request (autoStepUp) and the budget refused the request: the token is still there.
			if f.count(`SELECT count(*) FROM ctrlz.sessions WHERE tenant_id = $1 AND step_up_hash IS NOT NULL`, A.Tenant) != 1 {
				t.Fatal("a create refused by the token-create budget used up its step-up token")
			}
			return
		default:
			t.Fatalf("create %d: %d %s", i, resp.Code, resp.Body)
		}
	}
	t.Fatal("a create-then-delete loop of 40 was never stopped by token-create")
}
