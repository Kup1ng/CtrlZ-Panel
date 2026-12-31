package api

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/keyring"
)

// The cases of E1 and of section 6 of docs/specs/p3-endpoints.md that the gate of phase P3 found nobody had judged (row T-402): the
// declared limit on a write, the address a token's Allowed IPs is judged by, what a gate refusal leaves behind, the life of a
// value to the second, the two credential changes that end a token and the one that does not, and the two day budgets a token
// shares with its tenant. Each runs with two tenants, and the other tenant's token is asked too.

// tokensRevoked is how many token rows of the client's tenant are ended and how many are not.
func (r *tokenRig) tokensRevoked(c *client) (ended, live int) {
	tenant := r.f.env.A.Tenant
	if c == r.b {
		tenant = r.f.env.B.Tenant
	}
	ended = r.f.count(`SELECT count(*) FROM ctrlz.api_tokens WHERE tenant_id = $1 AND revoked_at IS NOT NULL`, tenant)
	live = r.f.count(`SELECT count(*) FROM ctrlz.api_tokens WHERE tenant_id = $1 AND revoked_at IS NULL`, tenant)
	return ended, live
}

// lastUsed is last_used_at of a token row, nil while the token has never been used.
func (r *tokenRig) lastUsed(id string) *time.Time {
	r.f.t.Helper()
	var at *time.Time
	r.f.env.Scan(r.f.t, `SELECT last_used_at FROM ctrlz.api_tokens WHERE id = $1`, []any{id}, &at)
	return at
}

// The declared limit of 6.3 step 4 on the write class (the read class is TestFloodFromOutsideAllowedIPsSpendsOnlyTheTokensOwnClass):
// sixty writes a minute from outside allowed_ips are 403 and spend the token's write class, so the allowed address then gets 429. It
// spends that class of that token and nothing else: the same token still reads, and another token of the tenant and a token of the
// other tenant still write. The clock does not move, so the bucket cannot refill in the middle.
//
// Mutations: the charge is given back when a gate refuses (the 61st is 403 again); the class is keyed on the tenant (A's other token
// is 429); one class for reads and writes (the read is 429).
func TestFloodOfWritesFromOutsideAllowedIPsSpendsOnlyThatTokensWriteClass(t *testing.T) {
	r := newTokenRig(t)
	f := r.f
	A := f.env.A
	flooded, _ := r.make(r.a, map[string]any{"name": "flooded", "kind": "write", "allowed_ips": []string{"203.0.113.0/24"}})
	other, _ := r.make(r.a, map[string]any{"name": "other", "kind": "write"})
	bWrite, _ := r.make(r.b, map[string]any{"name": "b writer", "kind": "write"})
	body := func(name string) map[string]any { return map[string]any{"name": name, "kind": "custom"} }

	for i := range 60 {
		r.bearer(flooded, f.outsideIP(i)).post("/profiles", body("from outside")).want(403, "token_ip_not_allowed")
	}
	r.bearer(flooded, f.outsideIP(60)).post("/profiles", body("from outside")).want(429, "rate_limited")
	r.bearer(flooded, "203.0.113.9").post("/profiles", body("from inside")).want(429, "rate_limited")
	r.bearer(flooded, "203.0.113.9").get("/profiles").want(200, "")
	r.bearer(other, "203.0.113.9").post("/profiles", body("by the other token")).want(201, "")
	r.bearer(bWrite, "203.0.113.9").post("/profiles", body("by b")).want(201, "")

	if n := f.count(`SELECT count(*) FROM ctrlz.profiles WHERE tenant_id = $1 AND name IN ('from outside', 'from inside')`, A.Tenant); n != 0 {
		t.Errorf("%d profiles were made by a refused request", n)
	}
}

// Allowed IPs is judged by the address the proxy in front of the service appends, the last one of X-Forwarded-For; everything before it
// is what the caller wrote. A holder of a leaked value who puts an allowed address first is still outside.
//
// Mutation: ClientIP takes the first value of the header.
func TestTokenAllowedIPsAreJudgedByTheAddressTheProxyAppends(t *testing.T) {
	r := newTokenRig(t)
	aTok, _ := r.make(r.a, map[string]any{"name": "a", "kind": "read", "allowed_ips": []string{"203.0.113.0/24"}})
	bTok, _ := r.make(r.b, map[string]any{"name": "b", "kind": "read", "allowed_ips": []string{"192.0.2.0/24"}})

	r.bearer(aTok, "203.0.113.9, 198.51.100.7").get("/profiles").want(403, "token_ip_not_allowed")
	r.bearer(aTok, "198.51.100.7, 203.0.113.9").get("/profiles").want(200, "")
	// Each token has its own list: the address A's token allows is outside B's.
	r.bearer(bTok, "203.0.113.9").get("/profiles").want(403, "token_ip_not_allowed")
	r.bearer(bTok, "203.0.113.9, 192.0.2.9").get("/profiles").want(200, "")
}

// A request a gate of 6.3 step 4 refuses is no use of the token: last_used_at stays empty after one from outside allowed_ips, one of a
// suspended tenant and one of an ended token, so the list never shows a use that the account did not get. The other tenant's token is
// served meanwhile and its use is written on its own row only.
//
// Mutations: the touch is made before the gates of the lookup are read; the touch names the row without the tenant of the lookup.
func TestTokenRefusedByAGateIsNoUse(t *testing.T) {
	r := newTokenRig(t)
	f := r.f
	A := f.env.A
	aTok, aRow := r.make(r.a, map[string]any{"name": "a", "kind": "read", "allowed_ips": []string{"203.0.113.0/24"}})
	bTok, bRow := r.make(r.b, map[string]any{"name": "b", "kind": "read"})

	r.bearer(aTok, "198.51.100.7").get("/profiles").want(403, "token_ip_not_allowed")
	if at := r.lastUsed(aRow.Token.ID); at != nil {
		t.Errorf("a request from outside allowed_ips wrote last_used_at %v", at)
	}

	f.env.Exec(t, `UPDATE ctrlz.tenants SET status = 'suspended' WHERE id = $1`, A.Tenant)
	r.bearer(aTok, "203.0.113.9").get("/profiles").want(403, "account_suspended")
	r.bearer(bTok, "203.0.113.9").get("/profiles").want(200, "")
	if at := r.lastUsed(aRow.Token.ID); at != nil {
		t.Errorf("a request of a suspended tenant wrote last_used_at %v", at)
	}
	if at := r.lastUsed(bRow.Token.ID); at == nil {
		t.Error("B's served request wrote no last_used_at")
	}
	f.env.Exec(t, `UPDATE ctrlz.tenants SET status = 'active' WHERE id = $1`, A.Tenant)

	f.env.Exec(t, `UPDATE ctrlz.api_tokens SET revoked_at = $2 WHERE id = $1`, aRow.Token.ID, f.ck.now())
	r.bearer(aTok, "203.0.113.9").get("/profiles").want(401, "token_invalid")
	if at := r.lastUsed(aRow.Token.ID); at != nil {
		t.Errorf("a request with an ended token wrote last_used_at %v", at)
	}
}

// A token lives 365 days (6.2, D31): the row holds that instant to the second, the value works through its last second and is 401 one
// second later. A token made later, of the other tenant, is still served then.
//
// Mutations: another life than keyring.LifeAPIToken; an expiry compared with >= (the last second is refused); a screen that does not
// compare the expiry.
func TestTokenLivesExactlyItsYear(t *testing.T) {
	r := newTokenRig(t)
	f := r.f
	A, B := f.env.A, f.env.B
	want := f.ck.now().Add(keyring.LifeAPIToken).Truncate(time.Second)
	aTok, aRow := r.make(r.a, map[string]any{"name": "a", "kind": "read"})
	got, err := time.Parse(time.RFC3339Nano, aRow.Token.ExpiresAt)
	if err != nil || !got.Equal(want) {
		t.Fatalf("expires_at is %q (%v), want %v", aRow.Token.ExpiresAt, err, want)
	}
	if keyring.LifeAPIToken != 365*24*time.Hour {
		t.Fatalf("the life of an API token is %v, spec 6.2 says 365 days", keyring.LifeAPIToken)
	}
	if n := f.count(`SELECT count(*) FROM ctrlz.api_tokens WHERE id = $1 AND tenant_id = $2 AND expires_at = $3`, aRow.Token.ID, A.Tenant, want); n != 1 {
		t.Error("the row does not hold the instant the value carries")
	}

	f.ck.add(10 * time.Minute)
	r.reauth(B.Tenant, B.User)
	bTok, _ := r.make(r.b, map[string]any{"name": "b", "kind": "read"})

	f.ck.add(want.Sub(f.ck.now()))
	r.bearer(aTok, "").get("/profiles").want(200, "")
	f.ck.add(time.Second)
	r.bearer(aTok, "").get("/profiles").want(401, "token_invalid")
	r.bearer(bTok, "").get("/profiles").want(200, "")
}

// 6.4 and 11.4 "Tokens": a password change and a phone change, made through their routes, end every token the user had, and leave the
// other tenant's alone. Each token here is one the routes made and that was served before the change, not a row written by hand.
//
// Mutations: the change does not call APITokensRevoke; APITokensRevoke loses its tenant or user predicate (B's token is ended).
func TestTokenEndsWithACredentialChangeOfItsUser(t *testing.T) {
	changes := map[string]func(t *testing.T, r *tokenRig, owner *client){
		"a password change": func(t *testing.T, _ *tokenRig, owner *client) {
			owner.post("/account/password", map[string]any{"new_password": "Cobalt-meadow-Falcon-4417"}).want(204, "")
		},
		"a phone change": func(t *testing.T, _ *tokenRig, owner *client) {
			req, oldCode, newCode := owner.startChange("+989128880001")
			owner.post("/account/phone/change/"+req.RequestID+"/confirm", map[string]any{"old_code": oldCode, "new_code": newCode}).want(204, "")
		},
	}
	for name, change := range changes {
		t.Run(name, func(t *testing.T) {
			r := newTokenRig(t)
			f := r.f
			A := f.env.A
			aRead, _ := r.make(r.a, map[string]any{"name": "a reader", "kind": "read"})
			aWrite, _ := r.make(r.a, map[string]any{"name": "a writer", "kind": "write"})
			bTok, _ := r.make(r.b, map[string]any{"name": "b", "kind": "write"})
			for _, v := range []string{aRead, aWrite, bTok} {
				r.bearer(v, "").get("/profiles").want(200, "")
			}
			_, live := r.tokensRevoked(r.a)

			owner := f.client()
			owner.mustLogin(A.Phone, pwA)
			owner.reauthPassword(pwA).want(204, "")
			change(t, r, owner)

			r.bearer(aRead, "").get("/profiles").want(401, "token_invalid")
			r.bearer(aWrite, "").get("/profiles").want(401, "token_invalid")
			r.bearer(bTok, "").get("/profiles").want(200, "")
			if ended, left := r.tokensRevoked(r.a); ended != live || left != 0 {
				t.Errorf("A has %d ended and %d live token rows, want %d and 0", ended, left, live)
			}
			if ended, _ := r.tokensRevoked(r.b); ended != 0 {
				t.Errorf("%d of B's tokens were ended by A's change", ended)
			}
		})
	}
}

// 6.4: a change of the second factor keeps the tokens. Turning TOTP on through its routes leaves a token that was served before still
// served.
//
// Mutation: the TOTP confirm calls APITokensRevoke.
func TestTokenOutlivesASecondFactorChange(t *testing.T) {
	r := newTokenRig(t)
	f := r.f
	aTok, _ := r.make(r.a, map[string]any{"name": "a", "kind": "write"})
	bTok, _ := r.make(r.b, map[string]any{"name": "b", "kind": "write"})
	r.bearer(aTok, "").get("/profiles").want(200, "")
	f.enrollTOTP()
	r.bearer(aTok, "").get("/profiles").want(200, "")
	r.bearer(bTok, "").get("/profiles").want(200, "")
	if ended, _ := r.tokensRevoked(r.a); ended != 0 {
		t.Errorf("turning TOTP on ended %d tokens", ended)
	}
}

// token-create is twenty a day for a tenant (9.1): another session of the same tenant does not get a budget of its own, and the other
// tenant's is untouched.
//
// Mutations: the class keyed on the session (the second session creates); keyed on nothing (B is refused too).
func TestTokenCreateDayBudgetIsOneForTheTenant(t *testing.T) {
	r := newTokenRig(t)
	f := r.f
	A, B := f.env.A, f.env.B
	f.env.Exec(t, `UPDATE ctrlz.tenant_entitlements SET max_api_tokens = 100 WHERE tenant_id = $1`, A.Tenant)
	for i := range 20 {
		f.ck.add(10 * time.Second) // sensitive is 10 a minute for a session
		r.reauth(A.Tenant, A.User)
		r.make(r.a, map[string]any{"name": fmt.Sprintf("day %d", i), "kind": "read"})
	}
	second := f.makeSession(A.Tenant, A.User)
	r.reauth(A.Tenant, A.User)
	second.post("/api-tokens", map[string]any{"name": "one more", "kind": "read"}).want(429, "rate_limited")
	r.reauth(B.Tenant, B.User)
	r.make(r.b, map[string]any{"name": "b first", "kind": "read"})
}

// 6.3 step 5: bulk-write is ten a minute for a token and two hundred a day for the tenant, and the day is one for tokens and sessions
// together (P2 8.1). A hundred bulk requests of sessions and a hundred of tokens spend it; a session and a token that have used
// nothing of their own are then both refused, and the other tenant's token is not.
//
// Mutations: the tenant part is keyed on the token id, or is charged on the cookie path only (the last two answer 404).
func TestBulkWriteDayBudgetHoldsAcrossTokensAndSessions(t *testing.T) {
	r := newTokenRig(t)
	f := r.f
	A := f.env.A
	tokens := r.makeMany(11, func(i int) map[string]any { return map[string]any{"name": fmt.Sprintf("bulk %d", i), "kind": "write"} })
	bTok, _ := r.make(r.b, map[string]any{"name": "b", "kind": "write"})
	var sessions []*client
	for range 11 {
		sessions = append(sessions, f.makeSession(A.Tenant, A.User))
	}
	// Duplicate of a profile that does not exist: it is of the bulk-write class, and the class is charged before the handler answers 404.
	const path = "/profiles/00000000-0000-4000-8000-000000000001:duplicate"
	body := map[string]any{"name": "x"}
	send := func(c *client, key string) *resp {
		return c.do("POST", path, body, map[string]string{"Idempotency-Key": key})
	}
	for i := range 100 {
		send(sessions[i%10], fmt.Sprintf("bulk-s-%d", i)).want(404, "not_found")
		send(r.bearer(tokens[i%10], ""), fmt.Sprintf("bulk-t-%d", i)).want(404, "not_found")
	}
	send(sessions[10], "bulk-s-last").want(429, "rate_limited")
	send(r.bearer(tokens[10], ""), "bulk-t-last").want(429, "rate_limited")
	send(r.bearer(bTok, ""), "bulk-b").want(404, "not_found")
}

// 6.3, last paragraph: the API sends no CORS header, to a request with a bearer or to a preflight, so a page of another origin can
// neither read an answer nor attach a token.
//
// Mutation: a CORS middleware that allows any origin on the token operations.
func TestTokenPathSendsNoCORSHeader(t *testing.T) {
	r := newTokenRig(t)
	aTok, _ := r.make(r.a, map[string]any{"name": "a", "kind": "read"})
	const origin = "https://elsewhere.example"
	noCORS := func(name string, w *resp) {
		t.Helper()
		for h := range w.H {
			if strings.HasPrefix(h, "Access-Control-") {
				t.Errorf("%s: the answer carries %s", name, h)
			}
		}
	}
	served := r.bearer(aTok, "").do("GET", "/profiles", nil, map[string]string{"Origin": origin}).want(200, "")
	noCORS("a GET from another origin", served)
	preflight := r.f.client().do("OPTIONS", "/profiles", nil, map[string]string{
		"Origin": origin, "Access-Control-Request-Method": "GET", "Access-Control-Request-Headers": "authorization",
	})
	noCORS("a preflight", preflight)
}
