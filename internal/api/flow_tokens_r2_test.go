package api

import (
	"slices"
	"sort"
	"strings"
	"testing"

	apidoc "github.com/Kup1ng/CtrlZ-Panel/api"
	"github.com/Kup1ng/CtrlZ-Panel/internal/apispec"
	"github.com/Kup1ng/CtrlZ-Panel/internal/authtest/isolation"
	"github.com/Kup1ng/CtrlZ-Panel/internal/ratelimit"
)

// TestTokenCrossTenant is docs/specs/p3-endpoints.md 11.1, "a token of one tenant never reaches the rows of another on any
// operation" (D69 round 2, p3-D5-r2-1), and the last clause of 11.2 E1, a success runs with the token's own tenant. The
// cross-tenant and success calls of every operation are in the isolation fixtures, which are written with a session. This replays
// them for every operation that takes a token with a write token of tenant B in place of B's session: first the calls with A's ids,
// which must be the refusal the fixture names with no row of A or B changed, then the fixture's own call, which must be the success
// the session gets, on B's rows and no row of A.
//
// The fixtures reach B's caller through b().sess, so the token client takes that place after Arrange. An operation whose
// x-ctrlz-token is none is not reachable with a token and is skipped (its refusal is E1's). A call that carries lock_passwords is
// 403 token_not_allowed before any read (3.3), which says nothing of the id, so it must be that refusal and nothing else; the
// calls without it must be exactly the status the session gets.
//
// Mutations: the principal of a token takes its tenant from anything but the looked-up row (every success fails); a handler reads
// the session id of its principal, which a token has none of (that success answers 5xx or writes nothing).
func TestTokenCrossTenant(t *testing.T) {
	r := newTokenRig(t)
	f := r.f
	e := newIsoEnv(f)
	// The statistics fixtures need their scripted reader, and it must be in place before the token is made and fixtures are built.
	e.installIsolationAnalytics()
	A := f.env.A

	docOps, err := apispec.Parse(apidoc.Tenant(), ratelimit.Tenant)
	if err != nil {
		t.Fatal(err)
	}
	tokenOf := map[string]string{}
	for _, op := range docOps {
		tokenOf[op.ID] = op.Token
	}

	// The same table TestIsolation judges with a session, so an operation that starts to take a token is replayed with one the day
	// it does. The P2 calls take the sessions of a pool, which the replay below fills with the token (T-316).
	fixtures := e.fixtures()
	ids := make([]string, 0, len(fixtures))
	for id := range fixtures {
		ids = append(ids, id)
	}
	sort.Strings(ids)

	// One token for the caller, made once: the token-create budget (20 a day) is not for a case each, and a token named ci is the
	// one the Endpoint reset leaves in place. Nothing a reset does ends it.
	value, _ := r.make(r.b, map[string]any{"name": "ci", "kind": "write"})
	caller := r.bearer(value, "")

	// sameExcept is the digest comparison of the harness: the tables a call may still change are left out.
	sameExcept := func(before, after map[string]string, skip []string) string {
		var bad []string
		for tbl, d := range before {
			if after[tbl] != d && !slices.Contains(skip, tbl) {
				bad = append(bad, tbl)
			}
		}
		for tbl := range after {
			if _, ok := before[tbl]; !ok && !slices.Contains(skip, tbl) {
				bad = append(bad, tbl)
			}
		}
		sort.Strings(bad)
		return strings.Join(bad, ", ")
	}

	exact, locked := 0, 0
	ran, crossed := map[string]bool{}, map[string]bool{}
	for _, id := range ids {
		fx := fixtures[id]
		if tokenOf[id] == "none" || tokenOf[id] == "" {
			continue
		}
		ran[id] = true
		crossed[id] = fx.Cross != nil
		t.Run(id, func(t *testing.T) {
			e.reset(isolation.A)
			e.reset(isolation.B)
			fx.Arrange(isolation.A)
			fx.Arrange(isolation.B)
			e.n[isolation.B].sess = caller
			// A P2 call takes the next client of the scenario's pool: all of them are the token's client, so each call is a token request and
			// the rate buckets are the token's.
			if sc := e.n[isolation.B].sc; sc != nil {
				sc.pool = slices.Repeat([]*client{caller}, scnPool)
			}

			// The first request of a window writes last_used_at of the token (B's row): make it now, so the digests below see a token
			// row that a refused call has no reason to move.
			caller.get("/account/limits").want(200, "")
			a0, b0 := e.db.Digest(isolation.A), e.db.Digest(isolation.B)

			leaks := func(place string, body []byte) {
				t.Helper()
				for _, leak := range append([]string{A.Tenant.String(), A.User.String(), "only for tenant A"}, e.n[isolation.A].notes...) {
					if leak != "" && strings.Contains(string(body), leak) {
						t.Errorf("%s: the answer holds %q, which is A's", place, leak)
					}
				}
			}

			type call struct {
				place  string
				fn     func() isolation.Result
				status int
			}
			var calls []call
			if fx.Cross != nil {
				calls = []call{{"cross", fx.Cross, fx.CrossStatus}}
				places := make([]string, 0, len(fx.CrossAt))
				for k := range fx.CrossAt {
					places = append(places, k)
				}
				sort.Strings(places)
				for _, k := range places {
					st := fx.CrossStatus
					if s, ok := fx.CrossAtStatus[k]; ok {
						st = s
					}
					calls = append(calls, call{k, fx.CrossAt[k], st})
				}
			}
			for _, c := range calls {
				got := c.fn()
				if caller.lockSent {
					locked++
					if got.Status != 403 || !strings.Contains(string(got.Body), "token_not_allowed") {
						t.Errorf("%s: a token request with lock_passwords answered %d %s, want 403 token_not_allowed", c.place, got.Status, got.Body)
					}
				} else {
					exact++
					if got.Status != c.status {
						t.Errorf("%s: A's id with B's token answered %d %s, want %d", c.place, got.Status, got.Body, c.status)
					}
				}
				leaks(c.place, got.Body)
				if tbl := sameExcept(a0, e.db.Digest(isolation.A), fx.CrossMay); tbl != "" {
					t.Errorf("%s: A's rows in %s changed by B's token on A's id", c.place, tbl)
				}
				if tbl := sameExcept(b0, e.db.Digest(isolation.B), fx.CrossBMay); tbl != "" {
					t.Errorf("%s: B's rows in %s changed by a refused call of its token", c.place, tbl)
				}
				// What a refused call was allowed to change is the baseline of the next.
				a0, b0 = e.db.Digest(isolation.A), e.db.Digest(isolation.B)
			}

			// The success. B's sessions are ended first, so the token is the only credential that can answer for B: a fixture that
			// still used a session of its own would answer 401 here and prove nothing about tokens.
			f.env.Exec(t, `UPDATE ctrlz.sessions SET revoked_at = now() WHERE tenant_id = $1 AND revoked_at IS NULL`, f.env.B.Tenant)
			a0, b0 = e.db.Digest(isolation.A), e.db.Digest(isolation.B)
			got := fx.Call()
			if got.Status != fx.Status {
				t.Fatalf("the success with B's token answered %d %s, want %d", got.Status, got.Body, fx.Status)
			}
			leaks("the success", got.Body)
			for _, own := range e.db.OwnIDs(isolation.A) {
				if strings.Contains(string(got.Body), own) {
					t.Errorf("the success holds %q, a row of A", own)
				}
			}
			if fx.Sees != nil {
				for _, s := range fx.Sees() {
					if !strings.Contains(string(got.Body), s) {
						t.Errorf("the answer lacks %q, so it did not reach B's data", s)
					}
				}
			}
			if tbl := sameExcept(a0, e.db.Digest(isolation.A), nil); tbl != "" {
				t.Errorf("A's rows in %s changed by B's token", tbl)
			}
			// api_tokens is left out of B's side: the token's own last_used_at moves when the clock has passed its window, which is
			// not a write of the operation.
			own := sameExcept(b0, e.db.Digest(isolation.B), []string{"api_tokens"})
			switch fx.Effect {
			case isolation.Changes:
				if own == "" {
					t.Error("B's own rows did not change: the write did not happen for the token's tenant")
				}
			case isolation.Shows, isolation.Elsewhere:
				if own != "" {
					t.Errorf("B's rows in %s changed by a call that changes none with a session", own)
				}
				if fx.Effect == isolation.Elsewhere && fx.Proof != nil {
					if err := fx.Proof(); err != nil {
						t.Errorf("the write the fixture claims is not there: %v", err)
					}
				}
			}
		})
	}

	// Every operation of the document that takes a token was replayed; one that waits for its package has no fixture yet.
	for _, op := range docOps {
		if _, pending := p7Pending()[op.ID]; op.Token != "none" && !pending && !ran[op.ID] {
			t.Errorf("%s takes a token and was not replayed with one", op.ID)
		}
	}
	// The replay must not shrink to nothing when a fixture is renamed or an operation stops taking a token: these are operations
	// of each group that take a token and an id, and each must have been replayed with A's id.
	for _, id := range []string{"getEndpoint", "patchEndpoint", "batchEndpoints", "patchClient", "batchClients", "patchEndpointGroup",
		"deleteDdnsHost", "patchAuthorizedIp", "deleteAuthorizedIps", "createClient",
		// One or more of each group of P2 that takes a token: the profile, its rules, folders, services, options and jobs.
		"getProfile", "renameProfile", "deleteProfile", "duplicateProfile", "exportProfile", "getProfileLocations",
		"listRules", "createRules", "updateRule", "transferRule", "batchRules", "createFolder", "listFolders", "setProfileService",
		"patchOptions", "getJob"} {
		if !crossed[id] {
			t.Errorf("%s was not replayed with a token on an id of the other tenant", id)
		}
	}
	if exact == 0 || locked == 0 {
		t.Errorf("%d replayed calls on A's ids were judged by status and %d as lock_passwords refusals", exact, locked)
	}
}
