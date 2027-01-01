package api

import (
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/secret"
)

// reauthFailures counts the reauth.failed rows of one user in one tenant: all of them for an empty method, else
// those that name it.
func (f *frig) reauthFailures(tenant, user uuid.UUID, method string) int {
	f.t.Helper()
	return f.count(`SELECT count(*) FROM ctrlz.tenant_audit_log
		WHERE tenant_id = $1 AND user_id = $2 AND action = 'reauth.failed' AND ($3::text = '' OR params->>'method' = $3::text)`,
		tenant, user, method)
}

// notACodeOf is six digits that no step near now gives for seed, so that a wrong code is never right by chance.
func notACodeOf(seed secret.Bytes) string {
	now := time.Now()
	var near []string
	for d := -2; d <= 3; d++ {
		near = append(near, codeAt(seed, now.Add(time.Duration(d)*30*time.Second)))
	}
	for i := 0; ; i++ {
		if c := fmt.Sprintf("%06d", i); !slices.Contains(near, c) {
			return c
		}
	}
}

// TestAWrongSecondFactorAtReauthIsInTheAuditLog is p1-auth 13.2 for the second factor of POST /auth/reauth (AUTH-1):
// each refusal leaves one reauth.failed row that names what was tried, for the call that opens the window and for one
// that makes a step-up token.
func TestAWrongSecondFactorAtReauthIsInTheAuditLog(t *testing.T) {
	f := newFrig(t, frigOpts{})
	A, B := f.env.A, f.env.B
	a := f.client()
	a.mustLogin(A.Phone, pwA)
	b := f.client()
	b.mustLogin(B.Phone, pwB)
	seed := f.enableTOTP(A.Tenant, A.User)

	// reauth sends one attempt. The sensitive class allows ten a minute and the throttle five tries, and neither is
	// what this test is about.
	reauth := func(body map[string]any, stepUp bool) *resp {
		t.Helper()
		f.ck.add(time.Minute)
		f.clearThrottle()
		if stepUp {
			body["for"] = map[string]any{"method": "POST", "path": "/account/totp/recovery-codes"}
		}
		return a.post("/auth/reauth", body)
	}
	// oneRow expects the refusal and exactly one more row, under method. A handler that judges the error after it was
	// mapped to the API error adds none.
	oneRow := func(name string, body map[string]any, stepUp bool, code, method string) {
		t.Helper()
		all, named := f.reauthFailures(A.Tenant, A.User, ""), f.reauthFailures(A.Tenant, A.User, method)
		reauth(body, stepUp).want(401, code)
		if got := f.reauthFailures(A.Tenant, A.User, ""); got != all+1 {
			t.Fatalf("%s (step-up %v): %d reauth.failed rows, want %d", name, stepUp, got, all+1)
		}
		if got := f.reauthFailures(A.Tenant, A.User, method); got != named+1 {
			t.Fatalf("%s (step-up %v): the new row does not name method %q", name, stepUp, method)
		}
	}

	for _, stepUp := range []bool{false, true} {
		oneRow("a wrong code", map[string]any{"password": pwA, "totp_code": notACodeOf(seed)}, stepUp, "totp_invalid", "password+totp")

		// A code of a step that is spent. A mutation that records only totp.ErrInvalid adds no row here.
		spentAt := time.Now()
		f.env.Exec(t, `UPDATE ctrlz.users SET totp_last_step = $2 WHERE id = $1`, A.User, spentAt.Unix()/30+1)
		oneRow("a spent step", map[string]any{"password": pwA, "totp_code": codeAt(seed, spentAt)}, stepUp, "totp_step_reused", "password+totp")
		f.freeStep(A.Tenant)

		oneRow("a wrong recovery code", map[string]any{"password": pwA, "recovery_code": "AAAA-AAAA-AAAA-AAAA"}, stepUp, "totp_invalid", "password+recovery")
		oneRow("text that is no recovery code", map[string]any{"password": pwA, "recovery_code": "not a code"}, stepUp, "totp_invalid", "password+recovery")
		// The right password and no second factor: the throttle counted it in front of the password.
		oneRow("no code", map[string]any{"password": pwA}, stepUp, "totp_invalid", "password")
	}

	// A right code is no failure. A mutation that records every error, or every reauth with a code, shows here or above.
	before := f.reauthFailures(A.Tenant, A.User, "")
	f.freeStep(A.Tenant)
	reauth(map[string]any{"password": pwA, "totp_code": codeAt(seed, time.Now())}, false).want(204, "")
	if got := f.reauthFailures(A.Tenant, A.User, ""); got != before {
		t.Fatalf("a right code added %d reauth.failed rows", got-before)
	}

	// Nothing of this is in tenant B's log, and B's own failure is in B's alone. A row written under the wrong
	// tenant or user shows here.
	if n := f.count(`SELECT count(*) FROM ctrlz.tenant_audit_log WHERE tenant_id = $1 AND action = 'reauth.failed'`, B.Tenant); n != 0 {
		t.Fatalf("tenant B has %d reauth.failed rows from tenant A's attempts", n)
	}
	seedB := f.enableTOTP(B.Tenant, B.User)
	f.ck.add(time.Minute)
	f.clearThrottle()
	b.post("/auth/reauth", map[string]any{"password": pwB, "totp_code": notACodeOf(seedB)}).want(401, "totp_invalid")
	if got := f.reauthFailures(B.Tenant, B.User, "password+totp"); got != 1 {
		t.Fatalf("tenant B has %d rows of its own wrong code, want 1", got)
	}
	if got := f.reauthFailures(A.Tenant, A.User, ""); got != before {
		t.Fatalf("tenant B's wrong code changed tenant A's log: %d rows, want %d", got, before)
	}
}

// An account with an authenticator and no password proves nothing before the code, so the row names the second factor
// alone. A request with no code at all tried nothing and is counted by no throttle: it must write no row, or a copy of
// the cookie could fill the audit log at the pace of the rate class. A mutation that records every wrong proof,
// whether or not anything was sent or proved, adds that row.
func TestAWrongSecondFactorAtReauthWithoutAPasswordIsInTheAuditLog(t *testing.T) {
	f := newFrig(t, frigOpts{})
	A, B := f.env.A, f.env.B
	a := f.client()
	a.mustLogin(A.Phone, pwA)
	seed := f.enableTOTP(A.Tenant, A.User)
	f.env.Exec(t, `UPDATE ctrlz.users SET password_hash = NULL WHERE id = $1`, A.User)

	for range 3 {
		a.post("/auth/reauth", map[string]any{}).want(401, "totp_invalid")
	}
	if got := f.reauthFailures(A.Tenant, A.User, ""); got != 0 {
		t.Fatalf("requests with no code wrote %d reauth.failed rows", got)
	}

	a.post("/auth/reauth", map[string]any{"totp_code": notACodeOf(seed)}).want(401, "totp_invalid")
	a.post("/auth/reauth", map[string]any{"recovery_code": "AAAA-AAAA-AAAA-AAAA"}).want(401, "totp_invalid")
	for _, method := range []string{"totp", "recovery"} {
		if got := f.reauthFailures(A.Tenant, A.User, method); got != 1 {
			t.Fatalf("%d reauth.failed rows with method %q, want 1", got, method)
		}
	}
	if got := f.reauthFailures(A.Tenant, A.User, ""); got != 2 {
		t.Fatalf("%d reauth.failed rows, want the two that sent a code", got)
	}
	if n := f.count(`SELECT count(*) FROM ctrlz.tenant_audit_log WHERE tenant_id = $1 AND action = 'reauth.failed'`, B.Tenant); n != 0 {
		t.Fatalf("tenant B has %d reauth.failed rows", n)
	}
}
