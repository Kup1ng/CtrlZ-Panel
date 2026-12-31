package api

import (
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/auth/passkey/passkeytest"
	"github.com/Kup1ng/CtrlZ-Panel/internal/caps"
)

// DOS-5: an account holds fifty sessions and each has a write class of its own, so what bounds the audit rows of a tenant has to
// be keyed on the tenant (p1-auth 14.1). The route list of the class is pinned by internal/httpx; here the rows are counted.

// auditRows counts the rows of one action in one tenant's trail.
func (f *frig) auditRows(tenant uuid.UUID, action string) int {
	return f.count(`SELECT count(*) FROM ctrlz.tenant_audit_log WHERE tenant_id = $1 AND action = $2`, tenant, action)
}

// Alternating two values writes a row for every call, so only the day class stops it: 200 writes from four sessions, then 429 on
// every route of the class from any session, while the security actions of the same tenant and another tenant's writes go on.
func TestTheAuditRowsOfATenantHaveADayBound(t *testing.T) {
	f := newFrig(t, frigOpts{})
	A, B := f.env.A, f.env.B
	alternate := func(i int) map[string]any {
		return map[string]any{"client_days": 30 + 30*(i%2), "ip_days": nil}
	}

	var c *client
	for i := range 200 {
		if i%50 == 0 {
			c = f.makeSession(A.Tenant, A.User)
		}
		// One a second keeps the session's own class (60 a minute) out of the way, and gives the day class back nothing: it
		// refills one in 432 seconds.
		f.ck.add(time.Second)
		c.do("PUT", "/account/cleanup", alternate(i)).want(200, "")
	}
	if n := f.auditRows(A.Tenant, "cleanup.settings"); n != 200 {
		t.Fatalf("%d audit rows after 200 changes", n)
	}

	// Mutation: key audit-write on the session, or leave it off a route. A new session has spent nothing of its own.
	other := f.makeSession(A.Tenant, A.User)
	f.env.Exec(t, `UPDATE ctrlz.sessions SET reauth_at = $2 WHERE user_id = $1`, A.User, f.ck.now())
	var token uuid.UUID
	f.env.Scan(t, `INSERT INTO ctrlz.api_tokens (tenant_id, user_id, name, kind, token_hash, token_prefix, expires_at)
VALUES ($1, $2, 'ci', 'read', '\x0a0b0c'::bytea, 'czt_q', now() + interval '1 day') RETURNING id`, []any{A.Tenant, A.User}, &token)
	got := other.do("PUT", "/account/cleanup", alternate(0)).want(429, "rate_limited")
	if got.H.Get("Retry-After") == "" {
		t.Error("the refusal has no Retry-After")
	}
	other.do("PUT", "/account/retention", map[string]any{"raw_days": 1, "aggregate_months": 1, "confirm": true}).want(429, "rate_limited")
	other.do("PATCH", "/account/passkeys/"+uuid.NewString(), map[string]any{"name": "x"}).want(429, "rate_limited")
	other.do("PATCH", "/api-tokens/"+token.String(), map[string]any{"name": "renamed"}).want(429, "rate_limited")
	for action, want := range map[string]int{"cleanup.settings": 200, "analytics.retention": 0, "passkey.rename": 0, "api_token.update": 0} {
		if n := f.auditRows(A.Tenant, action); n != want {
			t.Errorf("%d %s rows with the day spent, want %d", n, action, want)
		}
	}

	// Mutation: charge a security action to the class. A thief who spent the day must not keep the owner from shutting him out.
	other.do("DELETE", "/api-tokens/"+token.String(), nil).want(204, "")
	var oldest uuid.UUID
	f.env.Scan(t, `SELECT id FROM ctrlz.sessions WHERE user_id = $1 AND revoked_at IS NULL ORDER BY created_at, id LIMIT 1`, []any{A.User}, &oldest)
	other.do("DELETE", "/account/sessions/"+oldest.String(), nil).want(http.StatusNoContent, "")
	other.post("/auth/logout-all", nil).want(204, "")
	for _, action := range []string{"api_token.delete", "session.revoke", "logout.all"} {
		if n := f.auditRows(A.Tenant, action); n != 1 {
			t.Errorf("%d %s rows, want 1", n, action)
		}
	}

	// Mutation: one bucket for the whole service. Tenant B has a day of its own.
	b := f.makeSession(B.Tenant, B.User)
	b.do("PUT", "/account/cleanup", alternate(0)).want(200, "")
	if n := f.auditRows(B.Tenant, "cleanup.settings"); n != 1 {
		t.Errorf("tenant B has %d rows, want 1", n)
	}

	// The day passes and the bucket is full again.
	f.ck.add(25 * time.Hour)
	f.makeSession(A.Tenant, A.User).do("PUT", "/account/cleanup", alternate(1)).want(200, "")
}

// A full day bounds the row and never the request (13.2, caps.MaxAuditRows): signing in, proving oneself, being refused and
// signing out all answer as on any day, their rows stay out of the trail, one note each says so, and tenant B's trail is as ever.
// Mutation: write login.ok, reauth.ok, reauth.failed or logout past the bound, or refuse the request for a full day.
func TestAFullDayOfAuditRowsRefusesNothing(t *testing.T) {
	f := newFrig(t, frigOpts{})
	A, B := f.env.A, f.env.B
	actions := []string{"login.ok", "reauth.ok", "reauth.failed", "logout"}
	for _, action := range actions {
		f.env.Exec(t, `INSERT INTO ctrlz.tenant_audit_log (tenant_id, user_id, action, ip)
SELECT $1::uuid, $2::uuid, $3::text, '198.51.100.20'::inet FROM generate_series(1, $4::int)`, A.Tenant, A.User, action, caps.MaxAuditRowsNewAddress)
	}
	a, b := f.client(), f.client()
	a.mustLogin(A.Phone, pwA)
	for range 3 {
		a.reauthPassword(pwA).want(204, "")
	}
	a.reauthPassword("wrong-password-1").want(401, "invalid_credentials")
	a.post("/auth/logout", nil).want(204, "")
	b.mustLogin(B.Phone, pwB)
	b.reauthPassword(pwB).want(204, "")
	for _, action := range actions {
		if n := f.auditRows(A.Tenant, action); n != caps.MaxAuditRowsNewAddress {
			t.Errorf("%d %s rows, want the %d of the full day", n, action, caps.MaxAuditRowsNewAddress)
		}
		if n := f.count(`SELECT count(*) FROM ctrlz.tenant_audit_log WHERE tenant_id = $1 AND action = 'audit.rows_left_out' AND params->>'of' = $2`,
			A.Tenant, action); n != 1 {
			t.Errorf("%d notes that %s rows are left out, want 1", n, action)
		}
	}
	if f.auditRows(B.Tenant, "login.ok") != 1 || f.auditRows(B.Tenant, "reauth.ok") != 1 || f.auditRows(B.Tenant, "audit.rows_left_out") != 0 {
		t.Errorf("tenant B's trail followed tenant A's day: %d login.ok, %d reauth.ok, %d notes",
			f.auditRows(B.Tenant, "login.ok"), f.auditRows(B.Tenant, "reauth.ok"), f.auditRows(B.Tenant, "audit.rows_left_out"))
	}
}

// A call that changes nothing writes no row: a repeat of the settings or of a name, and the repeats of the security actions that no
// day class may count (Enforce, the passkey review). Each tenant's rows are counted on its own.
func TestARepeatThatChangesNothingWritesNoAuditRow(t *testing.T) {
	f := newFrig(t, frigOpts{passkey: true})
	A, B := f.env.A, f.env.B
	a, b := f.client(), f.client()
	a.mustLogin(A.Phone, pwA)
	b.mustLogin(B.Phone, pwB)
	rows := func(tenant uuid.UUID, action string, want int, after string) {
		t.Helper()
		if n := f.auditRows(tenant, action); n != want {
			t.Errorf("%d %s rows after %s, want %d", n, action, after, want)
		}
	}

	// Mutation: write the row without asking whether the statement moved anything.
	month := map[string]any{"client_days": 30, "ip_days": nil}
	a.do("PUT", "/account/cleanup", month).want(200, "")
	a.do("PUT", "/account/cleanup", month).want(200, "")
	rows(A.Tenant, "cleanup.settings", 1, "the same settings twice")
	a.do("PUT", "/account/cleanup", map[string]any{"client_days": 30, "ip_days": 30}).want(200, "")
	rows(A.Tenant, "cleanup.settings", 2, "a change of the second value alone")
	b.do("PUT", "/account/cleanup", month).want(200, "")
	rows(B.Tenant, "cleanup.settings", 1, "tenant B's first change")

	a.reauthPassword(pwA).want(204, "")
	var added struct {
		Passkey pkRow `json:"passkey"`
	}
	a.addPasskey(passkeytest.New(pkOrigin, pkRP)).want(201, "").json(&added)
	for range 2 {
		var out pkRow
		a.do("PATCH", "/account/passkeys/"+added.Passkey.ID, map[string]any{"name": "Laptop"}).want(200, "").json(&out)
		if out.Name != "Laptop" || out.ID != added.Passkey.ID {
			t.Fatalf("rename answered %+v", out)
		}
	}
	rows(A.Tenant, "passkey.rename", 1, "the same name twice")
	b.do("PATCH", "/account/passkeys/"+added.Passkey.ID, map[string]any{"name": "mine"}).want(404, "not_found")
	rows(B.Tenant, "passkey.rename", 0, "another tenant's passkey")

	f.ck.add(time.Minute)
	a.reauthPassword(pwA).want(204, "")
	for _, step := range []struct {
		on   bool
		want int
	}{{true, 1}, {true, 1}, {false, 2}, {false, 2}} {
		a.do("PUT", "/account/passkey-enforcement", map[string]any{"enabled": step.on}).want(200, "")
		rows(A.Tenant, "passkey.enforce", step.want, "enforcement set")
	}

	f.ck.add(time.Minute)
	a.post("/account/passkeys/review", nil).want(204, "")
	rows(A.Tenant, "passkey.review", 0, "a review that nothing asked for")
	f.env.Exec(t, `UPDATE ctrlz.users SET passkey_review_at = now() WHERE id = $1`, A.User)
	a.post("/account/passkeys/review", nil).want(204, "")
	a.post("/account/passkeys/review", nil).want(204, "")
	rows(A.Tenant, "passkey.review", 1, "one review asked for and two confirmations")
	rows(B.Tenant, "passkey.review", 0, "nothing of tenant B")
}

// Revoking a revoked share link answers as the first time did and writes nothing more (revoke is a security action, so no day class
// counts it), and another tenant's session cannot reach the link.
func TestRevokingARevokedShareLinkWritesNoSecondRow(t *testing.T) {
	r := newLinkRig(t)
	f := r.f
	link := r.share(map[string]any{})
	path := "/endpoints/" + r.ep.ID.String() + "/share-links/" + link.Link.ID.String()
	b := f.makeSession(f.env.B.Tenant, f.env.B.User)
	b.do("DELETE", path, nil).want(404, "not_found")
	for range 3 {
		r.a.do("DELETE", path, nil).want(204, "")
	}
	// Mutation: let the revoke statement answer a revoked link as a change (revoked_at = COALESCE(revoked_at, now())).
	if n := f.auditRows(f.env.A.Tenant, "share_link.revoke"); n != 1 {
		t.Errorf("%d share_link.revoke rows after three revokes, want 1", n)
	}
	if n := f.auditRows(f.env.B.Tenant, "share_link.revoke"); n != 0 {
		t.Errorf("tenant B has %d rows", n)
	}
}
