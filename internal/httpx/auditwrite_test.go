package httpx_test

import (
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/Kup1ng/CtrlZ-Panel/api"
	"github.com/Kup1ng/CtrlZ-Panel/internal/admission"
	"github.com/Kup1ng/CtrlZ-Panel/internal/apispec"
	"github.com/Kup1ng/CtrlZ-Panel/internal/httpx"
	"github.com/Kup1ng/CtrlZ-Panel/internal/ratelimit"
)

// The day bound of the writes that leave an audit row (p1-auth 14.1, DOS-5), over the real document and the real pipeline: 200 a day
// for one tenant across its sessions and across the four routes, a bound of its own for every tenant, and no security action in it.
// The resolver is a fake (a cookie "tenanta-7" is session 7 of tenanta); the rows themselves are the flow test's of internal/api.
func TestTheAuditWritesOfOneTenantShareADayBoundAndSecurityActionsAreNotInIt(t *testing.T) {
	ops, err := apispec.Parse(api.Tenant(), ratelimit.Tenant)
	if err != nil {
		t.Fatal(err)
	}
	var named []string
	for _, op := range ops {
		if op.Also == ratelimit.AuditWrite {
			named = append(named, op.ID)
		}
	}
	slices.Sort(named)
	// Mutation: put audit-write on a revoke, a sign-out, a passkey delete or another security action.
	if want := []string{"patchApiToken", "renamePasskey", "setCleanup", "setRetention"}; !slices.Equal(named, want) {
		t.Fatalf("the operations of audit-write are %v, want %v", named, want)
	}

	adm, err := admission.New(admission.Config{Dir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	// The clock stands still, so no bucket refills during the test.
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	pl := &httpx.Pipeline{
		Log: slog.New(slog.DiscardHandler), Service: ratelimit.Tenant, Ops: ops, Doc: api.Tenant(), BaseURL: "/api/v1",
		Limiter:  ratelimit.New(ratelimit.Config{Service: ratelimit.Tenant, LocalOnly: true, Now: func() time.Time { return now }}),
		Resolver: &sessionResolver{}, Host: want, StepUps: noStepUps{}, Admission: adm,
		Bearer: func(*http.Request, apispec.Operation) (string, bool) { return "", false },
	}
	built, err := pl.Build()
	if err != nil {
		t.Fatal(err)
	}
	ok := func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }
	m := built.Router.With(built.PerOp)
	m.Put("/v1/account/cleanup", ok)
	m.Put("/v1/account/retention", ok)
	m.Patch("/v1/account/passkeys/{id}", ok)
	m.Patch("/v1/api-tokens/{tid}", ok)
	m.Delete("/v1/api-tokens/{tid}", ok)
	m.Delete("/v1/account/sessions/{id}", ok)
	m.Delete("/v1/endpoints/{id}/share-links/{sid}", ok)
	root := chi.NewRouter()
	root.Mount("/api", built.Router)

	const id = "0190a000-0000-7000-8000-000000000001"
	type call struct{ method, path, body string }
	writes := []call{
		{"PUT", "/api/v1/account/cleanup", `{"client_days":30,"ip_days":null}`},
		{"PUT", "/api/v1/account/retention", `{"raw_days":7,"aggregate_months":3,"confirm":true}`},
		{"PATCH", "/api/v1/account/passkeys/" + id, `{"name":"Laptop"}`},
		{"PATCH", "/api/v1/api-tokens/" + id, `{"name":"ci"}`},
	}
	send := func(tenant string, session int, c call) *httptest.ResponseRecorder {
		var r *http.Request
		if c.body == "" {
			r = httptest.NewRequest(c.method, c.path, nil)
		} else {
			r = httptest.NewRequest(c.method, c.path, strings.NewReader(c.body))
			r.Header.Set("Content-Type", "application/json")
		}
		r.Host = host
		r.AddCookie(&http.Cookie{Name: "sid", Value: tenant + "-" + strconv.Itoa(session)})
		return serve(root, r)
	}

	// Mutation: key the class on the session, or charge it to one route only: every request here comes from a session of its own,
	// and the four routes take turns, so only a bound of the tenant over all four stops the 201st.
	for i := range 200 {
		c := writes[i%len(writes)]
		if w := send("tenanta", i, c); w.Code != http.StatusNoContent {
			t.Fatalf("write %d (%s %s) = %d %s", i+1, c.method, c.path, w.Code, w.Body)
		}
	}
	for i, c := range writes {
		w := send("tenanta", 200+i, c)
		if w.Code != http.StatusTooManyRequests || !strings.Contains(w.Body.String(), `"rate_limited"`) || w.Header().Get("Retry-After") == "" {
			t.Errorf("%s %s past the day = %d %s (Retry-After %q), want 429 rate_limited", c.method, c.path, w.Code, w.Body, w.Header().Get("Retry-After"))
		}
	}
	// Mutation: a bucket for the whole service: tenant B has spent nothing and is served on every route.
	for i, c := range writes {
		if w := send("tenantb", i, c); w.Code != http.StatusNoContent {
			t.Errorf("tenant B, %s %s = %d %s", c.method, c.path, w.Code, w.Body)
		}
	}
	// The owner of the tenant whose day is spent can still shut a thief out.
	for i, c := range []call{
		{"DELETE", "/api/v1/api-tokens/" + id, ""},
		{"DELETE", "/api/v1/account/sessions/" + id, ""},
		{"DELETE", "/api/v1/endpoints/" + id + "/share-links/" + id, ""},
	} {
		if w := send("tenanta", 300+i, c); w.Code != http.StatusNoContent {
			t.Errorf("security action %s %s with the day spent = %d %s", c.method, c.path, w.Code, w.Body)
		}
	}
}
