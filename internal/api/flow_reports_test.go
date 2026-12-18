package api

import (
	"strings"
	"testing"
	"time"
)

// T-306 and T-351, two tenants (p7-admin-ops 8.2, 13.1): a false positive or false negative report is stored for the tenant that sent it, with
// the domain it chose to send, and that domain is for the administrator alone. The tenant's own list shows the report and its state and not the
// context; the other tenant's list shows nothing of it, and a report sent by the other tenant never appears in the first one's list.
//
// The admin side of the same rows is internal/adminapi TestFeedbackInboxStatusAndReply, and the contract side (the tenant's FeedbackItem has no
// context member) is internal/apispec TestTheTenantFeedbackListCarriesNoContext.
func TestFalseReportsReachOnlyTheAdmin(t *testing.T) {
	f := newFrig(t, frigOpts{})
	A, B := f.env.A, f.env.B
	a, b := f.makeSession(A.Tenant, A.User), f.makeSession(B.Tenant, B.User)
	f.env.Exec(t, `DELETE FROM ctrlz.feedback_items`)
	next := func() { f.ck.add(2 * time.Second) }

	report := func(c *client, kind, domain string) {
		t.Helper()
		next()
		c.post("/feedback", map[string]any{"kind": kind, "body": "report of " + kind, "context": map[string]any{"domain": domain, "action": "block", "stage": 3}}).want(201, "")
	}
	report(a, "false_positive", "wrongly-blocked.example")
	report(a, "false_negative", "wrongly-allowed.example")
	report(b, "false_positive", "other-tenant.example")

	type list struct {
		Items []struct {
			Kind   string `json:"kind"`
			Status string `json:"status"`
			Body   string `json:"body"`
		} `json:"items"`
	}
	read := func(c *client) (list, string) {
		t.Helper()
		var l list
		res := c.get("/feedback").want(200, "")
		res.json(&l)
		return l, string(res.Body)
	}

	la, rawA := read(a)
	kinds := map[string]bool{}
	for _, it := range la.Items {
		kinds[it.Kind] = true
		if it.Status != "new" {
			t.Errorf("a fresh report is %q", it.Status)
		}
	}
	if len(la.Items) != 2 || !kinds["false_positive"] || !kinds["false_negative"] {
		t.Fatalf("A's list = %+v, want its two reports", la.Items)
	}
	for _, domain := range []string{"wrongly-blocked.example", "wrongly-allowed.example", "other-tenant.example"} {
		if strings.Contains(rawA, domain) {
			t.Errorf("A's list carries the domain %q", domain)
		}
	}
	if strings.Contains(rawA, `"context"`) {
		t.Errorf("A's list carries a context member: %s", rawA)
	}

	lb, rawB := read(b)
	if len(lb.Items) != 1 || lb.Items[0].Kind != "false_positive" || lb.Items[0].Body != "report of false_positive" {
		t.Fatalf("B's list = %+v, want its one report", lb.Items)
	}
	for _, domain := range []string{"wrongly-blocked.example", "wrongly-allowed.example", "other-tenant.example"} {
		if strings.Contains(rawB, domain) {
			t.Errorf("B's list carries the domain %q", domain)
		}
	}

	// The reports are stored whole, each under its own tenant: the context is there for the administrator, and no row names the other tenant.
	for _, c := range []struct {
		tenant any
		domain string
		n      int
	}{{A.Tenant, "wrongly-blocked.example", 1}, {A.Tenant, "wrongly-allowed.example", 1}, {B.Tenant, "other-tenant.example", 1}, {B.Tenant, "wrongly-blocked.example", 0}, {A.Tenant, "other-tenant.example", 0}} {
		if n := f.count(`SELECT count(*) FROM ctrlz.feedback_items WHERE tenant_id = $1 AND context->>'domain' = $2`, c.tenant, c.domain); n != c.n {
			t.Errorf("tenant %v holds %d reports of %s, want %d", c.tenant, n, c.domain, c.n)
		}
	}
}
