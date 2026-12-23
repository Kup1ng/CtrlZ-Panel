package api

import (
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/authtest/isolation"
)

// The isolation fixtures of the Domain Test routes (docs/specs/p5-analytics.md 10.2, 11.1: "B cannot read A's rows"). The seed gives a tenant no
// finished test, only the queued one that catalogtest.SeedTenant plants so the harness has a row of the table to look for, so Arrange adds one that is done and carries the name of its tenant, which B's own answer shows and A's id must not.

func (e *isoEnv) domainTestFixtures() map[string]isolation.Fixture {
	f := e.f
	var test [2]uuid.UUID
	var name [2]string
	endpoint := func(w isolation.Who) (tenant, ep uuid.UUID) {
		if w == isolation.A {
			return f.env.A.Tenant, f.env.A.Endpoint
		}
		return f.env.B.Tenant, f.env.B.Endpoint
	}
	b := func() *tn { return e.n[isolation.B] }
	base := func(w isolation.Who) {
		tenant, ep := endpoint(w)
		n := e.n[w]
		n.sess = e.session(n, false)
		name[w] = "iso-test-" + strings.ToLower(w.String()) + ".example"
		f.env.Scan(f.t, `INSERT INTO ctrlz.domain_tests (tenant_id, endpoint_id, qname, qtype, state, result)
			VALUES ($1, $2, $3, 1, 'done', '{"action":"block","stage":"rule"}'::jsonb) RETURNING id`, []any{tenant, ep, name[w]}, &test[w])
		n.note(test[w].String())
		n.note(name[w])
	}
	return map[string]isolation.Fixture{
		"getDomainTest": {Effect: isolation.Shows, Status: 200, Arrange: base,
			Sees:        func() []string { return []string{name[isolation.B]} },
			Call:        func() isolation.Result { return result(b().sess.get("/domain-tests/" + test[isolation.B].String())) },
			CrossStatus: 404,
			Cross:       func() isolation.Result { return result(b().sess.get("/domain-tests/" + test[isolation.A].String())) }},
		// The two places the route takes a row id: B's own session with A's Endpoint is a 404 and writes nothing for either tenant.
		"createDomainTest": {Effect: isolation.Changes, Status: 202, Arrange: base,
			Call: func() isolation.Result {
				return result(b().sess.post("/domain-tests", map[string]any{"endpoint_id": f.env.B.Endpoint.String(), "domain": "created-by-b.example", "qtype": "A"}))
			},
			CrossStatus: 404,
			Cross: func() isolation.Result {
				return result(b().sess.post("/domain-tests", map[string]any{"endpoint_id": f.env.A.Endpoint.String(), "domain": "created-by-b.example", "qtype": "A"}))
			}},
	}
}

// TestDomainTestRoutesRunTheTwoRunningCapAndTheEndings drives the route's own rules on a real tenant: two tests are accepted, the third is 409
// test_running, a test still queued after 5 seconds reads as failed with no_node and no longer counts, a result row reads back whole, and a
// name that is an address or a wildcard is a field error.
func TestDomainTestRoutesRunTheTwoRunningCapAndTheEndings(t *testing.T) {
	f := newFrig(t, frigOpts{})
	// The seed plants one queued test per tenant; it would be the first of the two running tests this one counts.
	f.env.Exec(t, `DELETE FROM ctrlz.domain_tests`)
	a := f.makeSession(f.env.A.Tenant, f.env.A.User)
	ep := f.env.A.Endpoint.String()
	post := func(domain string) *resp {
		return a.post("/domain-tests", map[string]any{"endpoint_id": ep, "domain": domain, "qtype": "AAAA"})
	}
	var first, second struct {
		Id string `json:"id"`
	}
	post("Example.COM.").want(202, "").json(&first)
	post("example.org").want(202, "").json(&second)
	post("example.net").want(409, "test_running")
	post("127.0.0.1").want(422, "validation_failed")
	post("*.example.com").want(422, "validation_failed")

	var got struct {
		State, Domain, Qtype string
	}
	a.get("/domain-tests/"+first.Id).want(200, "").json(&got)
	if got.State != "queued" || got.Domain != "example.com" || got.Qtype != "AAAA" {
		t.Fatalf("a queued test reads %+v", got)
	}
	// Six seconds on, with no node having sent it, the first reads as ended and frees its place.
	f.env.Exec(t, `UPDATE ctrlz.domain_tests SET created_at = now() - interval '6 seconds' WHERE id = $1`, first.Id)
	var ended struct {
		State, Error string
	}
	a.get("/domain-tests/"+first.Id).want(200, "").json(&ended)
	if ended.State != "failed" || ended.Error != "no_node" {
		t.Fatalf("an unsent test after 6 s reads %+v", ended)
	}
	post("example.net").want(202, "")
	// A sent test ends with timeout after 10 seconds.
	f.env.Exec(t, `UPDATE ctrlz.domain_tests SET state = 'sent', created_at = now() - interval '11 seconds' WHERE id = $1`, second.Id)
	a.get("/domain-tests/"+second.Id).want(200, "").json(&ended)
	if ended.State != "failed" || ended.Error != "timeout" {
		t.Fatalf("a sent test after 11 s reads %+v", ended)
	}
}
