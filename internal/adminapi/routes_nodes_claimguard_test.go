package adminapi

import (
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/Kup1ng/CtrlZ-Shared/wire"

	"github.com/Kup1ng/CtrlZ-Panel/internal/httpx"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// A node never takes an address that a tenant's claim holds (P3 4.6 "Node and panel addresses", PERF-r1-10): the route refuses the edit and
// the confirmation with address_claimed, and the answer names no tenant, Endpoint or claim. These tests need Postgres and run on GitHub.

// plantClaim writes a live claim as the test owner. A claim is made by a press of a link or by an admin's range, so a test about
// something else plants one here, in the table the route reads.
func (r *rig) plantClaim(t *testing.T, tenant, endpoint any, cidr, source string) string {
	t.Helper()
	var id string
	r.env.Scan(t, `INSERT INTO ctrlz.ip_claims (tenant_id, endpoint_id, cidr, state, proof_method, proven_at, source)
VALUES ($1, $2, $3::cidr, 'active', $4, now(), $4) RETURNING id::text`, []any{tenant, endpoint, cidr, source}, &id)
	return id
}

// Two tenants hold claims, a range of one and an address of the other; neither the dns address nor the free address of a node may move
// into either, a released claim and an address outside every claim are fine, and a refused edit writes nothing.
func TestPutNodeAddressesRefusesAnAddressInsideAClaim(t *testing.T) {
	r := newRig(t)
	b, _ := r.admin(t)
	r.seedRealNodes(t)
	n := r.addNode(t, 3, "active", "93.184.230.3", "93.184.230.103", "claim-a")
	a, bb := r.env.A, r.env.B
	r.plantClaim(t, a.Tenant, a.Endpoint, "93.184.231.0/24", "admin") // tenant A: a range
	held := r.plantClaim(t, bb.Tenant, bb.Endpoint, "93.184.232.9/32", "link")
	body := func(extra map[string]any) map[string]any {
		m := map[string]any{"dns_advertised_ip": "93.184.230.3", "proxy_advertised_ip": "93.184.230.103"}
		for k, v := range extra {
			m[k] = v
		}
		return m
	}
	dnsNow := func() string {
		var s string
		r.env.Scan(t, `SELECT host(dns_advertised_ip) FROM ctrlz.nodes WHERE id = $1`, []any{n}, &s)
		return s
	}
	freeNow := func() int {
		return r.count(t, `SELECT count(*) FROM ctrlz.nodes WHERE id = $1 AND free_advertised_ip IS NOT NULL`, n)
	}

	// The dns address, inside A's range (any address of it, the edges too) and on B's /32.
	for _, addr := range []string{"93.184.231.77", "93.184.231.0", "93.184.231.255", "93.184.232.9"} {
		resp := b.put("/nodes/"+n+"/addresses", body(map[string]any{"dns_advertised_ip": addr})).want(409, "address_claimed")
		if s := string(resp.Body); strings.Contains(s, a.Tenant.String()) || strings.Contains(s, bb.Tenant.String()) || strings.Contains(s, a.Endpoint.String()) {
			t.Errorf("the refusal names a tenant or an Endpoint: %s", s)
		}
	}
	// The free address, in a range and on an /32 alike.
	b.put("/nodes/"+n+"/addresses", body(map[string]any{"free_bind_ip": "10.0.0.11", "free_advertised_ip": "93.184.231.5"})).want(409, "address_claimed")
	b.put("/nodes/"+n+"/addresses", body(map[string]any{"free_bind_ip": "10.0.0.11", "free_advertised_ip": "93.184.232.9"})).want(409, "address_claimed")
	if dnsNow() != "93.184.230.3" || freeNow() != 0 {
		t.Fatalf("a refused edit wrote: dns %s, free pair set %d", dnsNow(), freeNow())
	}

	// Next to a claim is not inside it: the address one past the range and one before the /32.
	b.put("/nodes/"+n+"/addresses", body(map[string]any{"free_bind_ip": "10.0.0.11", "free_advertised_ip": "93.184.232.8"})).want(200, "")
	b.put("/nodes/"+n+"/addresses", body(map[string]any{"dns_advertised_ip": "93.184.233.1", "free_bind_ip": "10.0.0.11", "free_advertised_ip": "93.184.232.8"})).want(200, "")

	// A released claim holds nothing: the /32 that was refused is now fine, the node moves onto it.
	r.env.Exec(t, `UPDATE ctrlz.ip_claims SET state = 'released' WHERE id = $1`, held)
	b.put("/nodes/"+n+"/addresses", body(map[string]any{"dns_advertised_ip": "93.184.232.9", "free_bind_ip": "10.0.0.11", "free_advertised_ip": "93.184.232.8"})).want(200, "")
	if dnsNow() != "93.184.232.9" {
		t.Fatalf("the dns address after the edit onto a released claim is %s", dnsNow())
	}
}

// An address the edit leaves as it is stays editable though a claim holds it (a claim made before the guard existed): only an address the
// write changes is judged, so a node is never stuck behind a claim it did not move into.
func TestPutNodeAddressesJudgesOnlyAChangedAddress(t *testing.T) {
	r := newRig(t)
	b, _ := r.admin(t)
	r.seedRealNodes(t)
	n := r.addNode(t, 3, "active", "93.184.230.3", "93.184.230.103", "claim-keep")
	// Planted as the owner, which no route can do any more: the state of a database upgraded with such a claim in it.
	r.plantClaim(t, r.env.A.Tenant, r.env.A.Endpoint, "93.184.230.3/32", "link")
	b.put("/nodes/"+n+"/addresses", map[string]any{"dns_advertised_ip": "93.184.230.3", "proxy_advertised_ip": "93.184.230.104"}).want(200, "")
	var proxy string
	r.env.Scan(t, `SELECT host(proxy_advertised_ip) FROM ctrlz.nodes WHERE id = $1`, []any{n}, &proxy)
	if proxy != "93.184.230.104" {
		t.Fatalf("the proxy address after the edit is %s", proxy)
	}
}

// The node is confirmed with addresses its enrolment record holds: one inside a claim of any tenant is refused by name and no node is made.
func TestConfirmRefusesAnAddressInsideAClaim(t *testing.T) {
	r := newRig(t)
	b, _ := r.admin(t)
	r.seedRealNodes(t)
	r.plantClaim(t, r.env.A.Tenant, r.env.A.Endpoint, "93.184.217.0/24", "admin")
	r.plantClaim(t, r.env.B.Tenant, r.env.B.Endpoint, "93.184.218.7/32", "link")

	// The dns address inside A's range.
	id, fp := r.record(t, "claimed-dns", "10.0.0.5", "93.184.217.9", "10.0.0.6", "93.184.219.1")
	b.post("/node-enrollments/"+id+":confirm", map[string]any{"fingerprint": fp, "name": "frankfurt"}).want(409, "address_claimed")
	// The free address on B's /32.
	id, fp = r.recordFree(t, "claimed-free", wire.MinFreeIPNodeVersion, "10.0.0.5", "93.184.219.2", "10.0.0.6", "93.184.219.102", "10.0.0.7", "93.184.218.7")
	b.post("/node-enrollments/"+id+":confirm", map[string]any{"fingerprint": fp, "name": "frankfurt"}).want(409, "address_claimed")
	if got := r.count(t, `SELECT count(*) FROM ctrlz.nodes`); got != 2 {
		t.Fatalf("%d nodes after two refused confirmations, want the 2 seeded", got)
	}
	// An address outside every claim is confirmed as before.
	id, fp = r.record(t, "clear", "10.0.0.5", "93.184.219.3", "10.0.0.6", "93.184.219.103")
	b.post("/node-enrollments/"+id+":confirm", map[string]any{"fingerprint": fp, "name": "frankfurt"}).want(201, "")
}

// A press that commits between the route's question and its write makes the trigger refuse the row: the route answers the same 409 it
// gives when it sees the claim first, and any other error passes through untouched.
func TestClaimRaceIsAddressClaimed(t *testing.T) {
	var he *httpx.Error
	if err := claimRace(store.ErrAddressClaimed); !errors.As(err, &he) || he.Status != http.StatusConflict || he.Code != httpx.CodeAddressClaimed {
		t.Fatalf("the trigger's refusal is %v, want 409 address_claimed", err)
	}
	other := errors.New("other")
	if claimRace(other) != other || claimRace(nil) != nil {
		t.Error("an error that is not the guard's was changed")
	}
}
