package endpoints_test

import (
	"strings"
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/endpoints"
)

// A claim never holds a node's DNS_IP or FREE_IP (P3 4.6 "Node and panel addresses", p4-nodes 7.6 Order, PERF-r1-10): a press from such an
// address is refused, an admin range that contains one is refused, and a node that takes an address a claim holds is refused by the
// database, in either order. These tests need Postgres and run on GitHub.

// The fixture seeds nodes at slots 1 and 2, and ctrlz.nodes allows slots 1 to 4 (nodes_slot_range), so these tests use slots 3 and 4 and free a
// slot with dropNodeAt before they reuse it. A slot outside the range makes the insert fail on the range and not on the guard, and a test that
// expects a refusal would then pass for the wrong reason.

// addNodeAt inserts a node with the given advertised dns address and, when free is not empty, a free pair, as the test owner. The error
// is returned so that a test can tell the trigger's refusal.
func (f *fx) addNodeAt(slot int, dns, free string) error {
	if free == "" {
		return f.db.Exec(f.ctx, `INSERT INTO ctrlz.nodes (slot, name, status, dns_advertised_ip) VALUES ($1, $2, 'active', $3::inet)`,
			slot, "guard-"+dns, dns)
	}
	return f.db.Exec(f.ctx, `INSERT INTO ctrlz.nodes (slot, name, status, dns_advertised_ip, free_bind_ip, free_advertised_ip)
VALUES ($1, $2, 'active', $3::inet, '10.0.0.77', $4::inet)`, slot, "guard-"+dns, dns, free)
}

// dropNodeAt removes the node of a slot, which the guard tests made and nothing refers to.
func (f *fx) dropNodeAt(t *testing.T, slot int) {
	t.Helper()
	f.exec(t, `DELETE FROM ctrlz.nodes WHERE slot = $1`, slot)
}

// adminRange calls the admin range function as the owner and returns its outcome.
func (f *fx) adminRange(t *testing.T, endpoint any, cidr string) string {
	t.Helper()
	var out string
	f.scan(t, `SELECT outcome FROM ctrlz_fn.ip_claim_admin_add($1, $2::cidr, gen_random_uuid())`, []any{endpoint, cidr}, &out)
	return out
}

func TestPressFromANodeAddressIsRefused(t *testing.T) {
	f := newFx(t)
	f.withLinks(t)
	a, aLink := f.plain(t, f.A.Tenant, f.A.Profile, "home")
	b, bLink := f.plain(t, f.B.Tenant, f.B.Profile, "office")
	f.exec(t, `UPDATE ctrlz.tenant_entitlements SET max_ip_claims = 20 WHERE tenant_id IN ($1, $2)`, f.A.Tenant, f.B.Tenant)
	if err := f.addNodeAt(3, "93.184.240.1", "93.184.240.2"); err != nil {
		t.Fatal(err)
	}
	if err := f.addNodeAt(4, "2001:db8:240::53", ""); err != nil {
		t.Fatal(err)
	}
	base := f.count(t, `SELECT count(*) FROM ctrlz.ip_claims`)

	// Both tenants, the dns address and the free address of one node, and an IPv6 address of another: refused alike, with the answer a
	// press from any other unusable address gets, so it names nobody, and nothing is written.
	for _, c := range []struct{ link, addr, what string }{
		{aLink, "93.184.240.1", "tenant A from a dns address"},
		{bLink, "93.184.240.1", "tenant B from a dns address"},
		{aLink, "93.184.240.2", "tenant A from a free address"},
		{bLink, "93.184.240.2", "tenant B from a free address"},
		{aLink, "2001:db8:240::53", "tenant A from an IPv6 node address"},
		{bLink, "2001:db8:240::53", "tenant B from an IPv6 node address"},
	} {
		_, err := f.press(t, c.link, c.addr)
		if refusal(t, err).Kind != endpoints.KindIPUnavailable {
			t.Errorf("%s: %v, want ip_unavailable", c.what, err)
		}
	}
	if got := f.count(t, `SELECT count(*) FROM ctrlz.ip_claims`); got != base {
		t.Fatalf("the refused presses wrote %d claim rows", got-base)
	}

	// The next address is nobody's, and the press still works: the refusal is the node address and not the Endpoint.
	if out, err := f.press(t, aLink, "93.184.240.3"); err != nil || out.Outcome != "linked" {
		t.Fatalf("a press from a neighbour of a node address: %+v, %v", out, err)
	}

	// Slot 4 is free again for the inserts below.
	f.dropNodeAt(t, 4)

	// The reverse order: the claim is there, a node may not take its address, the dns role and the free role alike, by insert and by
	// update, and the refusal is the database's. An address next to it, and a node that keeps the address it has, are fine.
	for _, addr := range []string{"93.184.240.3"} {
		if err := f.addNodeAt(4, addr, ""); err == nil || !strings.Contains(err.Error(), "never inside a claim") {
			t.Errorf("a node inserted on a claimed dns address %s: %v", addr, err)
		}
		if err := f.addNodeAt(4, "93.184.240.50", addr); err == nil || !strings.Contains(err.Error(), "never inside a claim") {
			t.Errorf("a node inserted on a claimed free address %s: %v", addr, err)
		}
		if err := f.db.Exec(f.ctx, `UPDATE ctrlz.nodes SET dns_advertised_ip = $1::inet WHERE name = 'guard-93.184.240.1'`, addr); err == nil || !strings.Contains(err.Error(), "never inside a claim") {
			t.Errorf("a node moved onto a claimed dns address %s: %v", addr, err)
		}
		if err := f.db.Exec(f.ctx, `UPDATE ctrlz.nodes SET free_advertised_ip = $1::inet WHERE name = 'guard-93.184.240.1'`, addr); err == nil || !strings.Contains(err.Error(), "never inside a claim") {
			t.Errorf("a node moved its free address onto a claimed address %s: %v", addr, err)
		}
	}
	if got := f.count(t, `SELECT count(*) FROM ctrlz.nodes WHERE name = 'guard-93.184.240.3' OR name = 'guard-93.184.240.50'`); got != 0 {
		t.Fatalf("%d refused nodes were written", got)
	}
	if err := f.db.Exec(f.ctx, `UPDATE ctrlz.nodes SET name = 'guard-renamed' WHERE name = 'guard-93.184.240.1'`); err != nil {
		t.Errorf("an update that moves no address: %v", err)
	}
	if err := f.addNodeAt(4, "93.184.240.4", ""); err != nil {
		t.Errorf("a node next to a claim: %v", err)
	}
	f.dropNodeAt(t, 4)

	// A released claim holds nothing, so the address may be a node's: the guard asks the live state and not the history.
	f.exec(t, `UPDATE ctrlz.ip_claims SET state = 'released' WHERE endpoint_id = $1 AND cidr = '93.184.240.3/32'::cidr`, a.ID)
	if err := f.addNodeAt(4, "93.184.240.3", ""); err != nil {
		t.Errorf("a node on the address of a released claim: %v", err)
	}
	// ... and from then on a press from it is the node address again, by either tenant.
	if _, err := f.press(t, bLink, "93.184.240.3"); refusal(t, err).Kind != endpoints.KindIPUnavailable {
		t.Errorf("a press from an address that became a node's: %v", err)
	}
	_ = b
}

// An admin range that contains a node address is refused whoever asks, for a range wider than a /32 and for the /32 itself, and a range
// elsewhere is made as before; an IPv6 range is not a claim at all.
func TestAdminRangeNeverHoldsANodeAddress(t *testing.T) {
	f := newFx(t)
	f.withLinks(t)
	a, aLink := f.plain(t, f.A.Tenant, f.A.Profile, "home")
	b, bLink := f.plain(t, f.B.Tenant, f.B.Profile, "office")
	f.exec(t, `UPDATE ctrlz.tenant_entitlements SET max_ip_claims = 20 WHERE tenant_id IN ($1, $2)`, f.A.Tenant, f.B.Tenant)
	if err := f.addNodeAt(3, "93.184.241.77", "93.184.242.5"); err != nil {
		t.Fatal(err)
	}
	// Both tenants press from inside the ranges first, so the proof of the range is not what refuses it.
	for _, p := range []struct{ link, addr string }{{aLink, "93.184.241.9"}, {aLink, "93.184.242.9"}, {bLink, "93.184.241.10"}, {bLink, "93.184.242.10"}} {
		if out, err := f.press(t, p.link, p.addr); err != nil || out.Outcome != "linked" {
			t.Fatalf("press from %s: %+v %v", p.addr, out, err)
		}
	}
	base := f.count(t, `SELECT count(*) FROM ctrlz.ip_claims`)
	for _, c := range []struct {
		ep   any
		cidr string
		what string
	}{
		{a.ID, "93.184.241.0/24", "a /24 around a dns address, tenant A"},
		{b.ID, "93.184.241.0/24", "a /24 around a dns address, tenant B"},
		{a.ID, "93.184.242.0/24", "a /24 around a free address"},
		{a.ID, "93.184.241.64/26", "a /26 around a dns address"},
		{a.ID, "93.184.241.77/32", "the /32 of a dns address"},
		{b.ID, "93.184.242.5/32", "the /32 of a free address"},
	} {
		if got := f.adminRange(t, c.ep, c.cidr); got != "node_address" {
			t.Errorf("%s: outcome %q, want node_address", c.what, got)
		}
	}
	if got := f.count(t, `SELECT count(*) FROM ctrlz.ip_claims`); got != base {
		t.Fatalf("the refused ranges wrote or released %d rows", got-base)
	}
	if got := f.adminRange(t, a.ID, "2001:db8:241::/48"); got != "unsupported" {
		t.Errorf("an IPv6 range: %q", got)
	}
	// A range on a network with no node address in it is made, so the refusal above is the node and not the Endpoint or the proof.
	if out, err := f.press(t, aLink, "93.184.243.9"); err != nil || out.Outcome != "linked" {
		t.Fatalf("press: %+v %v", out, err)
	}
	if got := f.adminRange(t, a.ID, "93.184.243.0/24"); got != "active" {
		t.Errorf("a range with no node address: %q, want active", got)
	}
	// A node that takes an address inside a range is refused as well: the range is a claim.
	if err := f.addNodeAt(4, "93.184.243.200", ""); err == nil || !strings.Contains(err.Error(), "never inside a claim") {
		t.Errorf("a node inside a range: %v", err)
	}
}

// TestAnOwnClaimLimitAbovePlanAdmitsAnAdminRangeBeyondThePlan is T-336 for ctrlz_fn.ip_claim_admin_add, the second function that reads
// COALESCE(te.max_ip_claims, p.max_ip_claims). The API test of the press covers ip_claim_link only, so a LEAST(own, plan) in this function
// would pass it. A range must absorb at least the one proven claim it stands on, so the count after it is the count before it, and the
// own value shows only while the tenant already holds more claims than its plan: the claims are seeded past the plan, as a plan that was
// lowered after the claims were made leaves them.
//
// The fixture gives each tenant one active claim of its own (catalogtest.SeedTenant), so the live count is read from the database as a
// baseline and the plan and the own value are derived from it, and no literal count is assumed. Each tenant holds base claims. The plan is
// base-2 for both. A has an own limit of base: a /31 over one of its claims absorbs one and makes one, base-1+1 is not above base, and it
// is admitted. With one more claim, past the own value, the next /31 is base+1-1+1, above base, and is refused as quota_exceeded, writing
// and releasing nothing. B holds base claims on the same plan with no own value: base-1+1 is above base-2, so it is refused, and A's own
// value does not reach B.
//
// Mutation: LEAST(own, plan) in ip_claim_admin_add answers quota_exceeded for A's first range. A's own value leaking to B admits B's range.
func TestAnOwnClaimLimitAbovePlanAdmitsAnAdminRangeBeyondThePlan(t *testing.T) {
	f := newFx(t)
	f.withLinks(t)
	a, _ := f.plain(t, f.A.Tenant, f.A.Profile, "home")
	b, _ := f.plain(t, f.B.Tenant, f.B.Profile, "office")
	for _, c := range []string{"198.51.120.1/32", "198.51.121.1/32", "198.51.122.1/32"} {
		f.seedClaim(t, f.A.Tenant, a.ID, c, "link")
	}
	for _, c := range []string{"198.51.130.1/32", "198.51.131.1/32", "198.51.132.1/32"} {
		f.seedClaim(t, f.B.Tenant, b.ID, c, "link")
	}
	live := func(tenant any) int {
		return f.count(t, `SELECT count(*) FROM ctrlz.ip_claims WHERE tenant_id = $1 AND state <> 'released'`, tenant)
	}
	base := live(f.A.Tenant)
	if base < 4 || live(f.B.Tenant) != base {
		t.Fatalf("live claims A %d and B %d, want the same count of at least the three seeded", base, live(f.B.Tenant))
	}
	f.exec(t, `UPDATE ctrlz.plans SET max_ip_claims = $3 WHERE id IN (SELECT plan_id FROM ctrlz.tenants WHERE id IN ($1, $2))`, f.A.Tenant, f.B.Tenant, base-2)
	f.exec(t, `INSERT INTO ctrlz.tenant_entitlements (tenant_id, max_ip_claims) VALUES ($1, $2) ON CONFLICT (tenant_id) DO UPDATE SET max_ip_claims = $2`, f.A.Tenant, base)
	f.exec(t, `INSERT INTO ctrlz.tenant_entitlements (tenant_id, max_ip_claims) VALUES ($1, NULL) ON CONFLICT (tenant_id) DO UPDATE SET max_ip_claims = NULL`, f.B.Tenant)

	// B first: base claims on a plan of base-2, no own value, so the range that absorbs one is refused and nothing is stored.
	if got := f.adminRange(t, b.ID, "198.51.130.0/31"); got != "quota_exceeded" || live(f.B.Tenant) != base {
		t.Errorf("B's range on its plan: %q with %d live claims, want quota_exceeded and %d", got, live(f.B.Tenant), base)
	}
	// A: the same count and plan, with an own limit of base: the range is admitted, one claim absorbed and one made.
	if got := f.adminRange(t, a.ID, "198.51.120.0/31"); got != "active" || live(f.A.Tenant) != base {
		t.Errorf("A's range beyond its plan: %q with %d live claims, want active and %d", got, live(f.A.Tenant), base)
	}
	// One more claim is one past the own value: the range is refused and the claim it would have absorbed stays.
	f.seedClaim(t, f.A.Tenant, a.ID, "198.51.123.1/32", "link")
	if got := f.adminRange(t, a.ID, "198.51.121.0/31"); got != "quota_exceeded" || live(f.A.Tenant) != base+1 {
		t.Errorf("A's range over its own limit: %q with %d live claims, want quota_exceeded and %d", got, live(f.A.Tenant), base+1)
	}
	if f.count(t, `SELECT count(*) FROM ctrlz.ip_claims WHERE tenant_id = $1 AND cidr = '198.51.121.1/32'::cidr AND state = 'active'`, f.A.Tenant) != 1 {
		t.Error("the refused range released the claim it stood on")
	}
}
