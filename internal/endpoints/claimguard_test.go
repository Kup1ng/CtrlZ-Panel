package endpoints_test

import (
	"strings"
	"testing"

	"github.com/google/uuid"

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

// adminRange calls the admin range function the way the P7 route will, as ctrlz_admin inside the transaction of the account that owns the
// Endpoint (store.WithTenant of that account), and returns its outcome. The function is a tenant function since 0176 (CLAIMOWN), so it needs
// the setting; the tenant is read from the Endpoint as the owner, and a test that is about the setting itself calls adminRangeAs.
func (f *fx) adminRange(t *testing.T, endpoint any, cidr string) string {
	t.Helper()
	var tenant uuid.UUID
	f.scan(t, `SELECT tenant_id FROM ctrlz.endpoints WHERE id = $1`, []any{endpoint}, &tenant)
	return f.adminRangeAs(t, tenant, endpoint, cidr)
}

// adminRangeAs is adminRange for an account the caller names: ctrlz_admin, one transaction, ctrlz.tenant_id set transaction-locally as
// WithTenant does (skipped for uuid.Nil, which means no setting), the call, the commit. It returns "" when the function returns no row.
func (f *fx) adminRangeAs(t *testing.T, tenant uuid.UUID, endpoint any, cidr string) string {
	t.Helper()
	conn, err := f.db.Conn(f.ctx, "ctrlz_admin")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(f.ctx)
	tx, err := conn.Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(f.ctx)
	if tenant != uuid.Nil {
		if _, err := tx.Exec(f.ctx, `SELECT pg_catalog.set_config('ctrlz.tenant_id', $1, true)`, tenant.String()); err != nil {
			t.Fatal(err)
		}
	}
	var out string
	// No row reads as "" in SQL, so the test needs no driver error value (database access stays in internal/store, TestPgxOnlyWhereItBelongs).
	err = tx.QueryRow(f.ctx, `SELECT coalesce((SELECT outcome FROM ctrlz_fn.ip_claim_admin_add($1, $2::cidr, gen_random_uuid()) LIMIT 1), '')`, endpoint, cidr).Scan(&out)
	if err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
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
// The last case raises the plan above A's count and keeps A's own limit below it (CLAIMOWN-1): A's range is refused on the own value, which
// GREATEST(own, plan) or a plan-wins variant would admit, and B, with no own value, is admitted on the plan.
//
// Mutation: LEAST(own, plan) in ip_claim_admin_add answers quota_exceeded for A's first range. A's own value leaking to B admits B's range.
// GREATEST(own, plan) or the plan alone admits A's range in the last case.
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
	// CLAIMOWN-1: an own value below the plan counts too. The plan is raised so it would admit A's next range (base+1 claims against
	// base+10) while A's own limit of base refuses it, so the own value decides in both directions: a GREATEST(own, plan) or a variant in
	// which the plan wins admits it. B has no own value and now stands on the raised plan, so its range is admitted: the plan still decides
	// where there is no own value.
	f.exec(t, `UPDATE ctrlz.plans SET max_ip_claims = $3 WHERE id IN (SELECT plan_id FROM ctrlz.tenants WHERE id IN ($1, $2))`, f.A.Tenant, f.B.Tenant, base+10)
	if got := f.adminRange(t, a.ID, "198.51.122.0/31"); got != "quota_exceeded" || live(f.A.Tenant) != base+1 {
		t.Errorf("A's range with an own limit below the plan: %q with %d live claims, want quota_exceeded and %d", got, live(f.A.Tenant), base+1)
	}
	if got := f.adminRange(t, b.ID, "198.51.131.0/31"); got != "active" || live(f.B.Tenant) != base {
		t.Errorf("B's range on the raised plan with no own value: %q with %d live claims, want active and %d", got, live(f.B.Tenant), base)
	}
}

// TestAdminRangeActsForTheTenantOfTheTransaction is CLAIMOWN (0176, D160): ctrlz_fn.ip_claim_admin_add is a tenant function, so a range is
// written for the account whose transaction is open and for no other. Two tenants, each with one proven press inside its own /24:
//
//	(b) B's transaction naming A's Endpoint finds no Endpoint, and nothing of A or B changes;
//	(c) a second cross-Endpoint refusal under the other account's setting, with the limits set the other way round (A far above the plan, B's
//	    plan below its count): A's transaction naming B's Endpoint is refused not_found by the Endpoint predicate, before any limit is read,
//	    so this case proves the predicate and not the limits, and nothing is written. That A's own limit does not reach B's limit is shown
//	    by TestAnOwnClaimLimitAbovePlanAdmitsAnAdminRangeBeyondThePlan (B refused quota_exceeded on the same plan); do not drop that test
//	    on the strength of this one;
//	(d) no setting at all returns no row and writes nothing, so a call that forgot WithTenant fails closed and does not guess a tenant;
//	(e) the control, A's own range under A's setting, is active and queues the one outbox row of A, so the refusals above are not a setup that
//	    fails every call.
//
// Mutations killed: an Endpoint lookup without e.tenant_id = v_tenant (the call in (b) and (c) names an Endpoint of the other account and
// answers something else than not_found, or writes), and a NULL-tenant branch that falls through instead of returning (the call in (d)
// answers not_found where no row is wanted). On the code of 0130 (no setting read, the Endpoint's tenant used) (b) answers active or
// quota_exceeded for the other account's Endpoint and the setting-less call in (d) answers a row.
func TestAdminRangeActsForTheTenantOfTheTransaction(t *testing.T) {
	f := newFx(t)
	f.withLinks(t)
	a, aLink := f.plain(t, f.A.Tenant, f.A.Profile, "home")
	b, bLink := f.plain(t, f.B.Tenant, f.B.Profile, "office")
	f.exec(t, `UPDATE ctrlz.tenant_entitlements SET max_ip_claims = 20 WHERE tenant_id IN ($1, $2)`, f.A.Tenant, f.B.Tenant)
	for _, p := range []struct{ link, addr string }{{aLink, "93.184.250.9"}, {bLink, "93.184.251.9"}} {
		if out, err := f.press(t, p.link, p.addr); err != nil || out.Outcome != "linked" {
			t.Fatalf("press from %s: %+v %v", p.addr, out, err)
		}
	}
	// What a range would change: the claims and the outbox of each account.
	type state struct{ aClaims, bClaims, aOutbox, bOutbox int }
	read := func() state {
		return state{
			f.count(t, `SELECT count(*) FROM ctrlz.ip_claims WHERE tenant_id = $1`, f.A.Tenant),
			f.count(t, `SELECT count(*) FROM ctrlz.ip_claims WHERE tenant_id = $1`, f.B.Tenant),
			f.count(t, `SELECT count(*) FROM ctrlz.policy_outbox WHERE tenant_id = $1`, f.A.Tenant),
			f.count(t, `SELECT count(*) FROM ctrlz.policy_outbox WHERE tenant_id = $1`, f.B.Tenant),
		}
	}
	unchanged := func(what string, before state) {
		t.Helper()
		if got := read(); got != before {
			t.Errorf("%s wrote: %+v, was %+v", what, got, before)
		}
	}
	before := read()

	// (b) B's setting, A's Endpoint and A's own /24.
	if got := f.adminRangeAs(t, f.B.Tenant, a.ID, "93.184.250.0/24"); got != "not_found" {
		t.Errorf("B's transaction on A's Endpoint: %q, want not_found", got)
	}
	unchanged("B's transaction on A's Endpoint", before)

	// (c) A's own limit far above the plan, B's plan below B's count and no own value for B.
	live := f.count(t, `SELECT count(*) FROM ctrlz.ip_claims WHERE tenant_id = $1 AND state <> 'released'`, f.B.Tenant)
	if live < 2 {
		t.Fatalf("B holds %d live claims, want the seeded claim and the press at least", live)
	}
	f.exec(t, `UPDATE ctrlz.plans SET max_ip_claims = $3 WHERE id IN (SELECT plan_id FROM ctrlz.tenants WHERE id IN ($1, $2))`, f.A.Tenant, f.B.Tenant, live-1)
	f.exec(t, `INSERT INTO ctrlz.tenant_entitlements (tenant_id, max_ip_claims) VALUES ($1, $2) ON CONFLICT (tenant_id) DO UPDATE SET max_ip_claims = $2`, f.A.Tenant, live+50)
	f.exec(t, `INSERT INTO ctrlz.tenant_entitlements (tenant_id, max_ip_claims) VALUES ($1, NULL) ON CONFLICT (tenant_id) DO UPDATE SET max_ip_claims = NULL`, f.B.Tenant)
	if got := f.adminRangeAs(t, f.A.Tenant, b.ID, "93.184.251.0/24"); got != "not_found" {
		t.Errorf("A's transaction on B's Endpoint: %q, want not_found", got)
	}
	unchanged("A's transaction on B's Endpoint", before)

	// (d) No setting: no row, nothing written.
	if got := f.adminRangeAs(t, uuid.Nil, a.ID, "93.184.250.0/24"); got != "" {
		t.Errorf("a call with no tenant setting answered %q, want no row", got)
	}
	unchanged("a call with no tenant setting", before)

	// (e) The control: A's own range under A's setting is made, and queues A's outbox row and none of B's.
	if got := f.adminRangeAs(t, f.A.Tenant, a.ID, "93.184.250.0/24"); got != "active" {
		t.Fatalf("A's range on A's Endpoint: %q, want active", got)
	}
	after := read()
	if after.aOutbox != before.aOutbox+1 || after.bOutbox != before.bOutbox || after.bClaims != before.bClaims {
		t.Errorf("the control changed %+v from %+v, want one more outbox row of A and nothing of B", after, before)
	}
}

// TestARangeOfADeletingAccountDoesNotKeepAPressOut is the P3 gate's T-402-claims-1 (migration 0203): a range support made for A stays
// active until A is purged, and until then it answered `unavailable` to everybody else on that network. While A lives B is refused, and
// once A is deleting B's press moves the address, A's range is released and A's nodes are told. A's notice names the range that is gone
// and not B's address, which a deletion that is undone would otherwise let A read. Mutations: 0130's body run again (B is refused for
// good), the status test dropped from the branch (the first press of B would take a living account's range), the moved notice written
// with the presser's address (the notice of the range is missing, or A's rows hold B's address).
func TestARangeOfADeletingAccountDoesNotKeepAPressOut(t *testing.T) {
	f := newFx(t)
	f.withLinks(t)
	_, aLink := f.plain(t, f.A.Tenant, f.A.Profile, "home")
	bEp, bLink := f.plain(t, f.B.Tenant, f.B.Profile, "office")
	f.exec(t, `UPDATE ctrlz.tenant_entitlements SET max_ip_claims = 20 WHERE tenant_id IN ($1, $2)`, f.A.Tenant, f.B.Tenant)
	if _, err := f.press(t, aLink, "93.184.250.7"); err != nil {
		t.Fatal(err)
	}
	var aEp uuid.UUID
	f.scan(t, `SELECT endpoint_id FROM ctrlz.ip_claims WHERE tenant_id = $1 AND cidr = '93.184.250.7/32'`, []any{f.A.Tenant}, &aEp)
	if out := f.adminRange(t, aEp, "93.184.250.0/24"); out != "active" {
		t.Fatalf("the range was not made: %s", out)
	}
	_, err := f.press(t, bLink, "93.184.250.9")
	if refusal(t, err).Kind != endpoints.KindIPUnavailable {
		t.Fatalf("a press into a living account's range: %v, want ip_unavailable", err)
	}

	f.exec(t, `UPDATE ctrlz.tenants SET status = 'deleting' WHERE id = $1`, f.A.Tenant)
	f.exec(t, `DELETE FROM ctrlz.policy_outbox`)
	out, err := f.press(t, bLink, "93.184.250.9")
	if err != nil || out.Outcome != "linked" {
		t.Fatalf("a press into a deleting account's range: %+v, %v, want linked", out, err)
	}
	if n := f.count(t, `SELECT count(*) FROM ctrlz.ip_claims WHERE tenant_id = $1 AND cidr = '93.184.250.0/24' AND state = 'released'`, f.A.Tenant); n != 1 {
		t.Errorf("A's range was not released: %d", n)
	}
	if n := f.count(t, `SELECT count(*) FROM ctrlz.ip_claims WHERE tenant_id = $1 AND endpoint_id = $2 AND cidr = '93.184.250.9/32' AND state = 'active'`, f.B.Tenant, bEp.ID); n != 1 {
		t.Errorf("B holds %d claims of the address, want one", n)
	}
	if n := f.count(t, `SELECT count(*) FROM ctrlz.policy_outbox WHERE tenant_id = $1 AND aggregate_type = 'endpoint_set'`, f.A.Tenant); n != 1 {
		t.Errorf("%d marks for A, want one: its nodes keep serving the range", n)
	}
	if n := f.count(t, `SELECT count(*) FROM ctrlz.notifications WHERE tenant_id = $1 AND kind = 'claim_range_released' AND params ->> 'cidr' = '93.184.250.0/24'`, f.A.Tenant); n != 1 {
		t.Errorf("%d notices of the released range, want one", n)
	}
	if n := f.count(t, `SELECT count(*) FROM ctrlz.notifications WHERE tenant_id = $1 AND (kind = 'ip_claim_moved' OR params::text LIKE '%93.184.250.9%')`, f.A.Tenant); n != 0 {
		t.Errorf("%d notices of A hold B's address or say one address moved, want none", n)
	}
}

// TestARangeOfSupportPassesTheClaimsOfADeletingAccount is migration 0205 (S41-1-1): a press moves one address of a deleting account, so
// its other addresses must not keep the new holder's range out until the purge. A holds .10 and .11 and B has pressed from .10. While A
// lives the range is refused for B; a suspended claim of A refuses it even once A is deleting; then B's range is made, .11 is released as
// displaced and A's nodes are told. Mutations: 0176's body run again (the range is unavailable for good), the status test dropped (the
// living account's address is released), 'suspended' released with 'active' (the suspended case answers active), the outbox insert
// dropped (A's nodes keep serving .11).
func TestARangeOfSupportPassesTheClaimsOfADeletingAccount(t *testing.T) {
	f := newFx(t)
	f.withLinks(t)
	_, aLink := f.plain(t, f.A.Tenant, f.A.Profile, "home")
	bEp, bLink := f.plain(t, f.B.Tenant, f.B.Profile, "office")
	f.exec(t, `UPDATE ctrlz.tenant_entitlements SET max_ip_claims = 20 WHERE tenant_id IN ($1, $2)`, f.A.Tenant, f.B.Tenant)
	for _, p := range []struct{ link, addr string }{{aLink, "93.184.250.10"}, {aLink, "93.184.250.11"}, {bLink, "93.184.250.10"}, {aLink, "93.184.250.12"}} {
		if out, err := f.press(t, p.link, p.addr); err != nil || out.Outcome != "linked" {
			t.Fatalf("press from %s: %+v %v", p.addr, out, err)
		}
	}
	held := func(addr, state string) int {
		return f.count(t, `SELECT count(*) FROM ctrlz.ip_claims WHERE tenant_id = $1 AND cidr = $2::cidr AND state = $3`, f.A.Tenant, addr, state)
	}
	refused := func(what string) {
		t.Helper()
		if got := f.adminRange(t, bEp.ID, "93.184.250.0/24"); got != "unavailable" {
			t.Fatalf("%s: %q, want unavailable", what, got)
		}
		if held("93.184.250.11/32", "active") != 1 {
			t.Fatalf("%s: A's address did not stay", what)
		}
	}
	refused("a living account's address")

	f.exec(t, `UPDATE ctrlz.tenants SET status = 'deleting' WHERE id = $1`, f.A.Tenant)
	f.exec(t, `UPDATE ctrlz.ip_claims SET state = 'suspended' WHERE tenant_id = $1 AND cidr = '93.184.250.12/32'`, f.A.Tenant)
	refused("a suspended claim of a deleting account")
	f.exec(t, `UPDATE ctrlz.ip_claims SET state = 'released' WHERE tenant_id = $1 AND state = 'suspended'`, f.A.Tenant)

	f.exec(t, `DELETE FROM ctrlz.policy_outbox`)
	if got := f.adminRange(t, bEp.ID, "93.184.250.0/24"); got != "active" {
		t.Fatalf("B's range over a deleting account's address: %q, want active", got)
	}
	if n := f.count(t, `SELECT count(*) FROM ctrlz.ip_claims WHERE tenant_id = $1 AND cidr = '93.184.250.11/32' AND state = 'released' AND displaced_at IS NOT NULL`, f.A.Tenant); n != 1 {
		t.Errorf("A's address was not released as displaced: %d", n)
	}
	for _, c := range []struct {
		who    string
		tenant uuid.UUID
	}{{"A", f.A.Tenant}, {"B", f.B.Tenant}} {
		if n := f.count(t, `SELECT count(*) FROM ctrlz.policy_outbox WHERE tenant_id = $1 AND aggregate_type = 'endpoint_set'`, c.tenant); n != 1 {
			t.Errorf("%d marks for %s, want one", n, c.who)
		}
	}
}
