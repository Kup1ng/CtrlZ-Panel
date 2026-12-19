package endpoints_test

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/appclock"
	"github.com/Kup1ng/CtrlZ-Panel/internal/claimlink"
	"github.com/Kup1ng/CtrlZ-Panel/internal/endpoints"
	"github.com/Kup1ng/CtrlZ-Panel/internal/keyring"
	"github.com/Kup1ng/CtrlZ-Panel/internal/locations"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// Claims by link (docs/specs/p3-endpoints.md 4.6 and 7.5, D82): the press, the move between tenants, the new link, the limit, the
// toggle and the sweep. These tests need Postgres and run on GitHub.

// seedClaim writes an active, proven /32 claim as the superuser, for the tests that need a claim and not a press. A claim is made by a
// press of a link only, so a test that is about something else plants one here.
func (f *fx) seedClaim(t *testing.T, tenant, endpoint uuid.UUID, cidr, source string) uuid.UUID {
	t.Helper()
	var id uuid.UUID
	f.scan(t, `INSERT INTO ctrlz.ip_claims (tenant_id, endpoint_id, cidr, state, proof_method, proven_at, source)
VALUES ($1, $2, $3::cidr, 'active', 'link', now(), $4) RETURNING id`, []any{tenant, endpoint, cidr, source}, &id)
	return id
}

// claimRow reads a claim back as the tenant sees it.
func (f *fx) claimRow(t *testing.T, tenant, endpoint, id uuid.UUID) store.ClaimRow {
	t.Helper()
	var row store.ClaimRow
	err := f.st.WithTenant(f.ctx, tenant, store.TxOpts{ReadOnly: true}, func(tx store.Tx) error {
		var ok bool
		var err error
		row, ok, err = tx.ClaimGet(endpoint, id)
		if err == nil && !ok {
			t.Fatal("the claim is not there")
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return row
}

// withLinks gives the fixture's write path a claim link signer and the auth_mac key it needs.
func (f *fx) withLinks(t *testing.T) {
	t.Helper()
	ring, err := keyring.NewEphemeral(keyring.DomainDOHToken, keyring.DomainAuthMAC)
	if err != nil {
		t.Fatal(err)
	}
	cl, err := claimlink.New(ring)
	if err != nil {
		t.Fatal(err)
	}
	f.keys = ring
	f.env = &endpoints.Env{Clock: appclock.Func(func() time.Time { return f.now }), Keys: ring, Catalog: locations.Store{}, ClaimLinks: cl}
}

// plain makes an Endpoint with Plain DNS on and returns it with its claim link.
func (f *fx) plain(t *testing.T, tenant, profile uuid.UUID, name string) (store.EndpointRow, string) {
	t.Helper()
	rows, err := f.env.Create(f.ctx, f.st, tenant, opts, endpoints.CreateIn{Type: f.typ, Names: []string{name}, ProfileID: profile, LegacyDNS: true})
	if err != nil {
		t.Fatal(err)
	}
	l, err := f.env.GetClaimLink(f.ctx, f.st, tenant, rows[0].ID)
	if err != nil || !l.Has() {
		t.Fatalf("a new Endpoint has its link: %v", err)
	}
	return rows[0], l.Value.Reveal()
}

func (f *fx) press(t *testing.T, value, addr string) (endpoints.PressOut, error) {
	t.Helper()
	_, canon, ok := f.env.ClaimLinks.Screen(value)
	if !ok {
		t.Fatal("the link does not screen")
	}
	info, found, err := f.env.ClaimLinkLookup(f.ctx, f.st, canon)
	if err != nil || !found {
		t.Fatalf("lookup: %v %v", found, err)
	}
	return f.env.PressClaimLink(f.ctx, f.st, opts, info, canon, netip.MustParseAddr(addr))
}

func (f *fx) claimState(t *testing.T, endpoint uuid.UUID, cidr string) (state string, displaced bool) {
	t.Helper()
	f.scan(t, `SELECT COALESCE(max(state), ''), COALESCE(bool_or(displaced_at IS NOT NULL), false) FROM ctrlz.ip_claims
WHERE endpoint_id = $1 AND cidr = $2::cidr AND state = (SELECT state FROM ctrlz.ip_claims WHERE endpoint_id = $1 AND cidr = $2::cidr ORDER BY created_at DESC LIMIT 1)`,
		[]any{endpoint, cidr}, &state, &displaced)
	return state, displaced
}

// Two tenants: the newest proof of an address wins, the tenant moved from is marked and told, and neither notice names the other tenant.
func TestPressMovesAnAddressBetweenTenants(t *testing.T) {
	f := newFx(t)
	// The seed writes a message of its own into sms_outbox, so the claims are judged by what they add.
	smsBefore := f.count(t, `SELECT count(*) FROM ctrlz.sms_outbox`)
	f.withLinks(t)
	a, aLink := f.plain(t, f.A.Tenant, f.A.Profile, "home")
	b, bLink := f.plain(t, f.B.Tenant, f.B.Profile, "office")
	f.exec(t, `UPDATE ctrlz.tenant_entitlements SET max_ip_claims = 20 WHERE tenant_id IN ($1, $2)`, f.A.Tenant, f.B.Tenant)
	f.exec(t, `DELETE FROM ctrlz.policy_outbox`)

	out, err := f.press(t, aLink, "198.51.100.7")
	if err != nil || out.Outcome != "linked" || out.Address.String() != "198.51.100.7" {
		t.Fatalf("A's press: %v %+v", err, out)
	}
	if st, _ := f.claimState(t, a.ID, "198.51.100.7/32"); st != "active" {
		t.Fatalf("A's claim is %q", st)
	}
	if out, err = f.press(t, aLink, "198.51.100.7"); err != nil || out.Outcome != "already_linked" {
		t.Fatalf("a second press from the same address: %v %+v", err, out)
	}

	f.exec(t, `DELETE FROM ctrlz.policy_outbox`)
	if out, err = f.press(t, bLink, "198.51.100.7"); err != nil || out.Outcome != "linked" {
		t.Fatalf("B's press moves the address: %v %+v", err, out)
	}
	if st, displaced := f.claimState(t, a.ID, "198.51.100.7/32"); st != "released" || !displaced {
		t.Errorf("A's claim after the move: %q displaced %v", st, displaced)
	}
	if st, _ := f.claimState(t, b.ID, "198.51.100.7/32"); st != "active" {
		t.Errorf("B's claim after the move: %q", st)
	}
	if f.outbox(t, f.A.Tenant) != 1 || f.outbox(t, f.B.Tenant) != 1 {
		t.Errorf("both tenants are marked once: A %d, B %d", f.outbox(t, f.A.Tenant), f.outbox(t, f.B.Tenant))
	}
	if n := f.count(t, `SELECT count(*) FROM ctrlz.notifications WHERE tenant_id = $1 AND kind = 'ip_claim_moved'`, f.A.Tenant); n != 1 {
		t.Errorf("A is told once: %d", n)
	}
	if n := f.count(t, `SELECT count(*) FROM ctrlz.notifications WHERE tenant_id = $1 AND kind = 'ip_claim_linked'`, f.B.Tenant); n != 1 {
		t.Errorf("B is told it linked: %d", n)
	}
	// The notice to A names A's Endpoint and no part of B's.
	var params string
	f.scan(t, `SELECT params::text FROM ctrlz.notifications WHERE tenant_id = $1 AND kind = 'ip_claim_moved'`, []any{f.A.Tenant}, &params)
	if strings.Contains(params, b.ID.String()) || strings.Contains(params, f.B.Tenant.String()) || strings.Contains(params, "office") {
		t.Errorf("the notice to A names B: %s", params)
	}
	if n := f.count(t, `SELECT count(*) FROM ctrlz.sms_outbox`) - smsBefore; n != 0 {
		t.Errorf("a claim wrote %d SMS rows", n)
	}

	// A's press from the same address moves it back.
	if out, err = f.press(t, aLink, "198.51.100.7"); err != nil || out.Outcome != "linked" {
		t.Fatalf("A moves it back: %v %+v", err, out)
	}
	if st, _ := f.claimState(t, b.ID, "198.51.100.7/32"); st != "released" {
		t.Errorf("B's claim after the move back: %q", st)
	}

	// B has no way to read A's link, and a link of A's does not claim for B.
	if _, err := f.env.GetClaimLink(f.ctx, f.st, f.B.Tenant, a.ID); refusal(t, err).Kind != endpoints.KindNotFound {
		t.Error("B read A's link")
	}
	if _, err := f.env.RotateClaimLink(f.ctx, f.st, f.B.Tenant, opts, a.ID, nil); refusal(t, err).Kind != endpoints.KindNotFound {
		t.Error("B rotated A's link")
	}
}

// A New link ends the old value at once and changes no claim; a value no Endpoint holds is not found.
func TestRotationEndsTheOldValueAndKeepsTheClaims(t *testing.T) {
	f := newFx(t)
	f.withLinks(t)
	a, old := f.plain(t, f.A.Tenant, f.A.Profile, "home")
	f.exec(t, `UPDATE ctrlz.tenant_entitlements SET max_ip_claims = 20 WHERE tenant_id = $1`, f.A.Tenant)
	if _, err := f.press(t, old, "198.51.100.20"); err != nil {
		t.Fatal(err)
	}
	l, err := f.env.RotateClaimLink(f.ctx, f.st, f.A.Tenant, opts, a.ID, nil)
	if err != nil || !l.Has() || l.Value.Reveal() == old {
		t.Fatalf("rotate: %v", err)
	}
	_, canon, _ := f.env.ClaimLinks.Screen(old)
	if _, found, err := f.env.ClaimLinkLookup(f.ctx, f.st, canon); err != nil || found {
		t.Errorf("the old value still finds its Endpoint: %v %v", found, err)
	}
	if st, _ := f.claimState(t, a.ID, "198.51.100.20/32"); st != "active" {
		t.Errorf("the claim after the rotation: %q", st)
	}
	if out, err := f.press(t, l.Value.Reveal(), "198.51.100.21"); err != nil || out.Outcome != "linked" {
		t.Errorf("the new value claims: %v %+v", err, out)
	}
	got, err := f.env.GetClaimLink(f.ctx, f.st, f.A.Tenant, a.ID)
	if err != nil || got.Value.Reveal() != l.Value.Reveal() {
		t.Error("GET returns the new value")
	}
}

// The refusals that write nothing: Plain DNS off, an Endpoint a hold or a hard disable keeps, a range of another Endpoint, a suspended
// claim, and a source that is not a public IPv4 address.
func TestPressRefusalsWriteNothing(t *testing.T) {
	f := newFx(t)
	f.withLinks(t)
	a, aLink := f.plain(t, f.A.Tenant, f.A.Profile, "home")
	b, bLink := f.plain(t, f.B.Tenant, f.B.Profile, "office")
	f.exec(t, `UPDATE ctrlz.tenant_entitlements SET max_ip_claims = 20 WHERE tenant_id IN ($1, $2)`, f.A.Tenant, f.B.Tenant)
	claims := func() int { return f.count(t, `SELECT count(*) FROM ctrlz.ip_claims`) }

	// An address inside another Endpoint's range is unavailable, and the range stays.
	f.exec(t, `INSERT INTO ctrlz.ip_claims (tenant_id, endpoint_id, cidr, state, proof_method, proven_at, source)
VALUES ($1, $2, '198.51.101.0/24', 'active', 'admin', now(), 'admin')`, f.B.Tenant, b.ID)
	n := claims()
	if _, err := f.press(t, aLink, "198.51.101.9"); refusal(t, err).Kind != endpoints.KindIPUnavailable {
		t.Error("an address inside another Endpoint's range")
	}
	// A suspended claim of any tenant.
	id := f.seedClaim(t, f.B.Tenant, b.ID, "198.51.102.5/32", "link")
	f.exec(t, `UPDATE ctrlz.ip_claims SET state = 'suspended' WHERE id = $1`, id)
	n++
	if _, err := f.press(t, aLink, "198.51.102.5"); refusal(t, err).Kind != endpoints.KindIPSuspended {
		t.Error("an address inside a suspended claim")
	}
	// A private source is refused by the function too.
	if _, err := f.press(t, aLink, "10.0.0.5"); refusal(t, err).Kind != endpoints.KindIPUnavailable {
		t.Error("a private address")
	}
	// Plain DNS off, and a hard disabled Endpoint.
	f.exec(t, `UPDATE ctrlz.endpoints SET legacy_dns = false WHERE id = $1`, a.ID)
	if _, err := f.press(t, aLink, "198.51.100.30"); refusal(t, err).Kind != endpoints.KindLegacyOff {
		t.Error("Plain DNS off")
	}
	f.exec(t, `UPDATE ctrlz.endpoints SET legacy_dns = true, admin_state = 'hard_disabled' WHERE id = $1`, a.ID)
	if _, err := f.press(t, aLink, "198.51.100.30"); refusal(t, err).Kind != endpoints.KindEndpointDisabled {
		t.Error("a hard disabled Endpoint")
	}
	f.exec(t, `UPDATE ctrlz.endpoints SET admin_state = 'enabled', admin_hold = true WHERE id = $1`, a.ID)
	if _, err := f.press(t, aLink, "198.51.100.30"); refusal(t, err).Kind != endpoints.KindEndpointDisabled {
		t.Error("an Endpoint an admin holds")
	}
	if got := claims(); got != n {
		t.Errorf("the refusals wrote %d rows", got-n)
	}
	_ = bLink
}

// The limit: a press that adds a claim to a full tenant releases the Endpoint's least recently seen quiet claim; with none quiet it is
// refused and writes nothing.
func TestPressAtTheLimitReleasesAQuietClaim(t *testing.T) {
	f := newFx(t)
	f.withLinks(t)
	a, aLink := f.plain(t, f.A.Tenant, f.A.Profile, "home")
	f.exec(t, `UPDATE ctrlz.tenant_entitlements SET max_ip_claims = 2 WHERE tenant_id = $1`, f.A.Tenant)
	old := f.seedClaim(t, f.A.Tenant, a.ID, "198.51.100.40/32", "link")
	busy := f.seedClaim(t, f.A.Tenant, a.ID, "198.51.100.41/32", "link")
	f.exec(t, `UPDATE ctrlz.ip_claims SET proven_at = now() - interval '2 days' WHERE id = $1`, old)
	f.exec(t, `UPDATE ctrlz.ip_claims SET last_seen_at = now() - interval '10 minutes' WHERE id = $1`, busy)
	if _, err := f.press(t, aLink, "198.51.100.42"); err != nil {
		t.Fatal(err)
	}
	if f.count(t, `SELECT count(*) FROM ctrlz.ip_claims WHERE id = $1 AND state = 'released'`, old) != 1 {
		t.Error("the quiet claim was not released")
	}
	if f.count(t, `SELECT count(*) FROM ctrlz.ip_claims WHERE id = $1 AND state = 'active'`, busy) != 1 {
		t.Error("a claim with a query ten minutes ago was released")
	}
	// Now both live claims are in use or new: the next press has nothing to release.
	f.exec(t, `UPDATE ctrlz.ip_claims SET last_seen_at = now() WHERE endpoint_id = $1 AND state = 'active'`, a.ID)
	before := f.count(t, `SELECT count(*) FROM ctrlz.ip_claims`)
	if _, err := f.press(t, aLink, "198.51.100.43"); refusal(t, err).Kind != endpoints.KindValidation {
		t.Error("a press with nothing to release is refused")
	}
	if f.count(t, `SELECT count(*) FROM ctrlz.ip_claims`) != before {
		t.Error("a refused press wrote")
	}
}

// The toggle and the sweep (owner answer 73): only a claim with auto_delete on, that is not a range, is released, and its tenant is marked.
func TestAutoDeleteSweep(t *testing.T) {
	f := newFx(t)
	f.withLinks(t)
	a, _ := f.plain(t, f.A.Tenant, f.A.Profile, "home")
	b, _ := f.plain(t, f.B.Tenant, f.B.Profile, "office")
	on := f.seedClaim(t, f.A.Tenant, a.ID, "198.51.100.50/32", "link")
	off := f.seedClaim(t, f.A.Tenant, a.ID, "198.51.100.51/32", "link")
	other := f.seedClaim(t, f.B.Tenant, b.ID, "198.51.100.52/32", "link")
	f.exec(t, `INSERT INTO ctrlz.ip_claims (tenant_id, endpoint_id, cidr, state, proof_method, proven_at, source, auto_delete)
VALUES ($1, $2, '198.51.103.0/24', 'active', 'admin', now(), 'admin', true)`, f.A.Tenant, a.ID)
	if _, err := f.env.SetAutoDelete(f.ctx, f.st, f.A.Tenant, opts, a.ID, on, true); err != nil {
		t.Fatal(err)
	}
	// B cannot flip A's toggle, and B's own claim is not affected by A's.
	if _, err := f.env.SetAutoDelete(f.ctx, f.st, f.B.Tenant, opts, a.ID, off, true); refusal(t, err).Kind != endpoints.KindNotFound {
		t.Error("B flipped the toggle of A's claim")
	}
	f.exec(t, `DELETE FROM ctrlz.policy_outbox`)
	w := f.db.Store(f.ctx, t, store.RoleWorker)
	run := func(cutoff time.Time) int {
		var n int
		err := w.WithGlobal(f.ctx, store.TxOpts{}, func(g store.GlobalTx) (err error) {
			n, err = g.ClaimsSweepAuto(cutoff, store.SweepBatch, uuid.New())
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	if n := run(time.Now().Add(-time.Hour)); n != 0 {
		t.Errorf("a claim touched a moment ago was swept: %d", n)
	}
	if n := run(time.Now().Add(time.Hour)); n != 1 {
		t.Errorf("only the claim with the toggle on is released: %d", n)
	}
	for _, c := range []struct {
		id   uuid.UUID
		want string
	}{{on, "released"}, {off, "active"}, {other, "active"}} {
		if got := f.count(t, `SELECT count(*) FROM ctrlz.ip_claims WHERE id = $1 AND state = $2`, c.id, c.want); got != 1 {
			t.Errorf("claim %s should be %s", c.id, c.want)
		}
	}
	if f.count(t, `SELECT count(*) FROM ctrlz.ip_claims WHERE cidr = '198.51.103.0/24' AND state = 'active'`) != 1 {
		t.Error("a range was swept")
	}
	if f.outbox(t, f.A.Tenant) != 1 || f.outbox(t, f.B.Tenant) != 0 {
		t.Errorf("only the tenant swept is marked: A %d B %d", f.outbox(t, f.A.Tenant), f.outbox(t, f.B.Tenant))
	}
}

// The limit release reads last_seen_at, which the hub writes once an hour at most: a claim seen 61 minutes ago may be in use and is
// kept; one that nothing has queried for four hours is quiet and is released (A-r1-1, A-r1-9).
func TestPressAtTheLimitKeepsAClaimSeenWithinThreeHours(t *testing.T) {
	f := newFx(t)
	f.withLinks(t)
	a, aLink := f.plain(t, f.A.Tenant, f.A.Profile, "home")
	f.exec(t, `UPDATE ctrlz.tenant_entitlements SET max_ip_claims = 2 WHERE tenant_id = $1`, f.A.Tenant)
	recent := f.seedClaim(t, f.A.Tenant, a.ID, "198.51.100.80/32", "link")
	stale := f.seedClaim(t, f.A.Tenant, a.ID, "198.51.100.81/32", "link")
	f.exec(t, `UPDATE ctrlz.ip_claims SET last_seen_at = now() - interval '61 minutes' WHERE id = $1`, recent)
	f.exec(t, `UPDATE ctrlz.ip_claims SET last_seen_at = now() - interval '4 hours' WHERE id = $1`, stale)
	if _, err := f.press(t, aLink, "198.51.100.82"); err != nil {
		t.Fatal(err)
	}
	if f.count(t, `SELECT count(*) FROM ctrlz.ip_claims WHERE id = $1 AND state = 'active'`, recent) != 1 {
		t.Error("a claim queried 61 minutes ago was released")
	}
	if f.count(t, `SELECT count(*) FROM ctrlz.ip_claims WHERE id = $1 AND state = 'released'`, stale) != 1 {
		t.Error("a claim quiet for four hours was kept")
	}
	// Both live claims are now within three hours (the new one has no query yet but was pressed just now: it is NULL, which is quiet, so
	// age it by a query), and a press from yet another address has nothing to release.
	f.exec(t, `UPDATE ctrlz.ip_claims SET last_seen_at = now() - interval '2 hours' WHERE endpoint_id = $1 AND state = 'active'`, a.ID)
	if _, err := f.press(t, aLink, "198.51.100.83"); refusal(t, err).Kind != endpoints.KindValidation {
		t.Error("nothing is quiet, so the press is refused")
	}
}

// A second address of the same hour is told as its own notice, and the same address again writes nothing more (A-r1-6, A-r1-13).
func TestEachNewAddressOfTheHourIsAnnounced(t *testing.T) {
	f := newFx(t)
	f.withLinks(t)
	_, aLink := f.plain(t, f.A.Tenant, f.A.Profile, "home")
	f.exec(t, `UPDATE ctrlz.tenant_entitlements SET max_ip_claims = 20 WHERE tenant_id = $1`, f.A.Tenant)
	for _, ip := range []string{"198.51.100.90", "198.51.100.91", "198.51.100.90"} {
		if _, err := f.press(t, aLink, ip); err != nil {
			t.Fatal(err)
		}
	}
	if n := f.count(t, `SELECT count(*) FROM ctrlz.notifications WHERE tenant_id = $1 AND kind = 'ip_claim_linked'`, f.A.Tenant); n != 2 {
		t.Errorf("%d notices for two addresses, want 2", n)
	}
	if n := f.count(t, `SELECT count(*) FROM ctrlz.notifications WHERE tenant_id = $1 AND kind = 'ip_claim_linked' AND params ->> 'address' = '198.51.100.91'`, f.A.Tenant); n != 1 {
		t.Error("the second address is not named by a notice")
	}
	if n := f.count(t, `SELECT count(*) FROM ctrlz.notifications WHERE tenant_id = $1 AND kind = 'ip_claim_linked'`, f.B.Tenant); n != 0 {
		t.Error("the other tenant was told")
	}
}

// The sweep also deletes released rows a month older than its cutoff, and nothing else: a live claim, a recent released row and
// another tenant's rows stay or go by their own age (A-r1-11).
func TestSweepDeletesOldReleasedRows(t *testing.T) {
	f := newFx(t)
	f.withLinks(t)
	a, _ := f.plain(t, f.A.Tenant, f.A.Profile, "home")
	b, _ := f.plain(t, f.B.Tenant, f.B.Profile, "office")
	ins := func(tenant, ep uuid.UUID, cidr string, age string) uuid.UUID {
		var id uuid.UUID
		f.scan(t, `INSERT INTO ctrlz.ip_claims (tenant_id, endpoint_id, cidr, state, proof_method, proven_at, source, updated_at)
VALUES ($1, $2, $3::cidr, 'released', 'link', now(), 'link', now() - $4::interval) RETURNING id`, []any{tenant, ep, cidr, age}, &id)
		return id
	}
	oldA := ins(f.A.Tenant, a.ID, "198.51.100.100/32", "40 days")
	oldB := ins(f.B.Tenant, b.ID, "198.51.100.101/32", "40 days")
	young := ins(f.A.Tenant, a.ID, "198.51.100.102/32", "3 days")
	live := f.seedClaim(t, f.A.Tenant, a.ID, "198.51.100.103/32", "link")
	w := f.db.Store(f.ctx, t, store.RoleWorker)
	if err := w.WithGlobal(f.ctx, store.TxOpts{}, func(g store.GlobalTx) error {
		_, err := g.ClaimsSweepAuto(time.Now(), store.SweepBatch, uuid.New())
		return err
	}); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		id   uuid.UUID
		want int
	}{{oldA, 0}, {oldB, 0}, {young, 1}, {live, 1}} {
		if got := f.count(t, `SELECT count(*) FROM ctrlz.ip_claims WHERE id = $1`, c.id); got != c.want {
			t.Errorf("row %s: %d, want %d", c.id, got, c.want)
		}
	}
}

// ctrlz-admin keys status counts the Endpoints per auth_mac line from claim_link_key and reads nothing else of the link (A-r1-4).
func TestClaimLinkKeyCountsByLine(t *testing.T) {
	f := newFx(t)
	f.withLinks(t)
	a, _ := f.plain(t, f.A.Tenant, f.A.Profile, "home")
	_, _ = f.plain(t, f.B.Tenant, f.B.Profile, "office")
	f.exec(t, `UPDATE ctrlz.endpoints SET claim_link_key = 9 WHERE id = $1`, a.ID)
	adm := f.db.Store(f.ctx, t, store.RoleAdmin)
	var got map[uint16]int
	if err := adm.WithGlobal(f.ctx, store.TxOpts{ReadOnly: true}, func(g store.GlobalTx) (err error) {
		got, err = g.ClaimLinkKeyCounts()
		return err
	}); err != nil {
		t.Fatal(err)
	}
	newest, _ := f.keys.Newest(keyring.DomainAuthMAC)
	if newest == 9 || got[9] != 1 || got[newest] < 1 {
		t.Errorf("counts %v, want 1 under line 9 and 1 under line %d", got, newest)
	}
}

// Deleting an Endpoint takes its link claims and its admin range with it, marks the tenant's set once, and touches nothing of another
// tenant; a suspended claim holds the Endpoint, and nothing is deleted while it does (A-r1-5).
func TestEndpointDeleteTakesItsClaimsAndSuspendedOnesHoldIt(t *testing.T) {
	f := newFx(t)
	f.withLinks(t)
	a, _ := f.plain(t, f.A.Tenant, f.A.Profile, "home")
	b, _ := f.plain(t, f.B.Tenant, f.B.Profile, "office")
	f.seedClaim(t, f.A.Tenant, a.ID, "198.51.100.110/32", "link")
	f.exec(t, `INSERT INTO ctrlz.ip_claims (tenant_id, endpoint_id, cidr, state, proof_method, proven_at, source)
VALUES ($1, $2, '198.51.104.0/24', 'active', 'admin', now(), 'admin')`, f.A.Tenant, a.ID)
	keep := f.seedClaim(t, f.B.Tenant, b.ID, "198.51.100.111/32", "link")
	susp := f.seedClaim(t, f.A.Tenant, a.ID, "198.51.100.112/32", "link")
	f.exec(t, `UPDATE ctrlz.ip_claims SET state = 'suspended' WHERE id = $1`, susp)
	v := &fakeVerifier{}
	if err := f.env.Delete(f.ctx, f.st, f.A.Tenant, opts, f.auth(f.A.Tenant, v), []uuid.UUID{a.ID}); refusal(t, err).Kind != endpoints.KindHeld {
		t.Fatal("an Endpoint with a suspended claim was deleted")
	}
	if f.count(t, `SELECT count(*) FROM ctrlz.ip_claims WHERE endpoint_id = $1`, a.ID) != 3 {
		t.Fatal("the refused delete took claims")
	}
	// An admin clears a suspension by releasing the claim; the row itself is never deleted while its tenant exists (suspended_claim_stays).
	f.exec(t, `UPDATE ctrlz.ip_claims SET state = 'released' WHERE id = $1`, susp)
	f.exec(t, `DELETE FROM ctrlz.policy_outbox`)
	if err := f.env.Delete(f.ctx, f.st, f.A.Tenant, opts, f.auth(f.A.Tenant, v), []uuid.UUID{a.ID}); err != nil {
		t.Fatal(err)
	}
	if f.count(t, `SELECT count(*) FROM ctrlz.ip_claims WHERE endpoint_id = $1`, a.ID) != 0 {
		t.Error("the claims of a deleted Endpoint stayed")
	}
	if f.count(t, `SELECT count(*) FROM ctrlz.ip_claims WHERE id = $1 AND state = 'active'`, keep) != 1 {
		t.Error("another tenant's claim was touched")
	}
	if f.outbox(t, f.A.Tenant) != 1 || f.outbox(t, f.B.Tenant) != 0 {
		t.Errorf("marks: A %d, B %d, want 1 and 0", f.outbox(t, f.A.Tenant), f.outbox(t, f.B.Tenant))
	}
}
