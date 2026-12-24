package endpoints_test

import (
	"errors"
	"net/netip"
	"testing"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/auth/audit"
	"github.com/Kup1ng/CtrlZ-Panel/internal/endpoints"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// The owner's delete of an address writes its audit row in the transaction of the release (P3 4.6, D82, finding A-r1-8): a row for a
// release that rolled back, or a release without its row, would leave the trail of a lost identity wrong. These tests need Postgres and
// run on GitHub.
func TestClaimReleaseWritesItsAuditRowInTheSameTransaction(t *testing.T) {
	f := newFx(t)
	f.withLinks(t)
	a, _ := f.plain(t, f.A.Tenant, f.A.Profile, "home")
	b, _ := f.plain(t, f.B.Tenant, f.B.Profile, "office")
	claimA := f.seedClaim(t, f.A.Tenant, a.ID, "203.0.113.40/32", "link")
	claimB := f.seedClaim(t, f.B.Tenant, b.ID, "203.0.113.41/32", "link")
	v := &fakeVerifier{right: "pw"}
	count := func(tenant uuid.UUID) int {
		return f.count(t, `SELECT count(*) FROM ctrlz.tenant_audit_log WHERE tenant_id = $1 AND action = 'ip_claim.release'`, tenant)
	}

	// A record that fails undoes the release: the claim stays, and no row is left.
	boom := errors.New("record failed")
	if err := f.env.ReleaseClaim(f.ctx, f.st, f.A.Tenant, opts, f.auth(f.A.Tenant, v), a.ID, claimA, func(store.Tx) error { return boom }); !errors.Is(err, boom) {
		t.Fatalf("a failing record: %v", err)
	}
	if st, _ := f.claimState(t, a.ID, "203.0.113.40/32"); st != "active" {
		t.Errorf("the claim after a failed record: %q", st)
	}
	if n := count(f.A.Tenant); n != 0 {
		t.Errorf("a rolled-back release left %d rows", n)
	}

	// The release with its record commits both, and the row names the Endpoint and the claim, never the address.
	record := func(tx store.Tx) error {
		return audit.Tenant(tx, f.A.User, netip.Addr{}, audit.IPClaimRelease{EndpointID: a.ID, ClaimID: claimA})
	}
	if err := f.env.ReleaseClaim(f.ctx, f.st, f.A.Tenant, opts, f.auth(f.A.Tenant, v), a.ID, claimA, record); err != nil {
		t.Fatal(err)
	}
	if n := count(f.A.Tenant); n != 1 {
		t.Errorf("a release left %d rows", n)
	}
	if n := f.count(t, `SELECT count(*) FROM ctrlz.tenant_audit_log WHERE tenant_id = $1 AND action = 'ip_claim.release' AND params::text LIKE '%203.0.113%'`, f.A.Tenant); n != 0 {
		t.Error("the row holds the address")
	}

	// Two tenants: A cannot release B's claim through A's own session, and no row appears for either tenant.
	if err := f.env.ReleaseClaim(f.ctx, f.st, f.A.Tenant, opts, f.auth(f.A.Tenant, v), b.ID, claimB, record); refusal(t, err).Kind != endpoints.KindNotFound {
		t.Error("a claim of another tenant")
	}
	if st, _ := f.claimState(t, b.ID, "203.0.113.41/32"); st != "active" {
		t.Errorf("B's claim after A's try: %q", st)
	}
	if n, m := count(f.A.Tenant), count(f.B.Tenant); n != 1 || m != 0 {
		t.Errorf("rows after the cross-tenant try: A %d, B %d", n, m)
	}
}
