package catalogtest_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/migrate"
	"github.com/Kup1ng/CtrlZ-Panel/internal/testpg"
)

// P3 4.6 items 7 and 14 (gate condition 8 of P3).

// Two tenants press one address that nobody holds. The second press waits for the first and then moves the claim: one active claim, no
// error. Mutation: drop the address lock from ip_claim_link and the second press reads "unheld", then fails on the exclusion constraint.
func TestP3TwoTenantsPressingOneAddressLeaveOneActiveClaim(t *testing.T) {
	h := newHarness(t, testpg.Need(t, cluster))
	h.exec(`UPDATE ctrlz.endpoints SET legacy_dns = true WHERE id IN ($1, $2)`, h.A.Endpoint, h.B.Endpoint)
	observer := h.fresh()
	const press = `SELECT outcome FROM ctrlz_fn.ip_claim_link($1::uuid, '198.51.200.7'::inet, gen_random_uuid())`
	ta, tb := h.A.Tenant.String(), h.B.Tenant.String()
	first := h.guardSession("tenant", &ta)
	if out, err := h.outcomeOf(first, press, h.A.Endpoint); err != nil || out != "active" {
		t.Fatalf("A's press: %q (%v)", out, err)
	}
	second := h.guardSession("tenant", &tb)
	wait := h.startBlocked(observer, second, "B's press", func() (string, error) {
		return h.outcomeOf(second, press, h.B.Endpoint)
	})
	if err := first.Commit(h.ctx); err != nil {
		t.Fatal(err)
	}
	if out, err := wait(); err != nil || out != "active" {
		t.Fatalf("B's press after A committed: %q (%v), want active", out, err)
	}
	if err := second.Commit(h.ctx); err != nil {
		t.Fatal(err)
	}
	var active int
	var holder uuid.UUID
	if err := h.super.QueryRow(h.ctx, `SELECT count(*), min(tenant_id::text)::uuid FROM ctrlz.ip_claims WHERE state = 'active' AND cidr = '198.51.200.7/32'`).Scan(&active, &holder); err != nil {
		t.Fatal(err)
	}
	if active != 1 || holder != h.B.Tenant {
		t.Errorf("%d active claims of the address, held by %s; want 1, held by B", active, holder)
	}
}

// Migration 0107 on a database that holds every old claim state, two tenants. It stops and names the tenant whose Plain DNS would end
// until that tenant is acknowledged, then releases what no longer counts, keeps the proven /32 and the suspended claim, and writes one
// relink notice per tenant with Plain DNS. Mutations: the gate dropped (the first run passes), a state left out of the release (its row
// keeps the state), the release taking the proven claim, the notice written per Endpoint or per claim.
func TestMigration0107ReleasesTheOldClaimStates(t *testing.T) {
	c := testpg.Need(t, cluster)
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	d := c.NewEmptyDB(ctx, t)
	db, err := d.MigratorDB()
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	super, err := d.Super(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer super.Close(context.Background())
	if _, err := migrate.UpTo(ctx, db, 106); err != nil {
		t.Fatal(err)
	}
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := super.Exec(ctx, sql, args...); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
	a, b := uuid.New(), uuid.New()
	endpoint := map[uuid.UUID]uuid.UUID{}
	for i, tenant := range []uuid.UUID{a, b} {
		profile := uuid.New()
		endpoint[tenant] = uuid.New()
		exec(`INSERT INTO ctrlz.tenants (id, plan_id) SELECT $1, p.id FROM ctrlz.plans p WHERE p.is_default`, tenant)
		exec(`INSERT INTO ctrlz.profiles (tenant_id, id, name) VALUES ($1, $2, 'one')`, tenant, profile)
		exec(`INSERT INTO ctrlz.endpoints (tenant_id, id, name, type, resolver_id, profile_id, legacy_dns) VALUES ($1, $2, 'home', 'windows', $3, $4, true)`,
			tenant, endpoint[tenant], strings.Repeat(string(rune('a'+i)), 26), profile)
	}
	old := []struct {
		tenant      uuid.UUID
		cidr, state string
		source      string
		proven      bool
		want        string
	}{
		{a, "198.51.100.1/32", "active", "manual", false, "released"},
		{a, "198.51.101.0/24", "active", "manual", true, "released"},
		{a, "198.51.100.2/32", "pending_proof", "manual", false, "released"},
		{a, "198.51.100.3/32", "grace", "browser", true, "released"},
		{a, "198.51.100.4/32", "suspended", "manual", true, "suspended"},
		{b, "198.51.100.5/32", "active", "manual", true, "active"},
		{b, "198.51.100.6/32", "released", "manual", false, "released"},
	}
	for _, r := range old {
		exec(`INSERT INTO ctrlz.ip_claims (tenant_id, endpoint_id, cidr, state, source, proof_method, proven_at)
			VALUES ($1, $2, $3, $4, $5, 'verify_tcp', CASE WHEN $6 THEN now() END)`, r.tenant, endpoint[r.tenant], r.cidr, r.state, r.source, r.proven)
	}

	_, err = migrate.UpTo(ctx, db, 107)
	if err == nil || !strings.Contains(err.Error(), a.String()) {
		t.Fatalf("0107 without the acknowledgement: %v, want an abort that names tenant %s", err, a)
	}
	if strings.Contains(err.Error(), b.String()) {
		t.Errorf("the abort names a tenant that keeps its Plain DNS: %v", err)
	}
	// A setting of the database reaches only new sessions, so the second run opens its own.
	exec(`ALTER DATABASE "` + d.Name + `" SET ctrlz.d82_ack_tenants = '` + a.String() + `'`)
	acked, err := d.MigratorDB()
	if err != nil {
		t.Fatal(err)
	}
	defer acked.Close()
	if _, err := migrate.UpTo(ctx, acked, 107); err != nil {
		t.Fatalf("0107 with the tenant acknowledged: %v", err)
	}
	for _, r := range old {
		var state string
		if err := super.QueryRow(ctx, `SELECT state FROM ctrlz.ip_claims WHERE tenant_id = $1 AND cidr = $2::cidr`, r.tenant, r.cidr).Scan(&state); err != nil {
			t.Fatal(err)
		}
		if state != r.want {
			t.Errorf("%s was %s: now %s, want %s", r.cidr, r.state, state, r.want)
		}
	}
	for _, tenant := range []uuid.UUID{a, b} {
		var notices, badCodes int
		if err := super.QueryRow(ctx, `SELECT count(*) FROM ctrlz.notifications WHERE tenant_id = $1 AND kind = 'ip_claims_relink' AND params->>'key' = 'd82'`, tenant).Scan(&notices); err != nil {
			t.Fatal(err)
		}
		if err := super.QueryRow(ctx, `SELECT count(*) FROM ctrlz.tenants WHERE id = $1 AND account_code !~ '^[A-Z2-7]{6}$'`, tenant).Scan(&badCodes); err != nil {
			t.Fatal(err)
		}
		if notices != 1 || badCodes != 0 {
			t.Errorf("tenant %s: %d relink notices and %d bad account codes, want 1 and 0", tenant, notices, badCodes)
		}
	}
	var sms int
	if err := super.QueryRow(ctx, `SELECT count(*) FROM ctrlz.sms_outbox`).Scan(&sms); err != nil || sms != 0 {
		t.Errorf("0107 wrote %d SMS rows (%v)", sms, err)
	}
}
