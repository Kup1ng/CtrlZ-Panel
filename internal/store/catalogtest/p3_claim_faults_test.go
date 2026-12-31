package catalogtest_test

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/migrate"
	"github.com/Kup1ng/CtrlZ-Panel/internal/testpg"
)

// P3 4.6 items 7 and 14 (gate condition 8 of P3). The interleavings of item 7 that pause, delete or add a range are in
// p3_claim_races_test.go.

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

// Migration 0107 on a database that holds every old claim state (item 14), for five accounts: a and f have Plain DNS and claims that no
// longer count; b has Plain DNS and only a proven /32 (and a released row); "none" has Plain DNS on two Endpoints and no claim; off has Plain
// DNS nowhere. The migration stops, naming every account whose Plain DNS would end, until each one is acknowledged, and a run it refuses
// changes nothing. Then it releases what no longer counts, keeps the proven /32 and the suspended claims, writes one relink notice per
// account with Plain DNS and gives every account a code. Mutations: the gate dropped (the first run passes), its legacy_dns condition
// dropped (off is named), a state left out of the release (its row keeps the state), the release taking the proven claim, the notice
// written for off or left out for an account with no claim, the migration run outside a transaction (a refused run leaves its earlier
// statements behind), the default of account_code drawing from fewer than 32 symbols or past them, the CHECK tenants_account_code_form
// dropped.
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
	text := func(sql string, args ...any) string {
		t.Helper()
		var s string
		if err := super.QueryRow(ctx, sql, args...).Scan(&s); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
		return s
	}

	a, f, b, none, off := uuid.New(), uuid.New(), uuid.New(), uuid.New(), uuid.New()
	endpoints := map[uuid.UUID][]string{}
	resolver := 'a'
	for _, tenant := range []uuid.UUID{a, f, b, none, off} {
		profile := uuid.New()
		exec(`INSERT INTO ctrlz.tenants (id, plan_id) SELECT $1, p.id FROM ctrlz.plans p WHERE p.is_default`, tenant)
		exec(`INSERT INTO ctrlz.profiles (tenant_id, id, name) VALUES ($1, $2, 'one')`, tenant, profile)
		n := 1
		if tenant == none {
			n = 2
		}
		for i := range n {
			id := uuid.New()
			endpoints[tenant] = append(endpoints[tenant], id.String())
			exec(`INSERT INTO ctrlz.endpoints (tenant_id, id, name, type, resolver_id, profile_id, legacy_dns) VALUES ($1, $2, $3, 'windows', $4, $5, $6)`,
				tenant, id, fmt.Sprintf("home %d", i), strings.Repeat(string(resolver), 26), profile, tenant != off)
			resolver++
		}
		slices.Sort(endpoints[tenant])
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
		{f, "198.51.100.7/32", "active", "manual", false, "released"},
		{b, "198.51.100.5/32", "active", "manual", true, "active"},
		{b, "198.51.100.6/32", "released", "manual", false, "released"},
		{off, "198.51.100.8/32", "active", "manual", false, "released"},
		{off, "198.51.100.9/32", "pending_proof", "manual", false, "released"},
		{off, "198.51.100.10/32", "suspended", "manual", true, "suspended"},
	}
	for _, r := range old {
		exec(`INSERT INTO ctrlz.ip_claims (tenant_id, endpoint_id, cidr, state, source, proof_method, proven_at)
			VALUES ($1, $2, $3, $4, $5, 'verify_tcp', CASE WHEN $6 THEN now() END)`, r.tenant, endpoints[r.tenant][0], r.cidr, r.state, r.source, r.proven)
	}
	exec(`DELETE FROM ctrlz.policy_outbox`)

	// everything is a fingerprint of the rows that 0107 writes, the free DNS switch that it turns off among them.
	everything := func() string {
		t.Helper()
		return text(`SELECT md5(concat_ws('|',
  (SELECT string_agg(x::text, ',' ORDER BY x::text) FROM ctrlz.ip_claims x),
  (SELECT string_agg(x::text, ',' ORDER BY x::text) FROM ctrlz.tenants x),
  (SELECT string_agg(x::text, ',' ORDER BY x::text) FROM ctrlz.endpoints x),
  (SELECT string_agg(x::text, ',' ORDER BY x::text) FROM ctrlz.notifications x),
  (SELECT string_agg(x::text, ',' ORDER BY x::text) FROM ctrlz.policy_outbox x),
  (SELECT string_agg(x::text, ',' ORDER BY x::text) FROM ctrlz.free_dns_settings x)))`)
	}
	// run is 0107 with these accounts acknowledged. A setting of the database reaches only new sessions, so each run opens its own.
	run := func(ack ...uuid.UUID) error {
		t.Helper()
		ids := make([]string, len(ack))
		for i, id := range ack {
			ids[i] = id.String()
		}
		exec(`ALTER DATABASE "` + d.Name + `" SET ctrlz.d82_ack_tenants = '` + strings.Join(ids, ",") + `'`)
		m, err := d.MigratorDB()
		if err != nil {
			t.Fatal(err)
		}
		defer m.Close()
		_, err = migrate.UpTo(ctx, m, 107)
		return err
	}
	for _, refused := range []struct {
		what           string
		ack            []uuid.UUID
		named, unnamed []uuid.UUID
	}{
		{"with nobody acknowledged", nil, []uuid.UUID{a, f}, []uuid.UUID{b, none, off}},
		{"with a second account still to tell", []uuid.UUID{a}, []uuid.UUID{f}, []uuid.UUID{a, b, none, off}},
	} {
		before := everything()
		err := run(refused.ack...)
		if err == nil {
			t.Fatalf("%s: 0107 ran", refused.what)
		}
		for _, id := range refused.named {
			if !strings.Contains(err.Error(), id.String()) {
				t.Errorf("%s: the abort does not name %s: %v", refused.what, id, err)
			}
		}
		for _, id := range refused.unnamed {
			if strings.Contains(err.Error(), id.String()) {
				t.Errorf("%s: the abort names %s: %v", refused.what, id, err)
			}
		}
		if everything() != before {
			t.Errorf("%s: the refused run changed rows", refused.what)
		}
		if n := text(`SELECT count(*)::text FROM information_schema.columns WHERE table_schema = 'ctrlz' AND table_name = 'tenants' AND column_name = 'account_code'`); n != "0" {
			t.Errorf("%s: the refused run left account_code behind", refused.what)
		}
	}
	if err := run(a, f); err != nil {
		t.Fatalf("0107 with both accounts acknowledged: %v", err)
	}

	for _, r := range old {
		if state := text(`SELECT state FROM ctrlz.ip_claims WHERE tenant_id = $1 AND cidr = $2::cidr`, r.tenant, r.cidr); state != r.want {
			t.Errorf("%s was %s: now %s, want %s", r.cidr, r.state, state, r.want)
		}
	}
	// What each account is told: the notice, the Endpoints in it that hold no active claim now, the addresses that stopped answering (a
	// pending claim never did, and a suspended one is not released), and the mark that makes the nodes drop what was released. off gets no
	// mark: the compiler takes the claims of Endpoints with Plain DNS on only, so no node ever held one of its claims.
	for _, w := range []struct {
		what                 string
		tenant               uuid.UUID
		notices, marks       string
		endpoints, addresses string
	}{
		{"a", a, "1", "1", strings.Join(endpoints[a], ","), "198.51.100.1,198.51.100.3,198.51.101.0"},
		{"f", f, "1", "1", strings.Join(endpoints[f], ","), "198.51.100.7"},
		{"b", b, "1", "0", "", ""},
		{"the account with no claim", none, "1", "0", strings.Join(endpoints[none], ","), ""},
		{"off", off, "0", "0", "", ""},
	} {
		if n := text(`SELECT count(*)::text FROM ctrlz.notifications WHERE tenant_id = $1 AND kind = 'ip_claims_relink' AND params->>'key' = 'd82'`, w.tenant); n != w.notices {
			t.Errorf("%s: %s relink notices, want %s", w.what, n, w.notices)
		}
		if n := text(`SELECT count(*)::text FROM ctrlz.policy_outbox WHERE tenant_id = $1 AND aggregate_type = 'endpoint_set'`, w.tenant); n != w.marks {
			t.Errorf("%s: %s endpoint_set marks, want %s", w.what, n, w.marks)
		}
		for member, want := range map[string]string{"endpoint_ids": w.endpoints, "addresses": w.addresses} {
			got := text(`SELECT COALESCE((SELECT string_agg(v, ',' ORDER BY v COLLATE "C")
FROM ctrlz.notifications n, jsonb_array_elements_text(n.params->($2::text)) AS e(v) WHERE n.tenant_id = $1 AND n.kind = 'ip_claims_relink'), '')`, w.tenant, member)
			if got != want {
				t.Errorf("%s: %s of the notice %q, want %q", w.what, member, got, want)
			}
		}
	}
	if n := text(`SELECT count(*)::text FROM ctrlz.sms_outbox`); n != "0" {
		t.Errorf("0107 wrote %s SMS rows", n)
	}

	// The account code (item 7): every account has one of the grammar, a new account draws its own from the default, and nothing else is
	// accepted.
	if n := text(`SELECT count(*)::text FROM ctrlz.tenants WHERE account_code !~ '^[A-Z2-7]{6}$'`); n != "0" {
		t.Errorf("%s accounts have a code outside the grammar", n)
	}
	// A default that draws past the 32 symbols leaves a short code, which the CHECK refuses here.
	exec(`INSERT INTO ctrlz.tenants (id, plan_id) SELECT gen_random_uuid(), p.id FROM ctrlz.plans p, generate_series(1, 300) WHERE p.is_default`)
	// There are 32^6 codes, so 300 draws and more are all but never alike unless the default draws from fewer symbols.
	if got := text(`SELECT (count(DISTINCT account_code) >= 300)::text FROM ctrlz.tenants`); got != "true" {
		t.Errorf("the codes of the accounts repeat")
	}
	for _, bad := range []string{"abcdef", "ABC01A", "ABCD89", "ABCDE", "ABCDEFG"} {
		_, err := super.Exec(ctx, `UPDATE ctrlz.tenants SET account_code = $2 WHERE id = $1`, a, bad)
		if pe := pgErr(err); pe == nil || pe.Code != "23514" || pe.ConstraintName != "tenants_account_code_form" {
			t.Errorf("the code %q: %v, want 23514 tenants_account_code_form", bad, err)
		}
	}
}
