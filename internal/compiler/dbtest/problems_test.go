package dbtest

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/compiler"
)

// TestAProfileThatDoesNotCompileIsStoredForItsTenantAndAlerted is p4-nodes 11.2 N15, over the real tables and as the role the
// compiler logs in as. Rules are written past the API, as a row saved before the save path refused them would be.
//
// Mutants: the problem never written (grant, policy or call missing); written under, or read as, the other tenant; the alert
// keyed by tenant alone, which hides a second broken profile of the same account; the suffix put into the alert; a row that
// stays after the profile compiles again; the working profiles held back by the broken one.
func TestAProfileThatDoesNotCompileIsStoredForItsTenantAndAlerted(t *testing.T) {
	w := newWorld(t)
	c := w.compiler(t, "w1")
	w.run(t, c)
	if n := w.count(t, `SELECT count(*) FROM ctrlz.profile_compile_problems`); n != 0 {
		t.Fatalf("%d problems of profiles that compile", n)
	}

	// 65 wildcard rules on one suffix: one more than a blob holds.
	wild := func(profile uuid.UUID) {
		t.Helper()
		if err := w.db.Exec(w.ctx, `INSERT INTO ctrlz.rules (tenant_id, profile_id, rule_key, match_kind, action)
		  SELECT $1::uuid, $2::uuid, 'p' || n || '*.example.org', 'glob', 'block' FROM generate_series(1, 65) n`, w.A.Tenant, profile); err != nil {
			t.Fatal(err)
		}
	}
	mark := func() {
		t.Helper()
		for _, tn := range []any{w.A.Tenant, w.B.Tenant} {
			if err := w.db.Exec(w.ctx, `INSERT INTO ctrlz.policy_outbox (tenant_id, aggregate_type, aggregate_id, batch_id) VALUES ($1, 'endpoint_set', $1, gen_random_uuid())`, tn); err != nil {
				t.Fatal(err)
			}
		}
		w.run(t, c)
	}
	alerts := func(profile uuid.UUID) int {
		t.Helper()
		return w.count(t, `SELECT count(*) FROM ctrlz.alerts WHERE kind = 'compiler' AND params->>'reason' = 'profile_failed'
		  AND params->>'tenant_id' = $1 AND params->>'profile_id' = $2 AND params->>'cause' = 'wildcard_suffix'`, w.A.Tenant.String(), profile.String())
	}
	stored := func(profile uuid.UUID) int {
		t.Helper()
		return w.count(t, `SELECT count(*) FROM ctrlz.profile_compile_problems
		  WHERE tenant_id = $1 AND profile_id = $2 AND reason = 'wildcard_suffix' AND suffix = 'example.org'`, w.A.Tenant, profile)
	}

	hashA := string(w.node(t).Endpoints[w.A.Endpoint].Base.Profile1Hash)
	wild(w.A.Profile2)
	mark()
	if stored(w.A.Profile2) != 1 || alerts(w.A.Profile2) != 1 {
		t.Fatalf("stored %d, alerted %d, want 1 and 1", stored(w.A.Profile2), alerts(w.A.Profile2))
	}
	if n := w.count(t, `SELECT count(*) FROM ctrlz.profile_compile_problems WHERE tenant_id = $1`, w.B.Tenant); n != 0 {
		t.Fatalf("tenant B has %d problems of A's profile", n)
	}
	if n := w.count(t, `SELECT count(*) FROM ctrlz.alerts WHERE params::text LIKE '%example.org%'`); n != 0 {
		t.Fatal("a suffix out of the tenant's rules is in an alert")
	}
	if got := string(w.node(t).Endpoints[w.A.Endpoint].Base.Profile1Hash); got != hashA {
		t.Fatal("the Endpoint's working profile changed or left the record")
	}

	// The second broken profile of the account has its own row and its own alert.
	wild(w.A.Profile)
	mark()
	if stored(w.A.Profile) != 1 || alerts(w.A.Profile) != 1 || stored(w.A.Profile2) != 1 {
		t.Fatalf("second profile: stored %d, alerted %d; first still stored %d", stored(w.A.Profile), alerts(w.A.Profile), stored(w.A.Profile2))
	}

	// One rule off and the profile compiles: its row goes, the other stays.
	if err := w.db.Exec(w.ctx, `UPDATE ctrlz.rules SET enabled = false WHERE tenant_id = $1 AND profile_id = $2 AND rule_key = 'p1*.example.org'`, w.A.Tenant, w.A.Profile2); err != nil {
		t.Fatal(err)
	}
	mark()
	if stored(w.A.Profile2) != 0 || stored(w.A.Profile) != 1 {
		t.Fatalf("after the fix: fixed profile %d, broken profile %d", stored(w.A.Profile2), stored(w.A.Profile))
	}
}

// TestAHeldProfileRowDoesNotStallTheCompiler: the write of the notice key-shares the profile row, which a delete with a large
// cascade or a restore of that account holds for as long as it runs. The compiler is one for all tenants.
//
// Mutants: the write with no bound of its own, which waits the role's lock_timeout, as long as the lease; a failed write that
// ends the pass or holds back the other tenant; a tenant whose write failed and is never tried again.
func TestAHeldProfileRowDoesNotStallTheCompiler(t *testing.T) {
	w := newWorld(t)
	c := w.compiler(t, "w1")
	w.run(t, c)
	// The rules first: their own foreign key would wait on the lock below.
	if err := w.db.Exec(w.ctx, `INSERT INTO ctrlz.rules (tenant_id, profile_id, rule_key, match_kind, action)
	  SELECT $1::uuid, $2::uuid, 'p' || n || '*.example.org', 'glob', 'block' FROM generate_series(1, 65) n`, w.A.Tenant, w.A.Profile2); err != nil {
		t.Fatal(err)
	}
	super, err := w.db.Super(w.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = super.Close(context.Background()) }()
	held, err := super.Begin(w.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = held.Rollback(context.Background()) }()
	if _, err := held.Exec(w.ctx, `SELECT 1 FROM ctrlz.profiles WHERE tenant_id = $1 AND id = $2 FOR UPDATE`, w.A.Tenant, w.A.Profile2); err != nil {
		t.Fatal(err)
	}

	start := time.Now()
	err = compiler.NewDB(w.st).SetProfileProblems(w.ctx, w.A.Tenant, []compiler.ProfileFault{{Profile: w.A.Profile2, Reason: compiler.ProfileWildcardSuffix, Suffix: "example.org"}}, nil)
	// Far above the bound and far below the role's lock_timeout.
	if took := time.Since(start); err == nil || took > 5*time.Second {
		t.Fatalf("the write of a held row ended after %s with %v, want an early error", took, err)
	}

	for _, tn := range []any{w.A.Tenant, w.B.Tenant} {
		if err := w.db.Exec(w.ctx, `INSERT INTO ctrlz.policy_outbox (tenant_id, aggregate_type, aggregate_id, batch_id) VALUES ($1, 'endpoint_set', $1, gen_random_uuid())`, tn); err != nil {
			t.Fatal(err)
		}
	}
	w.run(t, c)
	stored := func() int {
		t.Helper()
		return w.count(t, `SELECT count(*) FROM ctrlz.profile_compile_problems WHERE tenant_id = $1 AND profile_id = $2`, w.A.Tenant, w.A.Profile2)
	}
	if n := w.count(t, `SELECT count(*) FROM ctrlz.policy_outbox`); n != 0 || stored() != 0 {
		t.Fatalf("with the row held: %d marks left, %d problems stored, want 0 and 0", n, stored())
	}

	if err := held.Rollback(w.ctx); err != nil {
		t.Fatal(err)
	}
	w.clk.t = w.clk.t.Add(2 * time.Minute)
	w.run(t, c)
	if stored() != 1 {
		t.Fatal("the problem was not written once the row was free")
	}
}
