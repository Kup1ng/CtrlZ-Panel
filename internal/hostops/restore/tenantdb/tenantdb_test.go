// Package tenantdb holds the database tests of the tenant restore (p7-admin-ops 9.9, 13.2 X7, 13.4 item 4). They run the generated SQL of
// internal/hostops/restore/tenant against the seed of two tenants, with the scratch recovery stood in for by a staging schema made from the
// same database before the tenant's live rows are removed: the SQL under test is the SQL that reads the dump of a real scratch recovery.
// A separate package because its TestMain starts a PostgreSQL container, which the unit tests of tenant must not need.
package tenantdb

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/authtest"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/restore/phone"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/restore/tenant"
	"github.com/Kup1ng/CtrlZ-Panel/internal/testpg"
)

var cluster *testpg.Cluster

func TestMain(m *testing.M) { os.Exit(testpg.RunMain(m, func(c *testpg.Cluster) { cluster = c })) }

// rig is one database with tenants A and B. Each script runs in a session of its own, as the host tool starts psql once per script.
type rig struct {
	t    *testing.T
	env  *authtest.Env
	A, B uuid.UUID
}

func newRig(t *testing.T) *rig {
	t.Helper()
	env := authtest.New(t, cluster)
	return &rig{t: t, env: env, A: env.A.Tenant, B: env.B.Tenant}
}

// run sends a whole script and returns the text of every one-column row it printed, as psql -At would. A failed script ends its session, so
// nothing of it is left open, as when psql exits.
func (r *rig) run(script string) (string, error) {
	return r.env.DB.RunScript(r.env.Ctx, script)
}

func (r *rig) must(script string) string {
	r.t.Helper()
	out, err := r.run(script)
	if err != nil {
		r.t.Fatalf("script failed: %v", err)
	}
	return out
}

func (r *rig) extract(tn uuid.UUID) {
	r.t.Helper()
	s, err := tenant.ExtractScript(tn)
	if err != nil {
		r.t.Fatal(err)
	}
	r.must(s)
}

// eraseTenant removes every row of the tenant from the live database the way a purge leaves it. The foreign keys are switched off for the
// transaction (a replica session): the test wants the state after the purge, not a test of its order.
func (r *rig) eraseTenant(tn uuid.UUID) {
	r.t.Helper()
	tables, err := tenant.Tables()
	if err != nil {
		r.t.Fatal(err)
	}
	var b strings.Builder
	b.WriteString("BEGIN;\nSET LOCAL session_replication_role = replica;\n")
	for _, t := range tables {
		fmt.Fprintf(&b, "DELETE FROM ctrlz.%s WHERE tenant_id = '%s';\n", t, tn)
	}
	for n := range tenant.Never() {
		fmt.Fprintf(&b, "DELETE FROM ctrlz.%s WHERE tenant_id = '%s';\n", n, tn)
	}
	fmt.Fprintf(&b, "DELETE FROM ctrlz.tenants WHERE id = '%s';\nCOMMIT;\n", tn)
	r.must(b.String())
}

func (r *rig) count(sql string, args ...any) int {
	r.t.Helper()
	var n int
	r.env.Scan(r.t, sql, args, &n)
	return n
}

func (r *rig) rows(table string, tn uuid.UUID) int {
	r.t.Helper()
	if table == "tenants" {
		return r.count(`SELECT count(*) FROM ctrlz.tenants WHERE id = $1`, tn)
	}
	return r.count(`SELECT count(*) FROM ctrlz.`+table+` WHERE tenant_id = $1`, tn)
}

// snapshot is the row count of every tenant table for one tenant, to see that a restore of A leaves B as it was.
func (r *rig) snapshot(tn uuid.UUID) map[string]int {
	r.t.Helper()
	tables, _ := tenant.Tables()
	out := map[string]int{"tenants": r.rows("tenants", tn)}
	for _, n := range tables {
		out[n] = r.rows(n, tn)
	}
	for n := range tenant.Never() {
		out[n] = r.rows(n, tn)
	}
	return out
}

func (r *rig) sameSnapshot(want, got map[string]int, who string) {
	r.t.Helper()
	for k, v := range want {
		if got[k] != v {
			r.t.Errorf("%s: %s has %d rows, had %d", who, k, got[k], v)
		}
	}
}

func (r *rig) copy(s tenant.Spec) (tenant.Report, error) {
	r.t.Helper()
	script, err := tenant.CopyScript(s)
	if err != nil {
		r.t.Fatal(err)
	}
	out, err := r.run(script)
	if err != nil {
		return tenant.Report{}, err
	}
	rep, perr := tenant.ParseReport(out)
	if perr != nil {
		r.t.Fatal(perr)
	}
	return rep, nil
}

func (r *rig) stageExists() bool {
	return r.count(`SELECT count(*) FROM pg_namespace WHERE nspname = 'tenant_extract'`) == 1
}

// A purged tenant comes back whole (9.9, 13.2 X7): what the list does not forbid returns, an Endpoint with another identity and
// `hard_disabled`, a user with no password, a claim released; nothing of the listed tables returns; and B is as it was.
func TestRestoreOfAPurgedTenant(t *testing.T) {
	r := newRig(t)
	A, B := r.env.A, r.env.B
	r.extract(A.Tenant)
	before := r.snapshot(A.Tenant)
	bBefore := r.snapshot(B.Tenant)
	r.eraseTenant(A.Tenant)
	if r.rows("tenants", A.Tenant) != 0 || r.rows("users", A.Tenant) != 0 {
		t.Fatal("the erase left rows")
	}
	r.sameSnapshot(bBefore, r.snapshot(B.Tenant), "B after the erase of A")

	rep, err := r.copy(tenant.Spec{Tenant: A.Tenant, Mode: tenant.ModeNew})
	if err != nil {
		t.Fatalf("the copy failed: %v", err)
	}
	for _, c := range rep.Tables {
		if c.Refused != 0 {
			t.Errorf("%s: %d rows refused (%+v)", c.Table, c.Refused, rep.Tables)
		}
	}
	after := r.snapshot(A.Tenant)
	// Two of the never-copied tables get rows of the copy's own: the marks that make the compiler rebuild the tenant (one endpoint_set and two profile
	// marks, asserted by kind below) and the notice of the restore. They are not the old rows, which the seed gave more of, or none.
	own := map[string]int{"policy_outbox": 3, "notifications": 1}
	for n := range tenant.Never() {
		if after[n] != own[n] {
			t.Errorf("%s came back with %d rows though it is never copied (the copy writes %d of its own)", n, after[n], own[n])
		}
	}
	tables, _ := tenant.Tables()
	for _, n := range tables {
		if after[n] != before[n] {
			t.Errorf("%s: %d rows after, %d before", n, after[n], before[n])
		}
	}
	if after["tenants"] != 1 {
		t.Fatal("the tenant row did not come back")
	}
	var pw *string
	var phone string
	r.env.Scan(t, `SELECT password_hash, phone_e164 FROM ctrlz.users WHERE tenant_id = $1 AND id = $2`, []any{A.Tenant, A.User}, &pw, &phone)
	if pw != nil || phone != A.Phone {
		t.Errorf("the user came back with a password hash or another phone (%v, %q)", pw != nil, phone)
	}
	var state, rid string
	r.env.Scan(t, `SELECT admin_state, resolver_id FROM ctrlz.endpoints WHERE tenant_id = $1 AND id = $2`, []any{A.Tenant, A.Endpoint}, &state, &rid)
	if state != "hard_disabled" || rid == A.ResolveID || len(rid) != 26 {
		t.Errorf("the Endpoint came back %q with resolver id %q (old %q)", state, rid, A.ResolveID)
	}
	if len(rep.Rotate) != 1 || rep.Rotate[0] != A.Endpoint {
		t.Errorf("the Endpoints to rotate: %v", rep.Rotate)
	}
	var cs string
	r.env.Scan(t, `SELECT state FROM ctrlz.ip_claims WHERE tenant_id = $1 AND id = $2`, []any{A.Tenant, A.Claim}, &cs)
	if cs != "released" {
		t.Errorf("the claim came back %q", cs)
	}
	if n := r.count(`SELECT count(*) FROM ctrlz.notifications WHERE tenant_id = $1 AND kind = 'tenant_restored'`, A.Tenant); n != 1 {
		t.Errorf("%d notices of the restore", n)
	}
	if n := r.count(`SELECT count(*) FROM ctrlz.policy_outbox WHERE tenant_id = $1 AND aggregate_type = 'endpoint_set'`, A.Tenant); n != 1 {
		t.Errorf("%d endpoint_set marks", n)
	}
	if n := r.count(`SELECT count(*) FROM ctrlz.policy_outbox WHERE tenant_id = $1 AND aggregate_type = 'profile'`, A.Tenant); n != 2 {
		t.Errorf("%d profile marks", n)
	}
	if r.stageExists() {
		t.Error("the staging schema stayed in the live database")
	}
	// Two-tenant: B has exactly what it had, and no mark or notice of A's restore is B's.
	r.sameSnapshot(bBefore, r.snapshot(B.Tenant), "B after the restore of A")
	if n := r.count(`SELECT count(*) FROM ctrlz.notifications WHERE tenant_id = $1 AND kind = 'tenant_restored'`, B.Tenant); n != 0 {
		t.Errorf("B has %d notices of A's restore", n)
	}
}

// The dry run keeps nothing and leaves the staging schema for the real copy; a copy whose numbers differ from the ones written to the audit
// row does not commit; the same copy with the right numbers does.
func TestDryRunAndTheCountsOfTheAuditRow(t *testing.T) {
	r := newRig(t)
	A := r.env.A
	r.extract(A.Tenant)
	r.eraseTenant(A.Tenant)

	dry, err := r.copy(tenant.Spec{Tenant: A.Tenant, Mode: tenant.ModeNew, DryRun: true})
	if err != nil {
		t.Fatal(err)
	}
	if r.rows("tenants", A.Tenant) != 0 || r.rows("users", A.Tenant) != 0 {
		t.Fatal("a dry run kept rows")
	}
	if !r.stageExists() {
		t.Fatal("a dry run dropped the staging schema the real copy needs")
	}
	want := dry.Totals()
	if want.Inserted == 0 {
		t.Fatal("the dry run inserted nothing")
	}
	if _, err := r.copy(tenant.Spec{Tenant: A.Tenant, Mode: tenant.ModeNew, Expect: &tenant.Counts{Inserted: want.Inserted + 1, Refused: want.Refused}}); err == nil {
		t.Fatal("a copy that differs from the audit row committed")
	}
	if r.rows("tenants", A.Tenant) != 0 || r.rows("users", A.Tenant) != 0 || !r.stageExists() {
		t.Fatal("a refused copy left rows or dropped the stage")
	}
	real, err := r.copy(tenant.Spec{Tenant: A.Tenant, Mode: tenant.ModeNew, Expect: &want})
	if err != nil {
		t.Fatal(err)
	}
	if real.Totals() != want || r.rows("tenants", A.Tenant) != 1 {
		t.Fatalf("the real copy: %+v, want %+v", real.Totals(), want)
	}
}

// A phone that another account has stops the run before the first insert (9.9).
func TestAPhoneThatAnotherAccountHasStopsTheRun(t *testing.T) {
	r := newRig(t)
	A, B := r.env.A, r.env.B
	r.extract(A.Tenant)
	r.eraseTenant(A.Tenant)
	r.env.Exec(t, `UPDATE ctrlz.users SET phone_e164 = $1 WHERE tenant_id = $2`, A.Phone, B.Tenant)
	if _, err := r.copy(tenant.Spec{Tenant: A.Tenant, Mode: tenant.ModeNew}); err == nil {
		t.Fatal("the run went on with a phone that B has")
	}
	if r.rows("tenants", A.Tenant) != 0 || r.rows("profiles", A.Tenant) != 0 {
		t.Fatal("rows were inserted before the check")
	}
	if n := r.count(`SELECT count(*) FROM ctrlz.users WHERE tenant_id = $1 AND phone_e164 = $2`, B.Tenant, A.Phone); n != 1 {
		t.Fatal("B's user changed")
	}
}

// A plan that is gone becomes the default plan, and the report says so.
func TestAPlanThatIsGoneBecomesTheDefault(t *testing.T) {
	r := newRig(t)
	A := r.env.A
	r.extract(A.Tenant)
	r.env.Exec(t, `UPDATE tenant_extract.tenants SET plan_id = gen_random_uuid()`)
	r.eraseTenant(A.Tenant)
	rep, err := r.copy(tenant.Spec{Tenant: A.Tenant, Mode: tenant.ModeNew})
	if err != nil {
		t.Fatal(err)
	}
	if !rep.PlanDefault {
		t.Error("the report does not say the plan was replaced")
	}
	if n := r.count(`SELECT count(*) FROM ctrlz.tenants t JOIN ctrlz.plans p ON p.id = t.plan_id WHERE t.id = $1 AND p.is_default`, A.Tenant); n != 1 {
		t.Error("the tenant is not on the default plan")
	}
}

// `--only profile:ID` adds the profile's own rows that are absent and nothing else: a live row of the same key is left as the tenant has
// it, an Endpoint that was deleted stays deleted, and a row whose parent is missing is refused and counted (9.9, 13.2 X7, 13.4 item 4).
func TestOnlyAProfileAddsOnlyItsRows(t *testing.T) {
	r := newRig(t)
	A, B := r.env.A, r.env.B
	r.extract(A.Tenant)
	bBefore := r.snapshot(B.Tenant)
	// The tenant deleted the profile's rules, folders, options, filters, services, block page and unblock requests, and its Endpoint; the profile
	// row is there and was renamed.
	r.must(fmt.Sprintf(`BEGIN;
SET LOCAL session_replication_role = replica;
DELETE FROM ctrlz.rules WHERE tenant_id = '%[1]s';
DELETE FROM ctrlz.rule_folders WHERE tenant_id = '%[1]s';
DELETE FROM ctrlz.profile_options WHERE tenant_id = '%[1]s';
DELETE FROM ctrlz.profile_filters WHERE tenant_id = '%[1]s';
DELETE FROM ctrlz.profile_services WHERE tenant_id = '%[1]s';
DELETE FROM ctrlz.block_pages WHERE tenant_id = '%[1]s';
DELETE FROM ctrlz.unblock_requests WHERE tenant_id = '%[1]s';
DELETE FROM ctrlz.authorized_ips WHERE tenant_id = '%[1]s';
DELETE FROM ctrlz.endpoint_ddns_hosts WHERE tenant_id = '%[1]s';
DELETE FROM ctrlz.schedule_windows WHERE tenant_id = '%[1]s';
DELETE FROM ctrlz.clients WHERE tenant_id = '%[1]s';
DELETE FROM ctrlz.ip_claims WHERE tenant_id = '%[1]s';
DELETE FROM ctrlz.endpoints WHERE tenant_id = '%[1]s';
UPDATE ctrlz.profiles SET name = 'edited' WHERE tenant_id = '%[1]s' AND id = '%[2]s';
COMMIT;`, A.Tenant, A.Profile))
	aBefore := r.snapshot(A.Tenant)

	// The script is refused before it reaches the database (r.copy would end the test on that error, as it should for every other caller).
	if _, err := tenant.CopyScript(tenant.Spec{Tenant: A.Tenant, Mode: tenant.ModeOnly}); err == nil {
		t.Fatal("a live tenant with no --only was accepted")
	}
	rep, err := r.copy(tenant.Spec{Tenant: A.Tenant, Mode: tenant.ModeOnly, Only: []tenant.Only{{Kind: "profile", ID: A.Profile}}})
	if err != nil {
		t.Fatalf("the copy failed: %v", err)
	}
	got := r.snapshot(A.Tenant)
	for _, n := range []string{"rules", "rule_folders", "profile_options", "profile_filters", "profile_services", "block_pages"} {
		if got[n] != aBefore[n]+1 {
			t.Errorf("%s: %d rows, want %d", n, got[n], aBefore[n]+1)
		}
	}
	for _, n := range []string{"endpoints", "clients", "ip_claims", "authorized_ips", "endpoint_ddns_hosts", "schedule_windows", "users", "profiles", "tenants"} {
		if got[n] != aBefore[n] {
			t.Errorf("%s changed: %d -> %d", n, aBefore[n], got[n])
		}
	}
	var name string
	r.env.Scan(t, `SELECT name FROM ctrlz.profiles WHERE tenant_id = $1 AND id = $2`, []any{A.Tenant, A.Profile}, &name)
	if name != "edited" {
		t.Errorf("a live row was turned back: %q", name)
	}
	// The unblock request names an Endpoint that is gone: refused, counted, and nothing else is.
	for _, c := range rep.Tables {
		want := 0
		if c.Table == "unblock_requests" {
			want = 1
		}
		if c.Refused != want {
			t.Errorf("%s: %d refused, want %d", c.Table, c.Refused, want)
		}
		if c.Table == "profiles" && (c.Present != 1 || c.Inserted != 0) {
			t.Errorf("profiles: %+v", c)
		}
	}
	if len(rep.Rotate) != 0 {
		t.Errorf("a profile restore rotates %v", rep.Rotate)
	}
	r.sameSnapshot(bBefore, r.snapshot(B.Tenant), "B")
}

// `--only endpoint:ID` brings the Endpoint back with another identity, hard_disabled, with its addresses and claims, and no profile.
func TestOnlyAnEndpointComesBackWithAnotherIdentity(t *testing.T) {
	r := newRig(t)
	A, B := r.env.A, r.env.B
	r.extract(A.Tenant)
	bBefore := r.snapshot(B.Tenant)
	r.must(fmt.Sprintf(`BEGIN;
SET LOCAL session_replication_role = replica;
DELETE FROM ctrlz.authorized_ips WHERE tenant_id = '%[1]s';
DELETE FROM ctrlz.endpoint_ddns_hosts WHERE tenant_id = '%[1]s';
DELETE FROM ctrlz.schedule_windows WHERE tenant_id = '%[1]s';
DELETE FROM ctrlz.clients WHERE tenant_id = '%[1]s';
DELETE FROM ctrlz.ip_claims WHERE tenant_id = '%[1]s';
DELETE FROM ctrlz.unblock_requests WHERE tenant_id = '%[1]s';
DELETE FROM ctrlz.endpoints WHERE tenant_id = '%[1]s';
COMMIT;`, A.Tenant))
	rep, err := r.copy(tenant.Spec{Tenant: A.Tenant, Mode: tenant.ModeOnly, Only: []tenant.Only{{Kind: "endpoint", ID: A.Endpoint}}})
	if err != nil {
		t.Fatalf("the copy failed: %v", err)
	}
	var state, rid string
	r.env.Scan(t, `SELECT admin_state, resolver_id FROM ctrlz.endpoints WHERE tenant_id = $1 AND id = $2`, []any{A.Tenant, A.Endpoint}, &state, &rid)
	if state != "hard_disabled" || rid == A.ResolveID {
		t.Errorf("the Endpoint is %q with resolver id %q (old %q)", state, rid, A.ResolveID)
	}
	if len(rep.Rotate) != 1 || rep.Rotate[0] != A.Endpoint {
		t.Errorf("to rotate: %v", rep.Rotate)
	}
	for _, n := range []string{"authorized_ips", "endpoint_ddns_hosts", "ip_claims", "clients", "schedule_windows"} {
		if r.rows(n, A.Tenant) != 1 {
			t.Errorf("%s of the Endpoint did not come back", n)
		}
	}
	// A second restore of an Endpoint that is live changes nothing, and brings back no address of it.
	r.must(fmt.Sprintf(`DELETE FROM ctrlz.authorized_ips WHERE tenant_id = '%s'`, A.Tenant))
	r.extract(A.Tenant) // a new staging schema of the state before the second run
	if _, err := r.copy(tenant.Spec{Tenant: A.Tenant, Mode: tenant.ModeOnly, Only: []tenant.Only{{Kind: "endpoint", ID: A.Endpoint}}}); err != nil {
		t.Fatal(err)
	}
	if r.rows("authorized_ips", A.Tenant) != 0 {
		t.Error("an address came back to an Endpoint that exists")
	}
	r.sameSnapshot(bBefore, r.snapshot(B.Tenant), "B")
}

// A tenant inside its seven days that its own user ended is put back to `active`, the erasure is marked undone, and nothing is copied (9.9).
// The seed gives every tenant a number to settle. A's goes, and B's stays: it must not hold A back.
func TestAnErasureInsideItsGraceIsUndone(t *testing.T) {
	r := newRig(t)
	A, B := r.env.A, r.env.B
	r.env.Exec(t, `DELETE FROM ctrlz.restore_phones WHERE tenant_id = $1`, A.Tenant)
	r.env.Exec(t, `UPDATE ctrlz.tenants SET status = 'deleting', deleted_at = now() WHERE id = $1`, A.Tenant)
	r.env.Exec(t, `INSERT INTO ctrlz.account_erasures (tenant_id, requested_by, keep_analytics) VALUES ($1, 'user', false)`, A.Tenant)
	aBefore, bBefore := r.snapshot(A.Tenant), r.snapshot(B.Tenant)
	if _, err := r.copy(tenant.Spec{Tenant: A.Tenant, Mode: tenant.ModeUndoWindow, UndoErasure: true}); err != nil {
		t.Fatal(err)
	}
	var status string
	r.env.Scan(t, `SELECT status FROM ctrlz.tenants WHERE id = $1`, []any{A.Tenant}, &status)
	if status != "active" {
		t.Errorf("status %q", status)
	}
	if n := r.count(`SELECT count(*) FROM ctrlz.account_erasures WHERE tenant_id = $1 AND undone_at IS NULL`, A.Tenant); n != 0 {
		t.Errorf("%d erasure rows are not undone", n)
	}
	got := r.snapshot(A.Tenant)
	for k, v := range aBefore {
		if k == "notifications" || k == "policy_outbox" {
			continue // the notice and the marks are the restore's own
		}
		if got[k] != v {
			t.Errorf("%s: %d -> %d", k, v, got[k])
		}
	}
	r.sameSnapshot(bBefore, r.snapshot(B.Tenant), "B")
	if n := r.count(`SELECT count(*) FROM ctrlz.account_erasures WHERE tenant_id = $1 AND undone_at IS NOT NULL`, B.Tenant); n != 0 {
		t.Error("B's erasure rows were touched")
	}
}

// TestAnErasureUndoneOnTheHostKeepsTheSanctions (ACCOUNT-C5-3): the deletion of a suspended account released its account hold and an
// Endpoint hold and wrote them on the erasure row, and the host's --undo-erasure puts the account back suspended and held, as the panel's
// undo does. B is being deleted too, with a held Endpoint on its own row, and does not move. Catches: the status written as `active`;
// was_held or held_endpoint_ids ignored; the row read with no tenant; the row read after it was marked undone.
func TestAnErasureUndoneOnTheHostKeepsTheSanctions(t *testing.T) {
	r := newRig(t)
	A, B := r.env.A, r.env.B
	r.env.Exec(t, `UPDATE ctrlz.tenants SET status = 'deleting', deleted_at = now() WHERE id IN ($1, $2)`, A.Tenant, B.Tenant)
	r.env.Exec(t, `INSERT INTO ctrlz.account_erasures (tenant_id, requested_by, keep_analytics, was_suspended, was_held, held_endpoint_ids)
		VALUES ($1, 'admin', false, true, true, ARRAY[$2::uuid])`, A.Tenant, A.Endpoint)
	r.env.Exec(t, `INSERT INTO ctrlz.account_erasures (tenant_id, requested_by, keep_analytics, held_endpoint_ids)
		VALUES ($1, 'admin', false, ARRAY[$2::uuid])`, B.Tenant, B.Endpoint)
	bBefore := r.snapshot(B.Tenant)
	if _, err := r.copy(tenant.Spec{Tenant: A.Tenant, Mode: tenant.ModeUndoWindow, UndoErasure: true}); err != nil {
		t.Fatal(err)
	}
	state := func(tn, ep uuid.UUID) string {
		t.Helper()
		var s string
		r.env.Scan(t, `SELECT t.status || '/' || t.admin_hold || '/' || e.admin_hold FROM ctrlz.tenants t
			JOIN ctrlz.endpoints e ON e.tenant_id = t.id WHERE t.id = $1 AND e.id = $2`, []any{tn, ep}, &s)
		return s
	}
	if got := state(A.Tenant, A.Endpoint); got != "suspended/true/true" {
		t.Errorf("A came back %s, want suspended/true/true", got)
	}
	if got := state(B.Tenant, B.Endpoint); got != "deleting/false/false" {
		t.Errorf("B is %s, want deleting/false/false", got)
	}
	if n := r.count(`SELECT count(*) FROM ctrlz.account_erasures WHERE tenant_id = $1 AND undone_at IS NULL`, A.Tenant); n != 0 {
		t.Errorf("%d erasure rows of A are not undone", n)
	}
	r.sameSnapshot(bBefore, r.snapshot(B.Tenant), "B")
}

// TestAPurgedAccountComesBackWithItsSanctions (ACCJ-C1-1, ACCJ-S1-2): A was suspended with an account hold and an Endpoint hold, deleted and
// purged. The point is inside the deletion window, so the copied row is `deleting` with no hold, and the erasure's row is all that says what
// was ended. B is being deleted with its own facts and does not move. Catches: the facts not applied to a re-made account; the status of the
// copy left `active`; the row read with no tenant or after it was marked undone.
func TestAPurgedAccountComesBackWithItsSanctions(t *testing.T) {
	r := newRig(t)
	A, B := r.env.A, r.env.B
	r.env.Exec(t, `UPDATE ctrlz.tenants SET status = 'deleting', deleted_at = now() WHERE id IN ($1, $2)`, A.Tenant, B.Tenant)
	r.extract(A.Tenant)
	r.eraseTenant(A.Tenant)
	r.env.Exec(t, `INSERT INTO ctrlz.account_erasures (tenant_id, requested_by, keep_analytics, purged_at, was_suspended, was_held, held_endpoint_ids)
		VALUES ($1, 'admin', false, now(), true, true, ARRAY[$2::uuid])`, A.Tenant, A.Endpoint)
	r.env.Exec(t, `INSERT INTO ctrlz.account_erasures (tenant_id, requested_by, keep_analytics, was_suspended, was_held, held_endpoint_ids)
		VALUES ($1, 'admin', false, true, true, ARRAY[$2::uuid])`, B.Tenant, B.Endpoint)
	bBefore := r.snapshot(B.Tenant)

	rep, err := r.copy(tenant.Spec{Tenant: A.Tenant, Mode: tenant.ModeNew, UndoErasure: true})
	if err != nil {
		t.Fatalf("the copy failed: %v", err)
	}
	if !rep.Kept {
		t.Error("the report does not say that a sanction is kept")
	}
	state := func(tn, ep uuid.UUID) string {
		t.Helper()
		var s string
		r.env.Scan(t, `SELECT t.status || '/' || t.admin_hold || '/' || e.admin_hold FROM ctrlz.tenants t
			JOIN ctrlz.endpoints e ON e.tenant_id = t.id WHERE t.id = $1 AND e.id = $2`, []any{tn, ep}, &s)
		return s
	}
	if got := state(A.Tenant, A.Endpoint); got != "suspended/true/true" {
		t.Errorf("A came back %s, want suspended/true/true", got)
	}
	if got := state(B.Tenant, B.Endpoint); got != "deleting/false/false" {
		t.Errorf("B is %s, want deleting/false/false", got)
	}
	if n := r.count(`SELECT count(*) FROM ctrlz.account_erasures WHERE tenant_id = $1 AND undone_at IS NULL`, A.Tenant); n != 0 {
		t.Errorf("%d erasure rows of A are not undone", n)
	}
	if n := r.count(`SELECT count(*) FROM ctrlz.account_erasures WHERE tenant_id = $1 AND undone_at IS NOT NULL`, B.Tenant); n != 0 {
		t.Error("B's erasure row was ended")
	}
	r.sameSnapshot(bBefore, r.snapshot(B.Tenant), "B")
}

// gatewayHost is as much of a tenant.Host as a run needs to reach the recovery: what it does before that is the look at the live database.
type gatewayHost struct {
	tenant.Host
	r *rig
}

var errRecovery = errors.New("the recovery was reached")

func (h gatewayHost) Live(_ context.Context, s string) (string, error) { return h.r.run(s) }
func (h gatewayHost) RecoverScratch(context.Context) error             { return errRecovery }
func (h gatewayHost) ScratchStop(context.Context) error                { return nil }

// TestTheGatewayQuestionOnTheRealSchema (ACCJ-S1-1): the run for a tenant that is gone stops before the recovery while no routed gateway can
// send, and goes on to it once one can. A gateway that is not routed, or whose credentials were judged unusable, does not count.
func TestTheGatewayQuestionOnTheRealSchema(t *testing.T) {
	r := newRig(t)
	gone := uuid.New()
	run := func() error {
		return tenant.Run(r.env.Ctx, gatewayHost{r: r}, tenant.Options{Tenant: gone, Ops: t.TempDir()})
	}
	stopped := func(err error) bool { return err != nil && strings.Contains(err.Error(), "--accept-no-sign-in") }
	r.env.ResetSMS(t)
	if err := run(); !stopped(err) {
		t.Fatalf("no gateway: %v", err)
	}
	id := r.env.AddGateway(t, nil, authtest.Gateway{Provider: "noop", Role: "disabled"})
	if err := run(); !stopped(err) {
		t.Errorf("a gateway that is not routed: %v", err)
	}
	r.env.Exec(t, `UPDATE ctrlz.sms_gateways SET role = 'primary' WHERE id = $1`, id)
	if err := run(); !errors.Is(err, errRecovery) {
		t.Errorf("a routed gateway: %v", err)
	}
	// unusable_now is generated: what makes it true is the worker's judgement of the credentials the row holds, here none.
	r.env.Exec(t, `UPDATE ctrlz.sms_gateways SET unusable_ct_sum = sha256(coalesce(credentials_ct, ''::bytea)) WHERE id = $1`, id)
	if err := run(); !stopped(err) {
		t.Errorf("a gateway with unusable credentials: %v", err)
	}
}

// phoneHost runs the phone command's scripts on the rig's database and records the audit note.
type phoneHost struct {
	r     *rig
	notes []map[string]string
}

func (h *phoneHost) Live(_ context.Context, s string) (string, error) { return h.r.run(s) }
func (h *phoneHost) Note(_ context.Context, f map[string]string) error {
	h.notes = append(h.notes, f)
	return nil
}

// `restore phone` (9.7), two-tenant: the number the operator picks is set, A's user has no session or refresh token left and no kept number,
// and B's user keeps its number, its session and its kept number. A number that B's account has is refused, with nothing changed.
func TestRestorePhoneSettlesOneAccountOnce(t *testing.T) {
	r := newRig(t)
	A, B := r.env.A, r.env.B
	keptA := "+98913200000" + fmt.Sprint(A.Index)
	h := &phoneHost{r: r}

	// B has A's kept number: refused, nothing moves.
	r.env.Exec(t, `UPDATE ctrlz.users SET phone_e164 = $1 WHERE tenant_id = $2`, keptA, B.Tenant)
	if err := phone.Settle(r.env.Ctx, h, A.Tenant, strings.NewReader("1\n"), &strings.Builder{}); err == nil {
		t.Fatal("a number that another account has was set")
	}
	if len(h.notes) != 0 || r.count(`SELECT count(*) FROM ctrlz.restore_phones WHERE tenant_id = $1`, A.Tenant) != 1 ||
		r.count(`SELECT count(*) FROM ctrlz.sessions WHERE tenant_id = $1`, A.Tenant) != 1 {
		t.Fatal("a refused choice changed something or wrote a row")
	}
	r.env.Exec(t, `UPDATE ctrlz.users SET phone_e164 = $1 WHERE tenant_id = $2`, B.Phone, B.Tenant)

	bBefore := r.snapshot(B.Tenant)
	if err := phone.Settle(r.env.Ctx, h, A.Tenant, strings.NewReader("1\n"), &strings.Builder{}); err != nil {
		t.Fatal(err)
	}
	var got string
	r.env.Scan(t, `SELECT phone_e164 FROM ctrlz.users WHERE tenant_id = $1 AND id = $2`, []any{A.Tenant, A.User}, &got)
	if got != keptA {
		t.Errorf("the number is %q", got)
	}
	for _, tb := range []string{"restore_phones", "sessions", "refresh_tokens"} {
		if n := r.rows(tb, A.Tenant); n != 0 {
			t.Errorf("%s of A: %d rows left", tb, n)
		}
	}
	if len(h.notes) != 1 || h.notes[0]["choice"] != "changed" {
		t.Errorf("notes %v", h.notes)
	}
	r.sameSnapshot(bBefore, r.snapshot(B.Tenant), "B")
	// Once: a second run has nothing to settle and writes no second row.
	if err := phone.Settle(r.env.Ctx, h, A.Tenant, strings.NewReader("0\n"), &strings.Builder{}); err != nil || len(h.notes) != 1 {
		t.Fatalf("a second run: %v, %d notes", err, len(h.notes))
	}
	// The account may be activated now (the database refused it while a kept number was left).
	r.env.Exec(t, `UPDATE ctrlz.tenants SET status = 'suspended' WHERE id = $1`, A.Tenant)
	r.env.Exec(t, `UPDATE ctrlz.tenants SET status = 'active' WHERE id = $1`, A.Tenant)
}
