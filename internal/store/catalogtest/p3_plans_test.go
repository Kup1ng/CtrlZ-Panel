package catalogtest_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/Kup1ng/CtrlZ-Panel/internal/migrate"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
	"github.com/Kup1ng/CtrlZ-Panel/internal/testpg"
)

// Tests of the plans model of migration 0074 (D56, T-562, spec P3 2.4). Every test of the cap
// readers uses two tenants on two different plans, so a reader that reads the wrong tenant's plan,
// or the default plan for everybody, fails.

// planCols are the twelve limit columns of a plan, in the order of the migrations.
var planCols = []string{"max_profiles", "max_endpoints", "max_clients_per_endpoint", "max_authorized_ips", "max_api_tokens",
	"max_rules_per_request", "max_rules_per_profile", "max_wildcards_per_profile", "max_realtime_sessions",
	"max_publishes_per_hour", "max_ip_claims", "max_log_rows_per_day"}

// insertPlan adds a plan that copies the default plan's limits and returns its id.
func (h *harness) insertPlan(name string) uuid.UUID {
	h.t.Helper()
	var id uuid.UUID
	cols := strings.Join(planCols, ", ")
	if err := h.super.QueryRow(h.ctx, `INSERT INTO ctrlz.plans (name, `+cols+`) SELECT $1, `+cols+
		` FROM ctrlz.plans WHERE is_default RETURNING id`, name).Scan(&id); err != nil {
		h.t.Fatalf("insert plan %s: %v", name, err)
	}
	return id
}

// commit runs the statements in one transaction and commits, and returns the SQLSTATE of the first
// failure ("" for none). The deferred check of plans_one_default_row runs here, at the commit, which
// a rolled-back h.try never reaches.
func (h *harness) commit(sqls ...string) string {
	h.t.Helper()
	tx, err := h.super.Begin(h.ctx)
	if err != nil {
		h.t.Fatal(err)
	}
	defer tx.Rollback(h.ctx)
	for _, s := range sqls {
		if _, err := tx.Exec(h.ctx, s); err != nil {
			if pe := pgErr(err); pe != nil {
				return pe.Code
			}
			h.t.Fatalf("%s: %v", s, err)
		}
	}
	if err := tx.Commit(h.ctx); err != nil {
		if pe := pgErr(err); pe != nil {
			return pe.Code
		}
		h.t.Fatalf("commit: %v", err)
	}
	return ""
}

func (h *harness) str(sql string, args ...any) string {
	h.t.Helper()
	var s string
	if err := h.super.QueryRow(h.ctx, sql, args...).Scan(&s); err != nil {
		h.t.Fatalf("%s: %v", sql, err)
	}
	return s
}

// TestPlansModel: the table the migration made, its CHECKs, the one default, and the rule that a
// plan in use or the default is never deleted.
func TestPlansModel(t *testing.T) {
	h := newHarness(t, testpg.Need(t, cluster))

	// The free plan holds the values entitlement_defaults held (D31 numbers, 10,000 rules per request
	// since P2), and every tenant is on it.
	want := map[string]int{"max_profiles": 20, "max_endpoints": 50, "max_clients_per_endpoint": 1000, "max_authorized_ips": 50,
		"max_api_tokens": 10, "max_rules_per_request": 10000, "max_rules_per_profile": 10000, "max_wildcards_per_profile": 1000,
		"max_realtime_sessions": 3, "max_publishes_per_hour": 120, "max_ip_claims": 50, "max_log_rows_per_day": 60_000_000}
	if len(want) != len(planCols) {
		t.Fatalf("the test knows %d limits, the plans table %d", len(want), len(planCols))
	}
	for col, n := range want {
		if got := h.one(`SELECT ` + col + ` FROM ctrlz.plans WHERE is_default`); got != n {
			t.Errorf("the free plan's %s is %d, want %d", col, got, n)
		}
	}
	if n := h.one(`SELECT count(*) FROM ctrlz.plans`); n != 1 {
		t.Errorf("%d plans, want only the free one", n)
	}
	if name := h.str(`SELECT name FROM ctrlz.plans WHERE is_default`); name != "Free" {
		t.Errorf("the default plan is %q", name)
	}
	if n := h.one(`SELECT count(*) FROM ctrlz.tenants WHERE plan_id = (SELECT id FROM ctrlz.plans WHERE is_default)`); n != 2 {
		t.Errorf("%d seeded tenants on the free plan, want 2", n)
	}

	// The CHECKs, NOT NULLs and the unique name are those of the table it replaces.
	for _, c := range []struct{ what, sql, code string }{
		{"a negative limit", `UPDATE ctrlz.plans SET max_profiles = -1`, "23514"},
		{"a NULL limit", `UPDATE ctrlz.plans SET max_endpoints = NULL`, "23502"},
		{"a limit of zero", `UPDATE ctrlz.plans SET max_ip_claims = 0`, ""},
		{"rules per profile above the document bound", `UPDATE ctrlz.plans SET max_rules_per_profile = 10001`, "23514"},
		{"rules per profile at the document bound", `UPDATE ctrlz.plans SET max_rules_per_profile = 10000`, ""},
		{"an empty name", `UPDATE ctrlz.plans SET name = ''`, "23514"},
		{"a name of 65 characters", `UPDATE ctrlz.plans SET name = repeat('x', 65)`, "23514"},
		{"a limit-less plan", `INSERT INTO ctrlz.plans (name) VALUES ('Empty')`, "23502"},
		{"a second plan of the same name", `INSERT INTO ctrlz.plans (name, ` + strings.Join(planCols, ", ") + `) SELECT name, ` +
			strings.Join(planCols, ", ") + ` FROM ctrlz.plans`, "23505"},
		{"a second default", `INSERT INTO ctrlz.plans (name, is_default, ` + strings.Join(planCols, ", ") + `) SELECT 'Other', true, ` +
			strings.Join(planCols, ", ") + ` FROM ctrlz.plans`, "23505"},
		{"a tenant on no plan", `UPDATE ctrlz.tenants SET plan_id = NULL`, "23502"},
		{"a tenant on a plan that does not exist", `UPDATE ctrlz.tenants SET plan_id = gen_random_uuid()`, "23503"},
	} {
		if got := h.try("", nil, c.sql); got != c.code {
			t.Errorf("%s: SQLSTATE %q, want %q", c.what, got, c.code)
		}
	}

	free := h.str(`SELECT id::text FROM ctrlz.plans WHERE is_default`)
	small := h.insertPlan("Small")
	spare := h.insertPlan("Spare")
	// A plan nobody uses goes.
	if code := h.commit(fmt.Sprintf(`DELETE FROM ctrlz.plans WHERE id = '%s'`, spare)); code != "" {
		t.Errorf("deleting an unused plan: %q", code)
	}
	// A plan a tenant uses does not, and neither does the default while a tenant is on it.
	b := h.B.Tenant.String()
	h.exec(`UPDATE ctrlz.tenants SET plan_id = $1 WHERE id = $2`, small, b)
	if got := h.try("", nil, `DELETE FROM ctrlz.plans WHERE id = $1`, small); got != "23001" {
		t.Errorf("deleting a plan a tenant uses: %q, want 23001", got)
	}
	if got := h.try("", nil, `DELETE FROM ctrlz.plans WHERE id = $1`, free); got != "23001" {
		t.Errorf("deleting the plan the other tenant is on: %q, want 23001", got)
	}
	// The default cannot be unset, nor deleted when no tenant holds it: the commit finds none.
	if got := h.commit(`UPDATE ctrlz.plans SET is_default = false WHERE is_default`); got != "23514" {
		t.Errorf("unsetting the default: %q, want 23514 at commit", got)
	}
	if got := h.commit(`UPDATE ctrlz.tenants SET plan_id = '`+small.String()+`'`, `DELETE FROM ctrlz.plans WHERE is_default`); got != "23514" {
		t.Errorf("deleting the default plan: %q, want 23514 at commit", got)
	}
	if n := h.one(`SELECT count(*) FROM ctrlz.plans WHERE is_default AND id = $1`, free); n != 1 {
		t.Errorf("the refused changes left the default as %d rows", n)
	}
	// Moving the default is two statements in one transaction, and leaves exactly one.
	if got := h.commit(`UPDATE ctrlz.plans SET is_default = false WHERE is_default`,
		`UPDATE ctrlz.plans SET is_default = true WHERE name = 'Small'`); got != "" {
		t.Errorf("moving the default: %q", got)
	}
	if name := h.str(`SELECT name FROM ctrlz.plans WHERE is_default`); name != "Small" {
		t.Errorf("after the move the default is %q", name)
	}
	// Two defaults in one transaction fail at once (the unique index), not at commit.
	if got := h.commit(`UPDATE ctrlz.plans SET is_default = true WHERE name = 'Free'`); got != "23505" {
		t.Errorf("a second default: %q, want 23505", got)
	}
}

// TestPlansReach: what each role can read of a plan, and that the tenant role reads only its own,
// through ctrlz_fn.tenant_plan().
func TestPlansReach(t *testing.T) {
	h := newHarness(t, testpg.Need(t, cluster))
	a, b := h.A.Tenant.String(), h.B.Tenant.String()
	small := h.insertPlan("Small")
	h.exec(`UPDATE ctrlz.plans SET max_profiles = 3 WHERE id = $1`, small)
	h.exec(`UPDATE ctrlz.tenants SET plan_id = $1 WHERE id = $2`, small, b)

	// No role that serves a tenant reads the table, and none but the worker and the hub reads the column: since P7 the worker reads
	// tenants.plan_id to page the tenants of a plan whose limits changed (3 item 1, 7.2), and the hub reads it for the log ceiling of
	// its ingest maps (P5 5.6), with the two columns of plans it needs and no other.
	for _, role := range []string{"tenant", "worker", "hub"} {
		if !h.denied(role, &a, `SELECT name FROM ctrlz.plans`) {
			t.Errorf("%s read plans", role)
		}
		if got, want := h.denied(role, &a, `SELECT plan_id FROM ctrlz.tenants`), role != "worker" && role != "hub"; got != want {
			t.Errorf("%s: tenants.plan_id refused = %v, want %v", role, got, want)
		}
	}
	// The function answers the caller's own plan.
	for _, c := range []struct {
		role, tenant, plan string
		profiles           int
	}{{"tenant", a, "Free", 20}, {"tenant", b, "Small", 3}, {"worker", a, "Free", 20}, {"worker", b, "Small", 3}} {
		tenant := c.tenant
		h.inTx(h.super, c.role, &tenant, func(tx pgx.Tx) {
			var name string
			var profiles, rows int
			r, err := tx.Query(h.ctx, `SELECT name, max_profiles FROM ctrlz_fn.tenant_plan()`)
			if err != nil {
				t.Fatal(err)
			}
			for r.Next() {
				rows++
				if err := r.Scan(&name, &profiles); err != nil {
					t.Fatal(err)
				}
			}
			r.Close()
			if rows != 1 || name != c.plan || profiles != c.profiles {
				t.Errorf("%s of %s: %d rows, plan %q with %d profiles, want %q with %d", c.role, c.plan, rows, name, profiles, c.plan, c.profiles)
			}
		})
	}
	// No tenant setting, no plan.
	h.inTx(h.super, "tenant", nil, func(tx pgx.Tx) {
		if _, err := tx.Exec(h.ctx, `SELECT pg_catalog.set_config('ctrlz.tenant_id', '', true)`); err != nil {
			t.Fatal(err)
		}
		if n, err := count(h.ctx, tx, `SELECT count(*) FROM ctrlz_fn.tenant_plan()`); err != nil || n != 0 {
			t.Errorf("the plan of no tenant: %d rows, %v", n, err)
		}
	})
	// Roles with no business in a tenant's plan cannot call it.
	for _, role := range []string{"hub", "compiler", "admin"} {
		if !h.denied(role, &a, `SELECT * FROM ctrlz_fn.tenant_plan()`) {
			t.Errorf("%s called tenant_plan", role)
		}
	}
	// The admin and the compiler read the table. The compiler writes nothing of it; the admin writes plans since P7 (3 item 2, 7.1), so the
	// statements below are refused by no privilege (a WHERE that selects no row keeps them from touching a plan, and the insert is rolled back).
	for _, role := range []string{"admin", "compiler"} {
		if h.denied(role, nil, `SELECT name, max_profiles FROM ctrlz.plans`) {
			t.Errorf("%s cannot read plans", role)
		}
	}
	for _, w := range []string{`UPDATE ctrlz.plans SET max_profiles = 1`, `DELETE FROM ctrlz.plans`,
		`INSERT INTO ctrlz.plans (name) VALUES ('x')`} {
		if !h.denied("compiler", nil, w) {
			t.Errorf("compiler ran %q", w)
		}
	}
	cols := strings.Join(planCols, ", ")
	for _, w := range []string{`UPDATE ctrlz.plans SET max_profiles = max_profiles WHERE false`, `DELETE FROM ctrlz.plans WHERE false`,
		`INSERT INTO ctrlz.plans (name, ` + cols + `) SELECT 'admin-made', ` + cols + ` FROM ctrlz.plans WHERE is_default`} {
		if h.denied("admin", nil, w) {
			t.Errorf("admin was refused %q, which the plan routes of P7 run", w)
		}
	}
	// The admin moves a tenant between plans since P7 (3 item 1, 7.2: admin U gains plan_id; the route writes the audit row). No other role does,
	// and the admin's grant is that one column: it still cannot rewrite the tenant's status through this statement's neighbours.
	if h.denied("admin", nil, `UPDATE ctrlz.tenants SET plan_id = plan_id WHERE false`) {
		t.Error("the admin was refused the plan change that the plan routes of P7 run")
	}
	for _, role := range []string{"tenant", "worker", "hub", "compiler"} {
		if !h.denied(role, nil, `UPDATE ctrlz.tenants SET plan_id = plan_id WHERE false`) {
			t.Errorf("%s changed a tenant's plan with no route and no audit row behind it", role)
		}
	}
	// ctrlz_auth reads three columns, no name and no limit but max_ip_claims.
	if h.denied("auth", nil, `SELECT id, is_default, max_ip_claims FROM ctrlz.plans`) {
		t.Error("auth cannot read what the creators and the claim functions need")
	}
	if !h.denied("auth", nil, `SELECT max_profiles FROM ctrlz.plans`) {
		t.Error("auth read max_profiles")
	}
}

// tenantCount counts rows of one tenant in a table, as the superuser, so a test can say nothing was removed.
func (h *harness) tenantCount(table string, tenant uuid.UUID) (n int) {
	h.t.Helper()
	if err := h.super.QueryRow(h.ctx, `SELECT count(*) FROM ctrlz.`+table+` WHERE tenant_id = $1`, tenant).Scan(&n); err != nil {
		h.t.Fatalf("count %s: %v", table, err)
	}
	return n
}

// TestCapStatementsRefuseWhenThePlanCannotBeRead: a tenant whose plan tenant_plan() cannot return has
// no limit to compare with, and the statements refuse (spec 2.4, item 7), as the claim functions do.
// A restrictive policy hides tenant B from the function's owner, which is the shape of a later change
// that filters tenants by status; the statements must not read the NULL cap as "no cap".
func TestCapStatementsRefuseWhenThePlanCannotBeRead(t *testing.T) {
	l := newClaimLab(t)
	h := l.h
	h.exec(`UPDATE ctrlz.tenant_entitlements SET max_profiles = 50, max_rules_per_profile = 50, max_wildcards_per_profile = 50 WHERE tenant_id = $1`, l.B.Tenant)

	type result struct{ profile, rule, wildcard, capRules bool }
	run := func(tag string) (r result) {
		t.Helper()
		err := l.tenant.WithTenant(h.ctx, l.B.Tenant, store.TxOpts{}, func(tx store.Tx) error {
			_, w, err := tx.ProfileCreate("cap-"+tag, "custom")
			if err != nil {
				return err
			}
			r.profile = w.Yes()
			pw, g, err := tx.ProfileGuard(l.B.Profile)
			if err != nil || !g.Yes() {
				t.Fatalf("guard: %v %v", err, g.Yes())
			}
			_, w, err = tx.RulesInsert(pw, []store.NewRule{{Key: tag + ".plain.example.com", MatchKind: "domain", Action: "block", Enabled: true}})
			if err != nil {
				return err
			}
			r.rule = w.Yes()
			_, w, err = tx.RulesInsert(pw, []store.NewRule{{Key: "*." + tag + ".wild.example.com", MatchKind: "subdomains", Action: "block", Enabled: true}})
			if err != nil {
				return err
			}
			r.wildcard = w.Yes()
			rules, _, err := tx.RulesCapReached(pw, 1, 0)
			r.capRules = rules
			return err
		})
		if err != nil {
			t.Fatalf("%s: %v", tag, err)
		}
		return r
	}
	if got := run("before"); !got.profile || !got.rule || !got.wildcard || got.capRules {
		t.Fatalf("B with room: %+v", got)
	}
	h.exec(fmt.Sprintf(`CREATE POLICY hide_b ON ctrlz.tenants AS RESTRICTIVE FOR SELECT TO ctrlz_scoped USING (id <> '%s')`, l.B.Tenant))
	if got := run("after"); got.profile || got.rule || got.wildcard || !got.capRules {
		t.Errorf("B with no readable plan: %+v, want every create refused and the cap reported", got)
	}
}

// TestLimitFunctionsReadOverrideThenPlan: the two claim functions (D82) name the override table and the
// plans table and no table that no longer exists.
func TestLimitFunctionsReadOverrideThenPlan(t *testing.T) {
	h := newHarness(t, testpg.Need(t, cluster))
	for _, fn := range []string{"ip_claim_link", "ip_claim_admin_add"} {
		def := h.str(`SELECT pg_get_functiondef(p.oid) FROM pg_proc p WHERE p.pronamespace = 'ctrlz_fn'::regnamespace AND p.proname = $1`, fn)
		for _, want := range []string{"COALESCE(te.max_ip_claims, p.max_ip_claims)", "ctrlz.plans p", "ctrlz.tenant_entitlements te"} {
			if !strings.Contains(def, want) {
				t.Errorf("%s does not contain %q", fn, want)
			}
		}
	}
}

// TestNewTenantsTakeTheDefaultPlan: the two creators of a tenant put it on the plan that is the
// default when they run, so a function that named the free plan by id would fail the second half.
func TestNewTenantsTakeTheDefaultPlan(t *testing.T) {
	h := newHarness(t, testpg.Need(t, cluster))
	planOf := func(tx pgx.Tx, tenant uuid.UUID) (name string) {
		t.Helper()
		// The creators run as a service role; the superuser reads what they made, in the same transaction.
		if _, err := tx.Exec(h.ctx, `RESET ROLE`); err != nil {
			t.Fatal(err)
		}
		if err := tx.QueryRow(h.ctx, `SELECT p.name FROM ctrlz.tenants t JOIN ctrlz.plans p ON p.id = t.plan_id WHERE t.id = $1`, tenant).Scan(&name); err != nil {
			t.Fatalf("the new tenant has no plan: %v", err)
		}
		return name
	}
	adminCreates := func(phone string) string {
		var plan string
		h.inTx(h.super, "admin", nil, func(tx pgx.Tx) {
			var tenant, user uuid.UUID
			if err := tx.QueryRow(h.ctx, `SELECT tenant_id, user_id FROM ctrlz_fn.admin_create_user($1, 'hash', 'fa')`, phone).Scan(&tenant, &user); err != nil {
				t.Fatalf("admin_create_user: %v", err)
			}
			plan = planOf(tx, tenant)
		})
		return plan
	}
	if got := adminCreates("+989121110001"); got != "Free" {
		t.Errorf("admin_create_user: plan %q, want the default, Free", got)
	}

	// Move the default.
	h.insertPlan("Pro")
	if code := h.commit(`UPDATE ctrlz.plans SET is_default = false WHERE is_default`, `UPDATE ctrlz.plans SET is_default = true WHERE name = 'Pro'`); code != "" {
		t.Fatalf("moving the default: %q", code)
	}
	if got := adminCreates("+989121110002"); got != "Pro" {
		t.Errorf("admin_create_user after the default moved: plan %q, want Pro", got)
	}

	// auth_register_user: open registration, a consumed signup code.
	h.exec(`UPDATE ctrlz.system_settings SET registration_mode = 'open'`)
	ago := time.Minute
	h.inTx(h.super, "tenant", nil, func(tx pgx.Tx) {
		const phone = "+989121110003"
		otp := otpRow(h, tx, phone, "signup", &ago)
		var tenant, user uuid.UUID
		if err := tx.QueryRow(h.ctx, `SELECT tenant_id, user_id FROM ctrlz_fn.auth_register_user($1, 'hash', 'fa', NULL, $2)`, phone, otp).Scan(&tenant, &user); err != nil {
			t.Fatalf("auth_register_user: %v", err)
		}
		if got := planOf(tx, tenant); got != "Pro" {
			t.Errorf("auth_register_user: plan %q, want the default, Pro", got)
		}
	})
}

// TestPlanMigrationOnAnInstalledDatabase: a database at 0073 with tenants and an entitlement_defaults row an
// admin had edited keeps those numbers as the free plan, every tenant ends on it, and the old table is gone.
func TestPlanMigrationOnAnInstalledDatabase(t *testing.T) {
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
	if _, err := migrate.UpTo(ctx, db, 73); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"00000000-0000-7000-8000-0000000000a1", "00000000-0000-7000-8000-0000000000a2"} {
		if _, err := super.Exec(ctx, `INSERT INTO ctrlz.tenants (id) VALUES ($1)`, id); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := super.Exec(ctx, `UPDATE ctrlz.entitlement_defaults SET max_profiles = 33, max_ip_claims = 77`); err != nil {
		t.Fatal(err)
	}
	if _, err := migrate.UpTo(ctx, db, 74); err != nil {
		t.Fatalf("0074: %v", err)
	}
	var name string
	var profiles, claims, onFree, tenants int
	if err := super.QueryRow(ctx, `SELECT name, max_profiles, max_ip_claims FROM ctrlz.plans WHERE is_default`).Scan(&name, &profiles, &claims); err != nil {
		t.Fatal(err)
	}
	if name != "Free" || profiles != 33 || claims != 77 {
		t.Errorf("the free plan: %s with %d profiles and %d claims, want Free with the edited 33 and 77", name, profiles, claims)
	}
	if err := super.QueryRow(ctx, `SELECT count(*), count(*) FILTER (WHERE plan_id = (SELECT id FROM ctrlz.plans WHERE is_default)) FROM ctrlz.tenants`).Scan(&tenants, &onFree); err != nil {
		t.Fatal(err)
	}
	if tenants != 2 || onFree != 2 {
		t.Errorf("%d tenants, %d of them on the free plan, want 2 and 2", tenants, onFree)
	}
	var gone bool
	if err := super.QueryRow(ctx, `SELECT to_regclass('ctrlz.entitlement_defaults') IS NULL`).Scan(&gone); err != nil || !gone {
		t.Errorf("entitlement_defaults is still there (%v): two sources of defaults", err)
	}
}

// TestAdminCreateUserOnANamedPlan is P7B2F (migration 0163, P7B2-r1-4): the account is made on the plan the caller names, the function says
// which plan that is (the default's id when none is named), and a plan that is not there, like a taken phone, makes nothing: no tenant, no
// user. The old three-argument call still works, because the fourth parameter has a default.
func TestAdminCreateUserOnANamedPlan(t *testing.T) {
	h := newHarness(t, testpg.Need(t, cluster))
	pro := h.insertPlan("Pro")
	var def uuid.UUID
	if err := h.super.QueryRow(h.ctx, `SELECT id FROM ctrlz.plans WHERE is_default`).Scan(&def); err != nil {
		t.Fatal(err)
	}
	if def == pro {
		t.Fatal("the new plan is the default; the test would prove nothing")
	}
	h.inTx(h.super, "admin", nil, func(tx pgx.Tx) {
		// create returns ok=false when the function made nothing (an empty result), and the plan it says it used.
		create := func(phone string, plan any) (ok bool, said uuid.UUID, tenant uuid.UUID) {
			t.Helper()
			var user uuid.UUID
			err := tx.QueryRow(h.ctx, `SELECT tenant_id, user_id, plan_id FROM ctrlz_fn.admin_create_user($1, 'hash', 'fa', $2)`, phone, plan).Scan(&tenant, &user, &said)
			if err != nil && !errors.Is(err, pgx.ErrNoRows) {
				t.Fatalf("admin_create_user: %v", err)
			}
			return err == nil, said, tenant
		}
		storedPlan := func(tenant uuid.UUID) (p uuid.UUID) {
			t.Helper()
			// The creators run as a service role; the superuser reads what they made, in the same transaction.
			if _, err := tx.Exec(h.ctx, `RESET ROLE`); err != nil {
				t.Fatal(err)
			}
			defer func() {
				if _, err := tx.Exec(h.ctx, `SET LOCAL ROLE ctrlz_admin`); err != nil {
					t.Fatal(err)
				}
			}()
			if err := tx.QueryRow(h.ctx, `SELECT plan_id FROM ctrlz.tenants WHERE id = $1`, tenant).Scan(&p); err != nil {
				t.Fatalf("the new tenant is not there: %v", err)
			}
			return p
		}
		tenantsAndUsers := func() (n, u int) {
			t.Helper()
			if _, err := tx.Exec(h.ctx, `RESET ROLE`); err != nil {
				t.Fatal(err)
			}
			defer func() { _, _ = tx.Exec(h.ctx, `SET LOCAL ROLE ctrlz_admin`) }()
			if err := tx.QueryRow(h.ctx, `SELECT (SELECT count(*) FROM ctrlz.tenants), (SELECT count(*) FROM ctrlz.users)`).Scan(&n, &u); err != nil {
				t.Fatal(err)
			}
			return n, u
		}

		if ok, said, tenant := create("+989121110101", pro); !ok || said != pro || storedPlan(tenant) != pro {
			t.Errorf("a named plan: ok %v, said %s, want the account on Pro (%s)", ok, said, pro)
		}
		if ok, said, tenant := create("+989121110102", nil); !ok || said != def || storedPlan(tenant) != def {
			t.Errorf("no plan named: ok %v, said %s, want the default (%s)", ok, said, def)
		}
		tenants, users := tenantsAndUsers()
		if ok, _, _ := create("+989121110104", uuid.New()); ok {
			t.Error("a plan that is not there made an account")
		}
		if ok, _, _ := create("+989121110101", pro); ok {
			t.Error("a taken phone made an account")
		}
		if n, u := tenantsAndUsers(); n != tenants || u != users {
			t.Errorf("a refusal left rows: tenants %d to %d, users %d to %d", tenants, n, users, u)
		}
		// The old call with three arguments is the default plan.
		var tenant, user uuid.UUID
		if err := tx.QueryRow(h.ctx, `SELECT tenant_id, user_id FROM ctrlz_fn.admin_create_user('+989121110105', 'hash', 'fa')`).Scan(&tenant, &user); err != nil {
			t.Errorf("the call with three arguments: %v", err)
		} else if storedPlan(tenant) != def {
			t.Error("the call with three arguments did not take the default plan")
		}
	})
}
