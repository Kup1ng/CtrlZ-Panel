package lint_test

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// CLAIMOWN (T-336, D160, migration 0176). ctrlz_auth sees a tenant table whole only through a named policy (auth_lookup, auth_pair,
// auth_claims, auth_purge_notices); on every other tenant table its only way in is tenant_isolation, or a policy such as auth_limits that
// reads current_tenant_id(), and both show nothing while no tenant is set. A definer owned by ctrlz_auth that is not a tenant function runs
// with no tenant set, so a read of such a table silently returns no row. ip_claim_admin_add read the account's own tenant_entitlements row
// that way, got none, and let the plan decide, so a user's own limit never counted for an admin's range. The class is closed here: a
// function that is not a tenant function reads only tables ctrlz_auth sees whole, and an admin act on one account is a tenant function that the
// route calls inside WithTenant of that account.

type authReachFunction struct {
	Name      string `yaml:"name"`
	Isolation string `yaml:"isolation"`
	Owner     string `yaml:"owner"`
}

type authReachPolicy struct {
	Table       string `yaml:"table"`
	Name        string `yaml:"name"`
	Cmd         string `yaml:"cmd"`
	Role        string `yaml:"role"`
	Restrictive bool   `yaml:"restrictive"`
	Qual        string `yaml:"qual"`
}

// What the guard does not see (CLAIMOWN-2, CLAIMOWN-SEC-1), so the next reader does not take a green run for more than it is. It is a text match
// on the body, so it does not follow a call to another function in schema ctrlz (an invoker helper or a trigger that reads a tenant table as
// ctrlz_auth), nor a view; a body with EXECUTE or a quoted "ctrlz" is refused outright, so the next author writes the plain reference. It
// does not judge the functions that run with no setting on purpose and are still labelled isolation tenant (settingOptional in
// isolation_fixtures_test.go, auth_otp_issue and the like): functions.yaml has no flag for them yet. A partial policy of ctrlz_auth
// (auth_purge_notices) is not whole visibility; authPartialPolicyUser names the one function each is written for.

// authPartialPolicyUser returns the one function a named ctrlz_auth SELECT policy narrower than "true" is written for, or "" for none. A body
// elsewhere that reads the table gets no row of a live tenant from it.
func authPartialPolicyUser(table, policy string) string {
	if table == "notifications" && policy == "auth_purge_notices" {
		return "worker_purge_tenant_traces"
	}
	return ""
}

// ctrlzTableRef is a `ctrlz.<name>` reference; the optional lead is the two words before it, which decide whether it is an insert target.
var ctrlzTableRef = regexp.MustCompile(`(?is)(\bINSERT\s+INTO\s+)?\bctrlz\.(\w+)`)

// onConflictUpdate and returningClause find what makes an INSERT read the table back under row-level security: ON CONFLICT DO UPDATE needs
// SELECT visibility of the conflicting row, and RETURNING of the new one.
var (
	onConflictUpdate = regexp.MustCompile(`(?is)\bON\s+CONFLICT\b.*?\bDO\s+UPDATE\b`)
	returningClause  = regexp.MustCompile(`(?i)\bRETURNING\s+(\w*)`)
)

// insertReadsBack reports whether the rest of an INSERT statement reads the target back. RETURNING with a constant (RETURNING 1, which
// ip_claim_sweep uses to end a CTE) names no column, so Postgres asks for no SELECT permission on the table and applies no SELECT policy.
func insertReadsBack(stmt string) bool {
	if onConflictUpdate.MatchString(stmt) {
		return true
	}
	for _, m := range returningClause.FindAllStringSubmatch(stmt, -1) {
		switch strings.ToUpper(m[1]) {
		case "NULL", "TRUE", "FALSE":
			continue
		}
		if m[1] != "" && m[1][0] >= '0' && m[1][0] <= '9' {
			continue
		}
		return true
	}
	return false
}

// dynamicReach marks a body that the text match cannot judge: dynamic SQL and a quoted schema name.
var dynamicReach = regexp.MustCompile(`(?i)\bEXECUTE\b|"ctrlz"`)

// statementAfter is the text from a position to the next semicolon, the rest of the statement the position stands in.
func statementAfter(body string, from int) string {
	if i := strings.IndexByte(body[from:], ';'); i >= 0 {
		return body[from : from+i]
	}
	return body[from:]
}

// authReachFindings judges the live bodies of the definers owned by ctrlz_auth that are not tenant functions. A reference to a tenant table
// passes only when the table is a plain insert target (a write is not blocked by a SELECT policy; ON CONFLICT DO UPDATE and RETURNING read the row
// back and count as reads) or ctrlz_auth holds a named, permissive SELECT or ALL policy on it whose predicate is true, or a narrower policy
// written for this very function.
func authReachFindings(fns []sqlFunction, entries []authReachFunction, tenantTables map[string]bool, policies []authReachPolicy) []string {
	sees := map[string]bool{}
	partialFor := map[string]string{}
	for _, p := range policies {
		if p.Role != "ctrlz_auth" || p.Restrictive || (p.Cmd != "SELECT" && p.Cmd != "ALL") {
			continue
		}
		// Only a predicate that is exactly true is whole visibility. A narrower one (auth_purge_notices shows the notifications of a deleting
		// tenant) or one that reads the setting shows a live tenant's rows to no function but the one it was written for.
		if strings.TrimSpace(p.Qual) != "true" {
			if fn := authPartialPolicyUser(p.Table, p.Name); fn != "" {
				partialFor[p.Table] = fn
			}
			continue
		}
		sees[p.Table] = true
	}
	live := map[string]sqlFunction{}
	for _, f := range fns {
		live[f.name] = f
	}
	var out []string
	for _, e := range entries {
		if e.Owner != "auth" || e.Isolation == "tenant" {
			continue
		}
		f, ok := live[e.Name]
		if !ok {
			out = append(out, e.Name+": listed in functions.yaml with owner auth, but no live body was found in the migrations")
			continue
		}
		seen := map[string]bool{}
		body := stripSQLComments(f.body)
		if dynamicReach.MatchString(body) {
			out = append(out, e.Name+" (isolation "+e.Isolation+") builds SQL at run time or quotes the schema name, which the guard cannot read: write the plain ctrlz.<table> reference")
		}
		for _, m := range ctrlzTableRef.FindAllStringSubmatchIndex(body, -1) {
			table := body[m[4]:m[5]]
			// An insert target is no read unless the statement reads the row back (ON CONFLICT DO UPDATE, RETURNING).
			if m[2] >= 0 && !insertReadsBack(statementAfter(body, m[1])) {
				continue
			}
			if !tenantTables[table] || sees[table] || seen[table] || partialFor[table] == e.Name {
				continue
			}
			seen[table] = true
			out = append(out, e.Name+" (isolation "+e.Isolation+") reads ctrlz."+table+", which ctrlz_auth sees only through the tenant setting, and runs with none: "+
				"make it a tenant function that the route calls in WithTenant of the account, as ip_claim_admin_add is since 0176")
		}
	}
	sort.Strings(out)
	return out
}

func authReachCatalog(t *testing.T) (entries []authReachFunction, tenantTables map[string]bool, policies []authReachPolicy) {
	t.Helper()
	dir := filepath.Join(repoRoot(t), "migrations", "catalog")
	read := func(name string, into any) {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		if err := yaml.Unmarshal(b, into); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
	var fy struct {
		Defs []authReachFunction `yaml:"security_definer"`
	}
	read("functions.yaml", &fy)
	var ty struct {
		Tenant []string `yaml:"tenant"`
	}
	read("tables.yaml", &ty)
	var py struct {
		Named []authReachPolicy `yaml:"named"`
	}
	read("policies.yaml", &py)
	tenantTables = map[string]bool{}
	for _, n := range ty.Tenant {
		tenantTables[n] = true
	}
	if len(fy.Defs) < 50 || len(tenantTables) < 20 || len(py.Named) < 50 {
		t.Fatalf("catalog read short: %d functions, %d tenant tables, %d policies", len(fy.Defs), len(tenantTables), len(py.Named))
	}
	return fy.Defs, tenantTables, py.Named
}

func TestAuthFunctionsWithoutATenantReadOnlyWhatAuthSeesWhole(t *testing.T) {
	entries, tenantTables, policies := authReachCatalog(t)
	fns := liveFunctions(readMigrations(t))
	if got := authReachFindings(fns, entries, tenantTables, policies); len(got) > 0 {
		t.Fatalf("a definer owned by ctrlz_auth that is not a tenant function reads a table it cannot see without a tenant:\n%s", strings.Join(got, "\n"))
	}
}

// TestAuthFunctionsWithoutATenantReadOnlyWhatAuthSeesWholeCanFail feeds the body of 0130 (isolation key, the LEFT JOIN of tenant_entitlements)
// and expects the finding the guard exists for, and a body that names only tables ctrlz_auth sees whole, or only inserts into the entitlements,
// and expects none. A guard that cannot fail would let the next definer repeat the defect.
func TestAuthFunctionsWithoutATenantReadOnlyWhatAuthSeesWholeCanFail(t *testing.T) {
	_, tenantTables, policies := authReachCatalog(t)
	const old0130 = `
  SELECT COALESCE(te.max_ip_claims, p.max_ip_claims) INTO v_limit
  FROM ctrlz.tenants t
  JOIN ctrlz.plans p ON p.id = t.plan_id
  LEFT JOIN ctrlz.tenant_entitlements te ON te.tenant_id = t.id
  WHERE t.id = v_tenant;
  SELECT pg_catalog.count(*) INTO v_count FROM ctrlz.ip_claims c WHERE c.tenant_id = v_tenant AND c.state <> 'released';`
	const good = `
  -- ctrlz.tenant_entitlements in a comment is no read
  SELECT t.plan_id INTO v_plan FROM ctrlz.tenants t JOIN ctrlz.plans p ON p.id = t.plan_id WHERE t.id = v_tenant;
  INSERT INTO ctrlz.tenant_entitlements (tenant_id) VALUES (v_tenant);
  SELECT pg_catalog.count(*) INTO v_count FROM ctrlz.ip_claims c WHERE c.state <> 'released';`
	const insertSelect = `
  INSERT INTO ctrlz.ip_claims (tenant_id) SELECT te.tenant_id FROM ctrlz.tenant_entitlements te;`
	entry := func(name, iso string) []authReachFunction {
		return []authReachFunction{{Name: name, Isolation: iso, Owner: "auth"}}
	}
	run := func(body string, es []authReachFunction) []string {
		return authReachFindings([]sqlFunction{{name: "f", body: body, file: "x.sql"}}, es, tenantTables, policies)
	}

	got := run(old0130, entry("f", "key"))
	if len(got) != 1 || !strings.Contains(got[0], "f (isolation key) reads ctrlz.tenant_entitlements") {
		t.Fatalf("the 0130 body must give one finding on tenant_entitlements, got %q", got)
	}
	if got := run(old0130, entry("f", "tenant")); len(got) != 0 {
		t.Fatalf("a tenant function runs with the setting and is not judged, got %q", got)
	}
	if got := run(good, entry("f", "key")); len(got) != 0 {
		t.Fatalf("a body that reads only what ctrlz_auth sees whole must pass, got %q", got)
	}
	if got := run(insertSelect, entry("f", "key")); len(got) != 1 || !strings.Contains(got[0], "tenant_entitlements") {
		t.Fatalf("the SELECT of an INSERT ... SELECT is a read and must be judged, got %q", got)
	}
	// An insert that reads the row back is a read (CLAIMOWN-2): ON CONFLICT DO UPDATE and RETURNING of a column need SELECT visibility;
	// RETURNING of a constant names no column and needs none.
	const upsert = `
  INSERT INTO ctrlz.tenant_entitlements (tenant_id) VALUES (v_tenant) ON CONFLICT (tenant_id) DO UPDATE SET max_ip_claims = 1;`
	const returning = `
  INSERT INTO ctrlz.tenant_entitlements (tenant_id) VALUES (v_tenant) RETURNING max_ip_claims INTO v_limit;`
	const returningConst = `
  INSERT INTO ctrlz.tenant_entitlements (tenant_id) VALUES (v_tenant) ON CONFLICT DO NOTHING RETURNING 1;`
	for name, body := range map[string]string{"ON CONFLICT DO UPDATE": upsert, "RETURNING a column": returning} {
		if got := run(body, entry("f", "key")); len(got) != 1 || !strings.Contains(got[0], "tenant_entitlements") {
			t.Fatalf("an insert with %s reads the row back and must be judged, got %q", name, got)
		}
	}
	if got := run(returningConst, entry("f", "key")); len(got) != 0 {
		t.Fatalf("RETURNING of a constant needs no SELECT policy and must pass, got %q", got)
	}
	// A narrower named policy is no whole visibility (CLAIMOWN-2): notifications is seen through auth_purge_notices by one function only.
	const notices = `
  SELECT n.id FROM ctrlz.notifications n WHERE n.id = ANY (v_ids);`
	if got := run(notices, entry("f", "key")); len(got) != 1 || !strings.Contains(got[0], "notifications") {
		t.Fatalf("a read of notifications by another function must be judged, got %q", got)
	}
	if got := authReachFindings([]sqlFunction{{name: "worker_purge_tenant_traces", body: notices, file: "x.sql"}}, entry("worker_purge_tenant_traces", "key"), tenantTables, policies); len(got) != 0 {
		t.Fatalf("the function auth_purge_notices is written for may read notifications, got %q", got)
	}
	// Dynamic SQL and a quoted schema name cannot be read by the guard and are refused (CLAIMOWN-SEC-1).
	for name, body := range map[string]string{
		"EXECUTE":         "EXECUTE pg_catalog.format('SELECT 1 FROM ctrlz.%I', 'tenant_entitlements');",
		"a quoted schema": `SELECT 1 FROM "ctrlz"."tenant_entitlements";`,
	} {
		if got := run(body, entry("f", "key")); len(got) == 0 || !strings.Contains(got[0], "cannot read") {
			t.Fatalf("%s must be refused, got %q", name, got)
		}
	}
	if got := run(good, entry("g", "key")); len(got) != 1 || !strings.Contains(got[0], "no live body") {
		t.Fatalf("a listed function with no live body must fail, got %q", got)
	}
}
