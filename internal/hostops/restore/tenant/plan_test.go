package tenant

import (
	"io/fs"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"
	"gopkg.in/yaml.v3"

	catalogfixtures "github.com/Kup1ng/CtrlZ-Panel/migrations/catalog"
)

func yamlTenantTables(t *testing.T) []string {
	t.Helper()
	b, err := fs.ReadFile(catalogfixtures.FS, "tables.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var y struct {
		Tenant []string `yaml:"tenant"`
	}
	if err := yaml.Unmarshal(b, &y); err != nil {
		t.Fatal(err)
	}
	return y.Tenant
}

// 13.2 X7: every tenant table is copied or listed with its reason, and nothing in the list is a table that is gone (a stale entry would
// hide the next table that takes its place from this test).
func TestEveryTenantTableIsCopiedOrListed(t *testing.T) {
	all := yamlTenantTables(t)
	copied, err := Tables()
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range all {
		_, never := Never()[n]
		inCopy := slices.Contains(copied, n)
		switch {
		case n == "tenants":
			if never || inCopy {
				t.Errorf("tenants is neither copied by table nor listed: it is the root of a new tenant")
			}
		case never == inCopy:
			t.Errorf("tenant table %s: copied=%v listed=%v (it must be exactly one)", n, inCopy, never)
		}
	}
	for n, why := range Never() {
		if !slices.Contains(all, n) {
			t.Errorf("Never lists %s, which tables.yaml does not have", n)
		}
		if why == "" {
			t.Errorf("Never lists %s with no reason", n)
		}
	}
	for _, n := range copied {
		if !slices.Contains(all, n) {
			t.Errorf("copied table %s is not a tenant table", n)
		}
	}
}

// A table is inserted after the copied tables it has a key to, so no INSERT meets a parent that is not there yet.
func TestCopyOrderFollowsTheForeignKeys(t *testing.T) {
	c, err := load()
	if err != nil {
		t.Fatal(err)
	}
	pos := map[string]int{}
	for i, n := range c.order {
		pos[n] = i
	}
	for _, n := range c.order {
		for _, k := range c.fks[n] {
			if p, ok := pos[k.Parent]; ok && p > pos[n] {
				t.Errorf("%s is inserted before its parent %s", n, k.Parent)
			}
		}
	}
	if len(c.order) < 15 {
		t.Fatalf("only %d tables are copied", len(c.order))
	}
}

var idRe = regexp.MustCompile(`[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`)

func TestEveryGeneratedStatementNamesTheTenant(t *testing.T) {
	tn := uuid.MustParse("00000000-0000-4000-8000-0000000000a1")
	ex, err := ExtractScript(tn)
	if err != nil {
		t.Fatal(err)
	}
	for _, ln := range strings.Split(ex, "\n") {
		if strings.HasPrefix(ln, "IF to_regclass") && !strings.Contains(ln, tn.String()) {
			t.Errorf("an extract statement names no tenant: %s", ln)
		}
	}
	prof := uuid.MustParse("00000000-0000-4000-8000-00000000f001")
	for _, s := range []Spec{
		{Tenant: tn, Mode: ModeNew},
		{Tenant: tn, Mode: ModeNew, UndoErasure: true},
		{Tenant: tn, Mode: ModeOnly, Only: []Only{{"profile", prof}}},
		{Tenant: tn, Mode: ModeOnly, Only: []Only{{"endpoint", prof}, {"rules", prof}}},
		{Tenant: tn, Mode: ModeUndoWindow, UndoErasure: true},
	} {
		puts, err := s.plan()
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range puts {
			if !strings.Contains(p.Scope, tn.String()) || !strings.Contains(p.Where, tn.String()) {
				t.Errorf("%s of %+v does not name the tenant", p.Table, s)
			}
		}
		script, err := CopyScript(s)
		if err != nil {
			t.Fatal(err)
		}
		// No id but the tenant's and the ones --only named may appear anywhere in the script.
		for _, id := range idRe.FindAllString(script, -1) {
			if id != tn.String() && id != prof.String() {
				t.Errorf("a foreign id in the script: %s", id)
			}
		}
		for n := range Never() {
			if strings.Contains(script, "put('"+n+"'") {
				t.Errorf("%s is copied though it is listed as never", n)
			}
		}
	}
}

// X7: with `--only profile:ID`, no row of another profile and of no Endpoint comes back; with `endpoint:ID`, no profile and no user.
func TestOnlyBringsOnlyItsOwnRows(t *testing.T) {
	tn := uuid.MustParse("00000000-0000-4000-8000-0000000000a1")
	pid := uuid.MustParse("00000000-0000-4000-8000-00000000f001")
	tables := func(s Spec) []string {
		ps, err := s.plan()
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, p := range ps {
			out = append(out, p.Table)
		}
		return out
	}
	got := tables(Spec{Tenant: tn, Mode: ModeOnly, Only: []Only{{"profile", pid}}})
	for _, bad := range []string{"tenants", "users", "endpoints", "clients", "ip_claims", "authorized_ips", "endpoint_ddns_hosts", "schedule_windows", "tenant_entitlements"} {
		if slices.Contains(got, bad) {
			t.Errorf("profile:ID brings %s", bad)
		}
	}
	for _, want := range []string{"profiles", "rules", "rule_folders", "profile_filters", "profile_options", "profile_services"} {
		if !slices.Contains(got, want) {
			t.Errorf("profile:ID leaves out %s", want)
		}
	}
	got = tables(Spec{Tenant: tn, Mode: ModeOnly, Only: []Only{{"endpoint", pid}}})
	for _, bad := range []string{"tenants", "users", "profiles", "rules", "profile_filters"} {
		if slices.Contains(got, bad) {
			t.Errorf("endpoint:ID brings %s", bad)
		}
	}
	for _, want := range []string{"endpoints", "ip_claims", "clients", "authorized_ips", "endpoint_ddns_hosts"} {
		if !slices.Contains(got, want) {
			t.Errorf("endpoint:ID leaves out %s", want)
		}
	}
	got = tables(Spec{Tenant: tn, Mode: ModeOnly, Only: []Only{{"rules", pid}}})
	if !slices.Equal(got, []string{"rule_folders", "rules"}) {
		t.Errorf("rules:PROFILE brings %v", got)
	}
	if len(tables(Spec{Tenant: tn, Mode: ModeUndoWindow, UndoErasure: true})) != 0 {
		t.Error("a tenant inside its seven days has rows copied")
	}
}

func TestEndpointsComeBackDisabledWithAnotherIdentity(t *testing.T) {
	tn := uuid.MustParse("00000000-0000-4000-8000-0000000000a1")
	ps, err := Spec{Tenant: tn, Mode: ModeNew}.plan()
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range ps {
		switch p.Table {
		case "endpoints":
			for _, c := range []string{"admin_state", "resolver_id", "doh_token_hash", "claim_link_hash", "claim_link_ct", "claim_link_key", "claim_link_at"} {
				if p.Over[c] == "" {
					t.Errorf("an Endpoint that returns keeps its %s", c)
				}
			}
		case "users":
			for _, c := range []string{"password_hash", "totp_secret_ct", "totp_enabled_at", "enforce_passkey"} {
				if p.Over[c] == "" {
					t.Errorf("a user that returns keeps its %s", c)
				}
			}
		case "ip_claims":
			if p.Over["state"] != "'released'" {
				t.Error("a claim comes back as proof")
			}
		case "authorized_ips", "endpoint_ddns_hosts":
			if !strings.Contains(p.Where, "ep_new") {
				t.Errorf("%s of an Endpoint that exists would be copied", p.Table)
			}
		}
	}
}

func TestSpecRefusals(t *testing.T) {
	tn := uuid.New()
	pid := uuid.New()
	for name, s := range map[string]Spec{
		"a live tenant with no --only":    {Tenant: tn, Mode: ModeOnly},
		"--only on a tenant that is gone": {Tenant: tn, Mode: ModeNew, Only: []Only{{"profile", pid}}},
		"only with undo":                  {Tenant: tn, Mode: ModeOnly, Only: []Only{{"profile", pid}}, UndoErasure: true},
		"window without the flag":         {Tenant: tn, Mode: ModeUndoWindow},
		"no tenant":                       {Mode: ModeNew},
		"no mode":                         {Tenant: tn},
	} {
		if _, err := CopyScript(s); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}

func TestParseOnly(t *testing.T) {
	id := "00000000-0000-4000-8000-00000000f001"
	for _, ok := range []string{"profile:" + id, "rules:" + id, "endpoint:" + id} {
		if _, err := ParseOnly(ok); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	for _, bad := range []string{"", "profile", "profile:", "profile:x", "tenant:" + id, "profile:" + strings.ToUpper(id), "profile:00000000-0000-0000-0000-000000000000", "profile:" + id + ";drop"} {
		if _, err := ParseOnly(bad); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
}

func TestExpectedCountsAndDryRunEnds(t *testing.T) {
	tn := uuid.MustParse("00000000-0000-4000-8000-0000000000a1")
	real, err := CopyScript(Spec{Tenant: tn, Mode: ModeNew, Expect: &Counts{Inserted: 7, Refused: 2}})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(real, "<> 7") || !strings.Contains(real, "<> 2") || !strings.HasSuffix(real, "COMMIT;\n") {
		t.Error("a real copy with expected counts does not check them before COMMIT")
	}
	dry, _ := CopyScript(Spec{Tenant: tn, Mode: ModeNew, DryRun: true, Expect: &Counts{Inserted: 7}})
	if strings.Contains(dry, "differs from the dry run") || !strings.HasSuffix(dry, "ROLLBACK;\n") || strings.Contains(dry, "COMMIT;") {
		t.Error("a dry run checks counts or commits")
	}
}

// TestARemadeAccountKeepsTheSanctions (ACCJ-C1-1, ACCJ-S1-2): the undo of a purged account puts the facts of its erasure's row on the
// row the copy made, whatever status that was copied with, after the rows are in and before the erasure is marked undone. Inside the seven
// days only a tenant still `deleting` is moved. The database test of the same is TestAPurgedAccountComesBackWithItsSanctions (tenantdb).
func TestARemadeAccountKeepsTheSanctions(t *testing.T) {
	tn := uuid.MustParse("00000000-0000-4000-8000-0000000000a1")
	script := func(s Spec) string {
		out, err := CopyScript(s)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	const onlyDeleting = "status = 'deleting'"
	made := script(Spec{Tenant: tn, Mode: ModeNew, UndoErasure: true})
	rows, facts, undone := strings.LastIndex(made, "SELECT pg_temp.put("), strings.Index(made, "was_suspended"), strings.Index(made, "SET undone_at")
	if rows < 0 || facts < rows || undone < facts {
		t.Fatalf("the facts are not read between the copy and the end of the erasure (%d, %d, %d)", rows, facts, undone)
	}
	tail := made[facts:undone]
	for _, want := range []string{"SET admin_hold = true", "THEN 'suspended' ELSE status END", "admin_hold = admin_hold OR", "held_endpoint_ids"} {
		if !strings.Contains(tail, want) {
			t.Errorf("a purged account: no %q", want)
		}
	}
	if strings.Contains(tail, onlyDeleting) {
		t.Error("a purged account: the facts wait for a status that the re-made row does not have")
	}
	window := script(Spec{Tenant: tn, Mode: ModeUndoWindow, UndoErasure: true})
	for _, want := range []string{"THEN 'suspended' ELSE 'active' END", onlyDeleting} {
		if !strings.Contains(window, want) {
			t.Errorf("inside the window: no %q", want)
		}
	}
	// A number left to settle keeps the account suspended in both ways back, and is said (J45-sec2-1). The statements name the tenant.
	unsettled := "EXISTS (SELECT 1 FROM ctrlz.restore_phones r WHERE r.tenant_id = '" + tn.String() + "')"
	for name, s := range map[string]string{"a purged account": made, "inside the window": window} {
		for _, want := range []string{"SELECT 'unsettled|1' WHERE " + unsettled + ";", "false) OR " + unsettled + " THEN 'suspended'"} {
			if !strings.Contains(s, want) {
				t.Errorf("%s: no %q", name, want)
			}
		}
	}
	if plain := script(Spec{Tenant: tn, Mode: ModeNew}); strings.Contains(plain, "was_suspended") || strings.Contains(plain, "undone_at") {
		t.Error("a restore with no erasure to undo reads or ends one")
	}
}

func TestParseReport(t *testing.T) {
	out := "BEGIN\nrep|rules|10|3|5|2|ok\nrep|profiles|1|1|0|0|ok\nrep|rule_folders|0|0|0|0|absent\nplan_default|1\nkept|1\nunsettled|1\nrotate|00000000-0000-4000-8000-00000000e001\nCOMMIT\n"
	r, err := ParseReport(out)
	if err != nil {
		t.Fatal(err)
	}
	if c := r.Totals(); c.Inserted != 5 || c.Refused != 2 || len(r.Rotate) != 1 || !r.PlanDefault || !r.Kept || !r.Unsettled || !r.Tables[2].Absent {
		t.Fatalf("%+v %+v", r, c)
	}
	for _, bad := range []string{"rep|x|1|2", "rep|x|a|0|0|0|ok", "rotate|nope", "rep|x|-1|0|0|0|ok"} {
		if _, err := ParseReport(bad + "\n"); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
}

// A restored user has no password, so no end of a one-time password either: the CHECK users_one_time_password holds a password for every expiry,
// and a put that keeps the expiry refuses the whole dry run of a tenant with a user that an administrator made or gave a new password (int-45,
// rehearsal check 8). Every put is also marked with its table, so a failure names it. Catches: either column not overridden; a put with no mark.
func TestARestoredUserKeepsNoExpiryWithoutAPassword(t *testing.T) {
	script, err := CopyScript(Spec{Tenant: uuid.MustParse("00000000-0000-4000-8000-0000000000a1"), Mode: ModeNew, UndoErasure: true})
	if err != nil {
		t.Fatal(err)
	}
	puts := 0
	lines := strings.Split(script, "\n")
	for i, ln := range lines {
		rest, ok := strings.CutPrefix(ln, "SELECT pg_temp.put('")
		if !ok {
			continue
		}
		puts++
		table, _, _ := strings.Cut(rest, "'")
		if i == 0 || lines[i-1] != "SELECT 'mark|"+table+"';" {
			t.Errorf("the put of %s is not marked", table)
		}
		if table == "users" && (!strings.Contains(ln, `"password_hash":"NULL"`) || !strings.Contains(ln, `"password_expires_at":"NULL"`)) {
			t.Errorf("a restored user keeps a password or the end of one: %s", ln)
		}
	}
	if puts == 0 || !strings.Contains(script, `put('users'`) {
		t.Fatalf("no put of users among %d", puts)
	}
}
