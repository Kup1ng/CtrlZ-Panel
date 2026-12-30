package facts

import (
	"io/fs"
	"sort"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	catalogfixtures "github.com/Kup1ng/CtrlZ-Panel/migrations/catalog"
)

// tableNames reads tables.yaml: the tenant and the global lists, which together are every relation of schema ctrlz but goose's own.
func tableNames(t *testing.T) []string {
	t.Helper()
	b, err := fs.ReadFile(catalogfixtures.FS, "tables.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var y struct {
		Tenant []string `yaml:"tenant"`
		Global []string `yaml:"global"`
	}
	if err := yaml.Unmarshal(b, &y); err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, n := range append(y.Tenant, y.Global...) {
		if n != "schema_migrations" {
			out = append(out, n)
		}
	}
	sort.Strings(out)
	return out
}

// X8, the half that needs no database: restore.yaml names every table of tables.yaml and no other, every class is well formed, every `fact:`
// is a Source of sources.go that reads that table and that column, and every `ended:` names a row of the table at its top. The other half
// (every column the migrated database has, in both directions) is internal/store/catalogtest/restore_yaml_test.go.
func TestRestoreYamlPlacesEveryTableAndEveryClassIsWellFormed(t *testing.T) {
	p, err := LoadPlacement()
	if err != nil {
		t.Fatal(err)
	}
	want := tableNames(t)
	for _, n := range want {
		if _, ok := p.Tables[n]; !ok {
			t.Errorf("restore.yaml has no place for table %s: place each of its columns", n)
		}
	}
	known := map[string]bool{}
	for _, n := range want {
		known[n] = true
	}
	for n := range p.Tables {
		if !known[n] {
			t.Errorf("restore.yaml names table %s, which tables.yaml does not have", n)
		}
	}
	sources := map[string]Source{}
	for _, s := range Sources() {
		sources[s.Name] = s
	}
	for table, tb := range p.Tables {
		if len(tb.Columns) == 0 {
			t.Errorf("table %s has no columns", table)
		}
		hasPoint := false
		for col, cls := range tb.Columns {
			kind, ref := Class(cls)
			switch kind {
			case "point":
				hasPoint = true
				if ref != "" {
					t.Errorf("%s.%s: point takes no reference", table, col)
				}
				if PointRefused(col) {
					t.Errorf("%s.%s is a credential, an identity, an address of a machine, a hold, a revocation, a certificate in force or an access switch by name: it cannot be a point (13.2 X8); place it as fact, ended or rebuilt", table, col)
				}
			case "rebuilt":
				if ref != "" {
					t.Errorf("%s.%s: rebuilt takes no reference", table, col)
				}
			case "ended":
				if _, ok := p.Rows[ref]; !ok {
					t.Errorf("%s.%s: ended:%s names a row that restore.yaml does not list", table, col, ref)
				}
			case "fact":
				s, ok := sources[ref]
				switch {
				case !ok:
					t.Errorf("%s.%s: fact:%s is not a Source of sources.go", table, col, ref)
				case s.Table != table:
					t.Errorf("%s.%s: fact:%s reads table %s", table, col, ref, s.Table)
				case s.Cols != nil && !contains(s.Cols, col):
					t.Errorf("%s.%s: fact:%s does not read this column", table, col, ref)
				}
			default:
				t.Errorf("%s.%s: %q is not point, rebuilt, ended:ROW or fact:NAME", table, col, cls)
			}
		}
		if hasPoint && strings.TrimSpace(tb.Why) == "" {
			t.Errorf("table %s has point columns and no why: say why an older value opens nothing, exposes nothing and repeats no act", table)
		}
	}
}

// Every column that a Source reads is placed as that fact (so a column added to sources.go without a place in restore.yaml fails), and every
// Source is one that replay.sql, restart.go or the report reads: a fact that nothing reads is a cost with no effect.
func TestEveryFactColumnIsPlacedAndEveryFactIsRead(t *testing.T) {
	p, err := LoadPlacement()
	if err != nil {
		t.Fatal(err)
	}
	reads := ReplaySQL() + "'log_head'" // log_head is read in Go by FloorOf (restart.go), not by the script
	for _, s := range Sources() {
		tb, ok := p.Tables[s.Table]
		if !ok {
			t.Errorf("source %s reads table %s, which restore.yaml does not have", s.Name, s.Table)
			continue
		}
		for _, c := range s.Cols {
			if _, ok := tb.Columns[c]; !ok {
				t.Errorf("source %s reads %s.%s, which the schema in restore.yaml does not have", s.Name, s.Table, c)
			} else if k, ref := Class(tb.Columns[c]); k != "fact" || ref != s.Name {
				// Another source of the same table may carry the column; only a column no source places is wrong.
				if !carriedByAnother(p, s.Table, c) {
					t.Errorf("%s.%s is read by source %s but placed as %s", s.Table, c, s.Name, tb.Columns[c])
				}
			}
		}
		if !strings.Contains(reads, "'"+s.Name+"'") && !strings.Contains(reads, "\""+s.Name+"\"") {
			t.Errorf("source %s is read by nothing in replay.sql or the restart script", s.Name)
		}
	}
}

func carriedByAnother(p *Placement, table, col string) bool {
	k, _ := Class(p.Tables[table].Columns[col])
	return k == "fact"
}

func contains(s []string, v string) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}

// The refusal is a rule and not a list that happens to hold: a credential placed as point fails, and an ordinary column does not.
func TestPointRefusalNamesTheColumnsOf13_2X8(t *testing.T) {
	for _, c := range []string{"password_hash", "totp_secret_ct", "doh_token_ct", "doh_token_hash", "resolver_id", "claim_link_hash", "admin_hold",
		"revoked_at", "admin_state", "cert_serial", "dns_advertised_ip", "analytics_level", "token_hash", "code_hash", "public_key"} {
		if !PointRefused(c) {
			t.Errorf("%s may be a point", c)
		}
	}
	for _, c := range []string{"name", "created_at", "locale", "last_seen_at", "comment", "token_prefix", "title"} {
		if PointRefused(c) {
			t.Errorf("%s is refused as a point", c)
		}
	}
}
