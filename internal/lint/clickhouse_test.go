package lint_test

import (
	"encoding/xml"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// Rule exposure-is-declared, the ClickHouse side of P5 (spec 3.4, 3.5, 6.3, 11.2 A4 and A5). What these
// tests hold, all without Docker: the grants of the five users are the tables of the migrations and nothing
// else, no table or view escapes the row policy or has a sorting key that does not start with tenant_id, the
// reader users cannot change a limit, the memory of one profile adds up under the server's ceiling, and no
// service waits for ClickHouse. The tests that need a server are clickhouse_container_test.go.

// xnode is an XML element with its children, enough to read users.xml and ctrlz.xml.
type xnode struct {
	XMLName xml.Name
	Attrs   []xml.Attr `xml:",any,attr"`
	Nodes   []xnode    `xml:",any"`
	Text    string     `xml:",chardata"`
}

func (n xnode) child(name string) (xnode, bool) {
	for _, c := range n.Nodes {
		if c.XMLName.Local == name {
			return c, true
		}
	}
	return xnode{}, false
}

func (n xnode) attr(name string) string {
	for _, a := range n.Attrs {
		if a.Name.Local == name {
			return a.Value
		}
	}
	return ""
}

func (n xnode) text() string { return strings.TrimSpace(n.Text) }

func readXML(t *testing.T, rel ...string) xnode {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(append([]string{repoRoot(t), "deploy", "compose", "clickhouse"}, rel...)...))
	if err != nil {
		t.Fatal(err)
	}
	var n xnode
	if err := xml.Unmarshal(b, &n); err != nil {
		t.Fatalf("%v", err)
	}
	return n
}

// chUsers is the content of users.xml: the grant queries of each user, and each profile as a map from a
// setting to its value, or to "from_env:<NAME>" for a number that comes from the Compose profile.
type chUsers struct {
	grants   map[string][]string
	profile  map[string]string // the profile a user runs under
	mgmt     map[string]bool   // access_management
	settings map[string]map[string]string
	consts   map[string]map[string]string // profile -> constrained setting -> what its constraint says
}

func loadCHUsers(t *testing.T) chUsers {
	t.Helper()
	root := readXML(t, "users.xml")
	out := chUsers{
		grants: map[string][]string{}, profile: map[string]string{}, mgmt: map[string]bool{},
		settings: map[string]map[string]string{}, consts: map[string]map[string]string{},
	}
	users, ok := root.child("users")
	if !ok {
		t.Fatal("users.xml has no <users>")
	}
	for _, u := range users.Nodes {
		name := u.XMLName.Local
		if p, ok := u.child("profile"); ok {
			out.profile[name] = p.text()
		}
		if m, ok := u.child("access_management"); ok {
			out.mgmt[name] = m.text() == "1"
		}
		if g, ok := u.child("grants"); ok {
			for _, q := range g.Nodes {
				out.grants[name] = append(out.grants[name], q.text())
			}
		}
		if pw, ok := u.child("password_sha256_hex"); ok || pw.text() != "" {
			t.Errorf("users.xml gives %s a password: the passwords are written by the wrapper from the secrets", name)
		}
	}
	profiles, ok := root.child("profiles")
	if !ok {
		t.Fatal("users.xml has no <profiles>")
	}
	for _, p := range profiles.Nodes {
		name := p.XMLName.Local
		out.settings[name] = map[string]string{}
		out.consts[name] = map[string]string{}
		for _, s := range p.Nodes {
			if s.XMLName.Local == "constraints" {
				for _, c := range s.Nodes {
					var parts []string
					for _, k := range c.Nodes {
						v := k.XMLName.Local
						if k.text() != "" {
							v += "=" + k.text()
						}
						parts = append(parts, v)
					}
					sort.Strings(parts)
					out.consts[name][c.XMLName.Local] = strings.Join(parts, ",")
				}
				continue
			}
			if env := s.attr("from_env"); env != "" {
				out.settings[name][s.XMLName.Local] = "from_env:" + env
			} else {
				out.settings[name][s.XMLName.Local] = s.text()
			}
		}
	}
	return out
}

var chGrantRe = regexp.MustCompile(`^GRANT (ALTER DELETE|SELECT|INSERT)(\([^)]*\))? ON ctrlz\.([a-z_0-9]+)$`)

// grantedTables returns the tables ctrlz.<t> a user holds the privilege on, at table level (a column list
// is a different grant).
func (u chUsers) grantedTables(user, priv string) []string {
	var out []string
	for _, q := range u.grants[user] {
		if m := chGrantRe.FindStringSubmatch(q); m != nil && m[1] == priv && m[2] == "" {
			out = append(out, m[3])
		}
	}
	sort.Strings(out)
	return out
}

// chSchema reads the migrations: the tables, the views with the target and the statement each has after the
// last migration, and the Up text of each file.
type chSchema struct {
	tables map[string]string // table -> the text of its CREATE statement
	views  map[string]string // view -> its target table
	defs   map[string]string // view -> the statement that made it last: what a server has, and what is judged
	files  map[string]string // file -> its Up part
}

// chMigration is one numbered file of migrations/clickhouse.
type chMigration struct{ name, up, down string }

func readCHMigrations(t *testing.T) []chMigration {
	t.Helper()
	dir := filepath.Join(repoRoot(t), "migrations", "clickhouse")
	files, err := filepath.Glob(filepath.Join(dir, "0*.sql"))
	if err != nil || len(files) < 3 {
		t.Fatalf("migrations/clickhouse: %d files (%v)", len(files), err)
	}
	sort.Strings(files)
	var out []chMigration
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		up, down, _ := strings.Cut(string(b), "-- +goose Down")
		out = append(out, chMigration{name: filepath.Base(f), up: up, down: down})
	}
	return out
}

// chStatements cuts a part of a migration into its statements. The comments go first: one may hold a semicolon.
func chStatements(sql string) []string {
	var out []string
	for _, stmt := range strings.Split(stripSQLComments(sql), ";") {
		if stmt = strings.TrimSpace(stmt); stmt != "" {
			out = append(out, stmt)
		}
	}
	return out
}

var (
	chViewMadeRe    = regexp.MustCompile(`(?is)^CREATE\s+(?:OR\s+REPLACE\s+)?(?:MATERIALIZED\s+)?VIEW\s+(?:IF\s+NOT\s+EXISTS\s+)?ctrlz\.([a-z_0-9]+)(?:\s+TO\s+ctrlz\.([a-z_0-9]+))?`)
	chViewKeptRe    = regexp.MustCompile(`(?is)^CREATE\s+(?:MATERIALIZED\s+)?VIEW\s+IF\s+NOT\s+EXISTS\b`)
	chViewDroppedRe = regexp.MustCompile(`(?is)^DROP\s+(?:VIEW|TABLE)\s+(?:IF\s+EXISTS\s+)?ctrlz\.([a-z_0-9]+)`)
)

// apply runs one part of a migration over the views, in the order of its statements, as a server does: a CREATE ... IF NOT EXISTS of a view
// that is there changes nothing. It returns where the part does not change a view the way 3.5 says.
func (s chSchema) apply(sql string) (problems []string) {
	droppedAt := map[string]int{} // the views this part has dropped and not made again
	for i, stmt := range chStatements(sql) {
		if m := chViewMadeRe.FindStringSubmatch(stmt); m != nil {
			if at, ok := droppedAt[m[1]]; ok && at != i-1 {
				problems = append(problems, "the CREATE of "+m[1]+" is not the statement after its DROP, and a row inserted between them misses the view")
			}
			delete(droppedAt, m[1])
			if _, there := s.defs[m[1]]; there && chViewKeptRe.MatchString(stmt) {
				problems = append(problems, "the CREATE of "+m[1]+" does nothing, the view is still there: drop it first")
				continue
			}
			s.views[m[1]], s.defs[m[1]] = m[2], stmt
		} else if m := chViewDroppedRe.FindStringSubmatch(stmt); m != nil {
			droppedAt[m[1]] = i
			delete(s.views, m[1])
			delete(s.defs, m[1])
		}
	}
	return problems
}

func parseCHSchema(ms []chMigration) chSchema {
	s := chSchema{tables: map[string]string{}, views: map[string]string{}, defs: map[string]string{}, files: map[string]string{}}
	create := regexp.MustCompile(`(?s)CREATE TABLE IF NOT EXISTS ctrlz\.([a-z_0-9]+) \(.*?;`)
	for _, m := range ms {
		s.files[m.name] = m.up
		for _, c := range create.FindAllStringSubmatch(m.up, -1) {
			s.tables[c[1]] = c[0]
		}
		s.apply(m.up)
	}
	return s
}

func loadCHSchema(t *testing.T) chSchema {
	t.Helper()
	return parseCHSchema(readCHMigrations(t))
}

func (s chSchema) tableNames() []string {
	var out []string
	for n := range s.tables {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

func (s chSchema) viewTargets() map[string]bool {
	out := map[string]bool{}
	for _, tgt := range s.views {
		out[tgt] = true
	}
	return out
}

// TestClickHouseMigrationsShape: every table of ctrlz has tenant_id as its first column and the first
// element of its sorting key (11.2 A4), keeps the three table settings of 3.5, and every file runs outside a
// transaction, because ClickHouse has none. The statements themselves are judged by chStatementProblems.
func TestClickHouseMigrationsShape(t *testing.T) {
	s := loadCHSchema(t)
	want := []string{"agg_category", "agg_counts", "agg_domain", "agg_geo", "agg_reason", "counts_5m", "dns_raw"}
	if got := s.tableNames(); strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("the migrations make the tables %v, 3.5 names %v", got, want)
	}
	for name, ddl := range s.tables {
		if !regexp.MustCompile(`\(\s*tenant_id\s+UUID,`).MatchString(ddl) {
			t.Errorf("%s: tenant_id is not the first column", name)
		}
		if !regexp.MustCompile(`ORDER BY \(tenant_id,`).MatchString(ddl) {
			t.Errorf("%s: the sorting key does not start with tenant_id", name)
		}
		for _, setting := range []string{"non_replicated_deduplication_window = 10000", "ttl_only_drop_parts = 1", "min_free_disk_ratio_to_perform_insert = 0.1"} {
			if !strings.Contains(ddl, setting) {
				t.Errorf("%s lacks the table setting %q", name, setting)
			}
		}
	}
	want5 := map[string]string{"mv_counts": "agg_counts", "mv_reason": "agg_reason", "mv_geo_src": "agg_geo", "mv_geo_dst": "agg_geo", "mv_domain": "agg_domain"}
	for v, tgt := range want5 {
		if s.views[v] != tgt {
			t.Errorf("the view %s feeds %q, want %q", v, s.views[v], tgt)
		}
	}
	for name, body := range s.files {
		if !strings.HasPrefix(strings.TrimSpace(body), "-- +goose NO TRANSACTION") {
			t.Errorf("%s does not start with -- +goose NO TRANSACTION", name)
		}
	}
	for _, p := range chViewProblems(s) {
		t.Error(p)
	}
}

// chViewProblems judges each view as the last migration leaves it: it runs as its definer (3.5).
func chViewProblems(s chSchema) []string {
	var out []string
	for v, ddl := range s.defs {
		if !regexp.MustCompile(`^CREATE MATERIALIZED VIEW IF NOT EXISTS ctrlz\.` + v + `\s+TO ctrlz\.[a-z_0-9]+\s+DEFINER = ctrlz_migrator SQL SECURITY DEFINER\s+AS\s`).MatchString(ddl) {
			out = append(out, "the view "+v+" is not SQL SECURITY DEFINER with the definer ctrlz_migrator")
		}
	}
	sort.Strings(out)
	return out
}

// chViewAlterAllowed says whether the server of that image keeps a view's dedup id through an ALTER. Before 26.12 the id is the view's
// name after a CREATE or a server start and its UUID after an ALTER, so a block stored after the ALTER and sent again after a restart is
// counted twice in the view's target (ClickHouse PR 139503). The reference itself is never written here: it lives in the Compose file.
func chViewAlterAllowed(image string) (bool, error) {
	m := regexp.MustCompile(`^[a-z/-]+:([0-9]+)\.([0-9]+)[.0-9]*@sha256:`).FindStringSubmatch(image)
	if m == nil {
		return false, fmt.Errorf("the ClickHouse image %q names no version", image)
	}
	major, errMajor := strconv.Atoi(m[1])
	minor, errMinor := strconv.Atoi(m[2])
	if err := errors.Join(errMajor, errMinor); err != nil {
		return false, err
	}
	return major > 26 || major == 26 && minor >= 12, nil
}

// chStatementProblems judges every statement of both directions: a run that stopped half way is run again, so each CREATE and DROP says
// what to do when it has run already, and while the server is too old no view is altered.
func chStatementProblems(ms []chMigration, alterAllowed bool) []string {
	// Every view any migration ever makes: a later file may alter one that it does not make itself.
	views := map[string]bool{}
	for _, m := range ms {
		for _, stmt := range chStatements(m.up + ";" + m.down) {
			if v := chViewMadeRe.FindStringSubmatch(stmt); v != nil {
				views[v[1]] = true
			}
		}
	}
	var (
		creates  = regexp.MustCompile(`(?im)^\s*CREATE\b`)
		drops    = regexp.MustCompile(`(?im)^\s*DROP\b`)
		absent   = regexp.MustCompile(`(?i)\bIF\s+NOT\s+EXISTS\b`)
		present  = regexp.MustCompile(`(?i)\bIF\s+EXISTS\b`)
		altered  = regexp.MustCompile(`(?is)^ALTER\s+(?:TABLE|VIEW)\s+(?:IF\s+EXISTS\s+)?(?:ctrlz\s*\.\s*)?([a-z_0-9]+)`)
		newQuery = regexp.MustCompile(`(?i)\bMODIFY\s+QUERY\b`)
		unquote  = strings.NewReplacer("`", "", `"`, "")
	)
	var out []string
	for _, m := range ms {
		for _, stmt := range chStatements(m.up + ";" + m.down) {
			bad := func(what string) { out = append(out, fmt.Sprintf("%s: %s: %.60s", m.name, what, stmt)) }
			if creates.MatchString(stmt) && !absent.MatchString(stmt) {
				bad("a CREATE without IF NOT EXISTS")
			}
			if drops.MatchString(stmt) && !present.MatchString(stmt) {
				bad("a DROP without IF EXISTS")
			}
			a := altered.FindStringSubmatch(unquote.Replace(stmt))
			if !alterAllowed && (a != nil && views[a[1]] || newQuery.MatchString(stmt)) {
				bad("alters a view, which counts a resent block twice before 26.12: drop it and create it again")
			}
		}
	}
	return out
}

// chDownProblems walks every file's Up and then its Down. It holds Down to Up: after both, every view has the statement it had before the
// file, so going back leaves what the older release was tested on. And each part changes what it says it changes (apply).
func chDownProblems(ms []chMigration) []string {
	var out []string
	s := chSchema{views: map[string]string{}, defs: map[string]string{}}
	for _, m := range ms {
		before := maps.Clone(s.defs)
		up := s.apply(m.up)
		back := chSchema{views: maps.Clone(s.views), defs: maps.Clone(s.defs)}
		for _, p := range append(up, back.apply(m.down)...) {
			out = append(out, m.name+": "+p)
		}
		if !maps.Equal(before, back.defs) {
			out = append(out, m.name+": Down does not put back the views as they were before the file")
		}
	}
	return out
}

// TestClickHouseViewsAreChangedByDropAndCreate holds the migrations to the rules above with the version the Compose file pins.
func TestClickHouseViewsAreChangedByDropAndCreate(t *testing.T) {
	allowed, err := chViewAlterAllowed(loadCompose(t).Services["clickhouse"].Image)
	if err != nil {
		t.Fatal(err)
	}
	ms := readCHMigrations(t)
	for _, p := range slices.Concat(chStatementProblems(ms, allowed), chViewProblems(parseCHSchema(ms)), chDownProblems(ms)) {
		t.Error(p)
	}
}

// Each mistake is planted as a further migration after the real ones, and must be named.
func TestClickHouseMigrationRulesCanFail(t *testing.T) {
	shipped := readCHMigrations(t)
	planted := func(up, down string) []chMigration {
		return append(slices.Clone(shipped), chMigration{name: "9999_planted.sql", up: up, down: down})
	}
	const made = "CREATE MATERIALIZED VIEW IF NOT EXISTS ctrlz.mv_reason TO ctrlz.agg_reason\n"
	const drop = "DROP VIEW IF EXISTS ctrlz.mv_reason;\n"
	const query = "DEFINER = ctrlz_migrator SQL SECURITY DEFINER\nAS SELECT 1;\n"
	for name, c := range map[string]struct{ up, down, want string }{
		"the form 0004 had":                 {up: "ALTER TABLE ctrlz.mv_reason MODIFY QUERY\nSELECT 1;", want: "alters a view"},
		"another change of a view":          {up: "ALTER TABLE ctrlz.mv_domain MODIFY COMMENT 'x';", want: "alters a view"},
		"quoted and in lower case":          {up: "alter table if exists `ctrlz`.`mv_geo_src` modify sql security invoker;", want: "alters a view"},
		"after a comment with a semicolon":  {up: "-- one; two\nALTER VIEW ctrlz.mv_geo_dst MODIFY DEFINER = ctrlz_api;", want: "alters a view"},
		"the query of an unknown view":      {up: "ALTER TABLE ctrlz.other MODIFY QUERY SELECT 1;", want: "alters a view"},
		"an alter in Down":                  {down: "ALTER TABLE ctrlz.mv_reason MODIFY QUERY SELECT 1;", want: "alters a view"},
		"a drop that fails the second time": {up: "DROP VIEW ctrlz.mv_reason;", want: "DROP without IF EXISTS"},
		"a drop with the words of a create": {up: "DROP VIEW IF NOT EXISTS ctrlz.mv_reason;", want: "DROP without IF EXISTS"},
		"a create that fails the second time": {up: "CREATE TABLE ctrlz.x (tenant_id UUID) ENGINE = Null;",
			want: "CREATE without IF NOT EXISTS"},
		"a later definition without the definer": {up: drop + made + "AS SELECT 1;", want: "not SQL SECURITY DEFINER"},
		"a Down that writes another text":        {up: drop, down: made + query, want: "does not put back"},
		"a CREATE with its DROP forgotten":       {up: made + query, want: "does nothing"},
		"a Down with its DROP forgotten":         {up: drop + made + query, down: made + query, want: "does nothing"},
		"a CREATE apart from its DROP":           {up: drop + "ALTER TABLE ctrlz.dns_raw ADD COLUMN IF NOT EXISTS x UInt8;\n" + made + query, want: "not the statement after its DROP"},
	} {
		ms := planted(c.up, c.down)
		got := strings.Join(slices.Concat(chStatementProblems(ms, false), chViewProblems(parseCHSchema(ms)), chDownProblems(ms)), "\n")
		if !strings.Contains(got, c.want) {
			t.Errorf("%s: no problem says %q; got %q", name, c.want, got)
		}
	}
	// What must stay allowed: the change of a table, a view named in a comment, and an ALTER of a view once the server is new enough.
	ok := planted("-- ALTER TABLE ctrlz.mv_reason MODIFY QUERY\nALTER TABLE ctrlz.dns_raw ADD COLUMN IF NOT EXISTS x UInt8;", "")
	if p := chStatementProblems(ok, false); len(p) != 0 {
		t.Errorf("refused: %v", p)
	}
	if p := chStatementProblems(planted("ALTER TABLE ctrlz.mv_reason MODIFY QUERY SELECT 1;", ""), true); len(p) != 0 {
		t.Errorf("refused on a server with the fix: %v", p)
	}
	for image, want := range map[string]bool{"26.8": false, "26.11.2.3": false, "26.12": true, "27.1": true} {
		if got, err := chViewAlterAllowed("server:" + image + "@sha256:0"); err != nil || got != want {
			t.Errorf("an ALTER of a view on %s: allowed %v (%v), want %v", image, got, err, want)
		}
	}
	if _, err := chViewAlterAllowed("server:latest"); err == nil {
		t.Error("an image with no version is judged")
	}
}

// TestClickHouseGrantsMatchTheMigrations: the reader users may read every table and no view, the janitor may
// delete from every table, and the hub's user may insert only into the tables nothing feeds (3.4). A table
// added by a migration and forgotten here is unreadable (closed side); a grant on a view or a table that
// does not exist is the mistake this refuses.
func TestClickHouseGrantsMatchTheMigrations(t *testing.T) {
	s, u := loadCHSchema(t), loadCHUsers(t)
	tables := s.tableNames()
	join := func(x []string) string { return strings.Join(x, ",") }
	if got := u.grantedTables("ctrlz_api", "SELECT"); join(got) != join(tables) {
		t.Errorf("ctrlz_api may SELECT on %v, the tables are %v", got, tables)
	}
	if got := u.grantedTables("ctrlz_janitor", "ALTER DELETE"); join(got) != join(tables) {
		t.Errorf("ctrlz_janitor may ALTER DELETE on %v, the tables are %v", got, tables)
	}
	var written []string
	targets := s.viewTargets()
	for _, n := range tables {
		if !targets[n] {
			written = append(written, n)
		}
	}
	if got := u.grantedTables("ctrlz_ingest", "INSERT"); join(got) != join(written) {
		t.Errorf("ctrlz_ingest may INSERT into %v, the tables no view feeds are %v", got, written)
	}
	if got := join(u.grantedTables("ctrlz_preview", "SELECT")); got != "agg_counts,agg_reason,dns_raw" {
		t.Errorf("ctrlz_preview may SELECT on %v, 3.4 says dns_raw, agg_counts and agg_reason", got)
	}
	// Nobody has anything on a view, on a database as a whole, or on a table the migrations do not make.
	exists := map[string]bool{}
	for _, n := range tables {
		exists[n] = true
	}
	for user, qs := range u.grants {
		for _, q := range qs {
			if strings.Contains(q, " ON ctrlz.mv_") {
				t.Errorf("%s: %q is a grant on a view", user, q)
			}
			if m := regexp.MustCompile(` ON ctrlz\.([a-z_0-9]+)$`).FindStringSubmatch(q); m != nil && !exists[m[1]] {
				t.Errorf("%s: %q names a table the migrations do not make", user, q)
			}
			if user != "ctrlz_migrator" && (strings.HasSuffix(q, " ON *.*") || strings.HasSuffix(q, " ON ctrlz.*") || strings.Contains(q, "ALL")) {
				t.Errorf("%s: %q is wider than a table", user, q)
			}
		}
	}
}

// TestClickHouseUsersAndConstraints holds 3.4 and 6.3 and p7-admin-ops 9.2: six users, none with <access_management> (the server
// refuses that element beside <grants> and does not start; the migrator holds the six rights it needs as
// grants), the readers read-only with every limit constant and the two settings the constraints let them change.
func TestClickHouseUsersAndConstraints(t *testing.T) {
	u := loadCHUsers(t)
	users := []string{"ctrlz_api", "ctrlz_backup", "ctrlz_ingest", "ctrlz_janitor", "ctrlz_migrator", "ctrlz_preview"}
	var got []string
	for n := range u.grants {
		got = append(got, n)
	}
	sort.Strings(got)
	if strings.Join(got, ",") != strings.Join(users, ",") {
		t.Fatalf("users.xml has the users %v, want %v", got, users)
	}
	for _, name := range users {
		if _, set := u.mgmt[name]; set {
			t.Errorf("%s: users.xml has <access_management>; ClickHouse refuses it beside <grants> (BAD_ARGUMENTS) and the server does not start", name)
		}
	}
	// What the migrator needs to make the policies and the quota of access.sql and to restore a backup, as grants and nothing wider.
	for _, want := range []string{
		"GRANT CREATE ROW POLICY, ALTER ROW POLICY, DROP ROW POLICY ON *.*",
		"GRANT CREATE QUOTA, ALTER QUOTA, DROP QUOTA ON *.*",
		// The source grant of the RESTORE of p7-admin-ops 9.6 item 9, which only the migrator runs (P7B0-r2-1).
		"GRANT READ ON DISK",
	} {
		found := false
		for _, q := range u.grants["ctrlz_migrator"] {
			found = found || q == want
		}
		if !found {
			t.Errorf("ctrlz_migrator is not granted %q", want)
		}
	}
	for _, q := range u.grants["ctrlz_migrator"] {
		if strings.Contains(q, "ACCESS MANAGEMENT") || strings.Contains(q, "ON *.*") && !strings.Contains(q, "ROW POLICY") && !strings.Contains(q, "QUOTA") {
			t.Errorf("ctrlz_migrator: %q is a global right beyond the policies and the quota", q)
		}
	}
	// The wrapper writes the password of the same six and no other.
	wrapper := strings.Join(loadCompose(t).Services["clickhouse"].Entrypoint, "\n")
	for _, name := range users {
		if !strings.Contains(wrapper, "<"+name+"><password_sha256_hex>") {
			t.Errorf("the wrapper writes no password for %s", name)
		}
	}
	if n := strings.Count(wrapper, "<password_sha256_hex>"); n != len(users) {
		t.Errorf("the wrapper writes %d passwords for %d users", n, len(users))
	}
	// The generated file names each user's profile as well, the one users.xml gives it: an install whose
	// users.xml is missing then stops on an undefined profile even if the wrapper's file check were bypassed,
	// and a user is never left on the default profile with every right.
	for _, name := range users {
		if want := "</password_sha256_hex><profile>" + u.profile[name] + "</profile></" + name + ">"; !strings.Contains(wrapper, want) {
			t.Errorf("the wrapper's user file does not give %s the profile %q of users.xml", name, u.profile[name])
		}
	}

	limits := []string{"max_threads", "max_memory_usage", "max_memory_usage_for_user", "max_bytes_before_external_group_by",
		"max_bytes_before_external_sort", "max_temporary_data_on_disk_size_for_query", "max_temporary_data_on_disk_size_for_user", "max_result_rows", "max_result_bytes", "max_rows_to_read", "max_concurrent_queries_for_user", "readonly"}
	for _, reader := range []string{"ctrlz_api", "ctrlz_preview"} {
		prof := u.profile[reader]
		if prof != reader {
			t.Errorf("%s runs under the profile %q", reader, prof)
		}
		if u.settings[prof]["readonly"] != "1" {
			t.Errorf("%s: readonly is %q, want 1 (the fallback of 3.4 is readonly 2 and only a failed proof makes it)", reader, u.settings[prof]["readonly"])
		}
		for _, l := range limits {
			if _, set := u.settings[prof][l]; !set && l != "readonly" {
				t.Errorf("%s: the limit %s is not set", reader, l)
			}
			if u.consts[prof][l] != "const" {
				t.Errorf("%s: the limit %s is %q, want const", reader, l, u.consts[prof][l])
			}
		}
		if got := u.consts[prof]["SQL_tenant_id"]; got != "changeable_in_readonly" {
			t.Errorf("%s: SQL_tenant_id is %q, want changeable_in_readonly", reader, got)
		}
		maxExec := map[string]string{"ctrlz_api": "15", "ctrlz_preview": "70"}[reader]
		if got := u.consts[prof]["max_execution_time"]; got != "changeable_in_readonly,max="+maxExec+",min=1" {
			// 0 means no limit, and a constraint with a maximum only lets it through.
			t.Errorf("%s: max_execution_time is constrained as %q, want min 1, max %s and changeable_in_readonly", reader, got, maxExec)
		}
		if got := u.settings[prof]["max_execution_time"]; got != map[string]string{"ctrlz_api": "10", "ctrlz_preview": "60"}[reader] {
			t.Errorf("%s: max_execution_time is %q", reader, got)
		}
		for n, v := range map[string]string{"max_result_rows": "60000", "max_result_bytes": "33554432", "max_rows_to_read": "500000000", "max_concurrent_queries_for_user": "24"} {
			if u.settings[prof][n] != v {
				t.Errorf("%s: %s is %q, 6.3 says %s", reader, n, u.settings[prof][n], v)
			}
		}
		if len(u.consts[prof]) != len(limits)+2 {
			t.Errorf("%s has %d constraints, want the %d limits, SQL_tenant_id and max_execution_time", reader, len(u.consts[prof]), len(limits))
		}
	}
	if u.settings["ctrlz_ingest"]["async_insert"] != "0" {
		t.Error("ctrlz_ingest may use async_insert: the hub's deduplication tokens need whole blocks (5.4)")
	}
	if u.settings["ctrlz_janitor"]["lightweight_deletes_sync"] != "0" {
		t.Error("ctrlz_janitor waits for its deletes: 7.3 polls system.mutations instead")
	}
}

// TestClickHouseServerConfig holds the server-wide part of 3.4.
func TestClickHouseServerConfig(t *testing.T) {
	root := readXML(t, "ctrlz.xml")
	acc, ok := root.child("access_control_improvements")
	if !ok {
		t.Fatal("ctrlz.xml has no access_control_improvements")
	}
	if v, _ := acc.child("users_without_row_policies_can_read_rows"); v.text() != "false" {
		t.Errorf("users_without_row_policies_can_read_rows is %q, want false", v.text())
	}
	// The system tables: without these a reader may SELECT system.processes and system.errors, which carry the
	// text and the last error of other tenants' queries, and no row policy covers them. Written out so that the
	// default of a release cannot reopen them.
	for _, name := range []string{"select_from_system_db_requires_grant", "select_from_information_schema_requires_grant"} {
		if v, ok := acc.child(name); !ok || v.text() != "true" {
			t.Errorf("ctrlz.xml: %s is %q, want true (system tables would be readable by the reader users)", name, v.text())
		}
	}
	// changeable_in_readonly works only while this is true; written out so that a changed default cannot fail
	// every analytics query.
	if v, ok := acc.child("settings_constraints_replace_previous"); !ok || v.text() != "true" {
		t.Errorf("ctrlz.xml: settings_constraints_replace_previous is %q, want true (changeable_in_readonly needs it)", v.text())
	}
	if v, _ := root.child("custom_settings_prefixes"); v.text() != "SQL_" {
		t.Errorf("custom_settings_prefixes is %q, want SQL_", v.text())
	}
	for _, name := range []string{"query_log", "query_thread_log", "query_views_log", "text_log", "trace_log", "processors_profile_log", "asynchronous_insert_log", "opentelemetry_span_log", "error_log", "crash_log"} {
		n, ok := root.child(name)
		if !ok || n.attr("remove") == "" {
			t.Errorf("ctrlz.xml does not remove %s: a search term or a domain would be kept in it", name)
		}
	}
	// The logs with no query text and no TTL in the image: left on they fill the disk that Postgres shares.
	for _, name := range []string{"metric_log", "asynchronous_metric_log", "part_log", "query_metric_log", "background_schedule_pool_log"} {
		n, ok := root.child(name)
		if !ok || n.attr("remove") == "" {
			t.Errorf("ctrlz.xml does not remove %s: it has no TTL and would grow on the disk every tenant and Postgres share", name)
		}
	}
	// The server log: a failed query is logged at Error with its whole text (the searched name and the tenant),
	// so the loggers that write query text are off, and the image's file logs are removed, because the
	// console log is Docker's and these would be a second, unrotated copy in the container layer.
	lg, ok := root.child("logger")
	if !ok {
		t.Fatal("ctrlz.xml has no logger section")
	}
	for _, name := range []string{"log", "errorlog"} {
		if n, ok := lg.child(name); !ok || n.attr("remove") == "" {
			t.Errorf("ctrlz.xml does not remove the file log <%s>: failed queries would be kept in the container's writable layer", name)
		}
	}
	levels := map[string]string{}
	if lv, ok := lg.child("levels"); ok {
		for _, l := range lv.Nodes {
			nm, _ := l.child("name")
			lvl, _ := l.child("level")
			levels[nm.text()] = lvl.text()
		}
	}
	// BaseDaemon is the handler of a fatal signal: a crash logs the running query's text and its changed
	// settings (SQL_tenant_id) through it.
	for _, name := range []string{"executeQuery", "TCPHandler", "HTTPHandler", "DynamicQueryHandler", "BaseDaemon"} {
		if levels[name] != "none" {
			t.Errorf("ctrlz.xml: the logger %s is at %q, want none (it logs the text of a failed query)", name, levels[name])
		}
	}
	// T405-r1-5: HTTP serves only /ping and the image's other protocol ports are gone, so no container on backend can send SQL
	// over HTTP, MySQL or PostgreSQL wire (3.4: services use the native port).
	hh, ok := root.child("http_handlers")
	if !ok {
		t.Fatal("ctrlz.xml has no http_handlers: the HTTP port would take SQL")
	}
	if _, has := hh.child("defaults"); has || len(hh.Nodes) != 1 {
		t.Errorf("http_handlers must hold the one /ping rule and no defaults element, has %d children", len(hh.Nodes))
	} else if u, _ := hh.Nodes[0].child("url"); u.text() != "/ping" {
		t.Errorf("the one http_handlers rule is for %q, want /ping", u.text())
	}
	for _, name := range []string{"mysql_port", "postgresql_port", "interserver_http_port"} {
		if n, ok := root.child(name); !ok || n.attr("remove") == "" {
			t.Errorf("ctrlz.xml does not remove %s: the port would take SQL or replication traffic", name)
		}
	}
	// An empty remote_url_allow_hosts allows every host, so the list holds one name that never resolves.
	r, ok := root.child("remote_url_allow_hosts")
	if !ok || len(r.Nodes) != 1 || !strings.HasSuffix(r.Nodes[0].text(), ".invalid") {
		t.Error("remote_url_allow_hosts must hold exactly one .invalid name (an empty list allows every host)")
	}
}

// TestClickHouseRowPolicies holds migrations/clickhouse/access.sql: tenant_only for the two readers,
// maintenance for the three users that work on every tenant, and the reader quota keyed by the client's key,
// all in the OR REPLACE form (the runner applies the file before the first migration and on every run, so a
// policy lost with the access directory or edited by hand is made again). No numbered migration makes a policy
// or a quota: a table with no policy at all is read without a filter, and a second source would let the two drift.
func TestClickHouseRowPolicies(t *testing.T) {
	s := loadCHSchema(t)
	b, err := os.ReadFile(filepath.Join(repoRoot(t), "migrations", "clickhouse", "access.sql"))
	if err != nil {
		t.Fatal(err)
	}
	flat := regexp.MustCompile(`\s+`).ReplaceAllString(stripSQLComments(string(b)), " ")
	for _, want := range []string{
		"CREATE ROW POLICY OR REPLACE tenant_only ON ctrlz.* FOR SELECT USING tenant_id = toUUID(getSetting('SQL_tenant_id')) TO ctrlz_api, ctrlz_preview;",
		"CREATE ROW POLICY OR REPLACE maintenance ON ctrlz.* FOR SELECT USING 1 TO ctrlz_migrator, ctrlz_janitor, ctrlz_ingest;",
		// Never execution_time: the pinned server charges it only on a final result chunk (access.sql), so it would
		// look like a budget and limit nothing.
		"CREATE QUOTA OR REPLACE reader KEYED BY client_key FOR INTERVAL 1 minute MAX queries = 3000, errors = 200, read_rows = 5000000000, read_bytes = 68719476736 TO ctrlz_api;",
	} {
		if !strings.Contains(flat, want) {
			t.Errorf("access.sql lacks: %s", want)
		}
	}
	for name, body := range s.files {
		if regexp.MustCompile(`(?i)\b(ROW POLICY|QUOTA)\b`).MatchString(stripSQLComments(body)) {
			t.Errorf("%s makes a policy or a quota; access.sql is the one place, applied before the first table", name)
		}
	}
}

// TestNoServiceDependsOnClickHouse (11.5 item 3): a ClickHouse that is down, full or whose migration fails
// stops no login, no failover and no revocation, so no service waits for the server or for the one-shot.
func TestNoServiceDependsOnClickHouse(t *testing.T) {
	var doc struct {
		Services map[string]struct {
			DependsOn yaml.Node `yaml:"depends_on"`
		} `yaml:"services"`
	}
	if err := yaml.Unmarshal([]byte(realComposeText(t)), &doc); err != nil {
		t.Fatal(err)
	}
	if _, ok := doc.Services["migrate-analytics"]; !ok {
		t.Fatal("the Compose file has no migrate-analytics")
	}
	for name, s := range doc.Services {
		var deps []string
		switch s.DependsOn.Kind {
		case yaml.MappingNode:
			for i := 0; i < len(s.DependsOn.Content); i += 2 {
				deps = append(deps, s.DependsOn.Content[i].Value)
			}
		case yaml.SequenceNode:
			for _, c := range s.DependsOn.Content {
				deps = append(deps, c.Value)
			}
		}
		for _, d := range deps {
			if d == "clickhouse" || d == "migrate-analytics" {
				t.Errorf("%s depends on %s: a ClickHouse that is down would stop it", name, d)
			}
		}
		if name == "migrate-analytics" && strings.Join(deps, ",") != "migrate" {
			t.Errorf("migrate-analytics depends on %v, want migrate alone (for the image)", deps)
		}
	}
}

// chMiB turns a byte count of a profile into MiB.
func chMiB(t *testing.T, env map[string]string, key string) int {
	t.Helper()
	n, err := strconv.ParseInt(env[key], 10, 64)
	if err != nil || n <= 0 || n%(1<<20) != 0 {
		t.Fatalf("%s=%q is not a whole number of MiB", key, env[key])
	}
	return int(n >> 20)
}

// TestClickHouseMemoryAddsUp is the sizes test of 6.3: the second numbers of the table (what each user may
// hold at once), the caches, the compiled code, the server itself and the merge limit stay under the server's ceiling, in every
// profile, the ceiling stays under ClickHouse's own 0.9 of the container, and the numbers the Compose file
// defaults to are the small profile's.
//
// Mutations: a limit of a profile raised past its column; a ceiling raised past 0.9 of MEM_CLICKHOUSE; the bound of
// the compiled code or the switch of the condition cache removed from ctrlz.xml, which gives back the server's default; use_uncompressed_cache
// set to 1 in a profile of users.xml.
func TestClickHouseMemoryAddsUp(t *testing.T) {
	dir := filepath.Join(repoRoot(t), "deploy", "compose", "profiles")
	small, std := readEnv(t, filepath.Join(dir, "small.env")), readEnv(t, filepath.Join(dir, "standard.env"))
	mini := readEnv(t, filepath.Join(dir, "mini.env"))
	// The two caches that ctrlz.xml sizes itself, the same in every profile. Without its element either has the
	// server's default of about 100 MiB or more, which none of the sums below holds. Which other caches the server
	// has, and that none of them is new, is held against the running server by TestReadersUnderTheLimitsOfMini.
	server := readXML(t, "ctrlz.xml")
	fixed := map[string]string{}
	for _, name := range []string{"compiled_expression_cache_size", "query_condition_cache_size"} {
		n, ok := server.child(name)
		if !ok || n.attr("from_env") != "" {
			t.Fatalf("ctrlz.xml does not give %s a number of its own", name)
		}
		fixed[name] = n.text()
	}
	if got := fixed["query_condition_cache_size"]; got != "0" {
		t.Errorf("query_condition_cache_size is %q: the sum below does not count it, so it must be 0", got)
	}
	compiled := chMiB(t, fixed, "compiled_expression_cache_size")
	// These caches have a size on the server and hold nothing, because no user turns them on. The sum rests on that.
	users, err := os.ReadFile(filepath.Join(repoRoot(t), "deploy", "compose", "clickhouse", "users.xml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"use_uncompressed_cache", "use_query_cache", "min_bytes_to_use_mmap_io"} {
		if strings.Contains(string(users), "<"+name) {
			t.Errorf("users.xml sets %s: its cache can then fill, and the sum below does not hold it", name)
		}
	}
	// "The server itself" row of 6.3: what ClickHouse needs with no query running.
	for _, c := range []struct {
		name       string
		env        map[string]string
		server     int
		wantSum    int
		wantCaches int
	}{
		{"mini", mini, 150, 1066, 96},
		{"small", small, 150, 1850, 192},
		{"standard", std, 250, 5620, 512},
	} {
		e := c.env
		users := chMiB(t, e, "CH_API_USER_MAX_MEMORY") + chMiB(t, e, "CH_QUERY_MAX_MEMORY") + chMiB(t, e, "CH_INGEST_USER_MAX_MEMORY")
		caches := chMiB(t, e, "CH_MARK_CACHE_SIZE") + chMiB(t, e, "CH_INDEX_MARK_CACHE_SIZE") + chMiB(t, e, "CH_PRIMARY_INDEX_CACHE_SIZE")
		sum := users + caches + compiled + c.server + chMiB(t, e, "CH_MERGES_SOFT_LIMIT")
		if caches != c.wantCaches {
			t.Errorf("%s: the caches are %d MiB, 3.4 says %d", c.name, caches, c.wantCaches)
		}
		if sum != c.wantSum {
			t.Errorf("%s: the memory columns add up to %d MiB, 6.3 says %d", c.name, sum, c.wantSum)
		}
	}
	for _, c := range []struct {
		name    string
		env     map[string]string
		sum     int
		ceiling int
	}{{"mini", mini, 1066, 1075}, {"small", small, 1850, 1907}, {"standard", std, 5620, 5722}} {
		b, err := strconv.ParseInt(c.env["CH_MAX_SERVER_MEMORY_USAGE"], 10, 64)
		if err != nil {
			t.Fatal(err)
		}
		if int(b>>20) != c.ceiling {
			t.Errorf("%s: the ceiling is %d MiB, 6.3 says %d", c.name, b>>20, c.ceiling)
		}
		if c.sum*(1<<20) > int(b) {
			t.Errorf("%s: %d MiB of limits do not fit under the ceiling of %d MiB", c.name, c.sum, b>>20)
		}
		// ClickHouse caps its own ceiling at max_server_memory_usage_to_ram_ratio (0.9) of the container, so a ceiling over that is
		// not the one the server runs under.
		if mem := mib(t, c.env["MEM_CLICKHOUSE"]); int64(mem)<<20*9/10 < b {
			t.Errorf("%s: the server ceiling %d MiB is over 0.9 of the container limit %d MiB", c.name, b>>20, mem)
		}
		// One query is half of the spill point twice, and the spill point is half of one query.
		if q, s := chMiB(t, c.env, "CH_QUERY_MAX_MEMORY"), chMiB(t, c.env, "CH_QUERY_SPILL_BYTES"); q != 2*s {
			t.Errorf("%s: grouping and sorting spill at %d MiB, which is not half of a query's %d (6.3)", c.name, s, q)
		}
		// The temporary files a spilling query may write: bounded, and one query within its user's share.
		if q, u := chMiB(t, c.env, "CH_QUERY_TMP_DISK"), chMiB(t, c.env, "CH_USER_TMP_DISK"); q > u {
			t.Errorf("%s: one query may write %d MiB of temporary files, more than its user's %d", c.name, q, u)
		}
	}
	if mini["CH_API_MAX_THREADS"] != "2" || small["CH_API_MAX_THREADS"] != "2" || std["CH_API_MAX_THREADS"] != "4" {
		t.Errorf("max_threads is %s, %s and %s, 6.3 says 2 (mini and small) and 4", mini["CH_API_MAX_THREADS"], small["CH_API_MAX_THREADS"], std["CH_API_MAX_THREADS"])
	}
	// Every number the Compose file reads is in every profile, and its default is the small profile's.
	ch := loadCompose(t).Services["clickhouse"]
	seen := 0
	for k, v := range ch.Environment {
		if !strings.HasPrefix(k, "CH_") {
			continue
		}
		seen++
		m := regexp.MustCompile(`^\$\{` + k + `:-([0-9]+)\}$`).FindStringSubmatch(v)
		if m == nil {
			t.Errorf("clickhouse: %s=%q is not ${%s:-<number>}", k, v, k)
			continue
		}
		if small[k] != m[1] {
			t.Errorf("clickhouse: the default of %s is %s, the small profile says %s", k, m[1], small[k])
		}
		if _, ok := std[k]; !ok {
			t.Errorf("standard.env lacks %s", k)
		}
		if _, ok := mini[k]; !ok {
			t.Errorf("mini.env lacks %s", k)
		}
	}
	if seen != 13 {
		t.Errorf("clickhouse takes %d CH_ numbers, the sizes test knows 13", seen)
	}
	// And every from_env of the two XML files is one of them.
	for _, f := range []string{"users.xml", "ctrlz.xml"} {
		b, err := os.ReadFile(filepath.Join(repoRoot(t), "deploy", "compose", "clickhouse", f))
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range regexp.MustCompile(`from_env="([A-Z_]+)"`).FindAllStringSubmatch(string(b), -1) {
			if _, ok := ch.Environment[m[1]]; !ok {
				t.Errorf("%s reads %s, which the clickhouse service does not have: the server would not start", f, m[1])
			}
		}
	}
}

// TestTheHubUserMayReadTheMigrationVersionAndNothingElseOutsideCtrlz holds finding A1-r3-3: the writer asks the migration version before it
// inserts, which needs SELECT on the version table of ctrlz_meta and on no other table there.
func TestTheHubUserMayReadTheMigrationVersionAndNothingElseOutsideCtrlz(t *testing.T) {
	u := loadCHUsers(t)
	var outside []string
	for _, q := range u.grants["ctrlz_ingest"] {
		if !strings.Contains(q, " ON ctrlz.") {
			outside = append(outside, q)
		}
	}
	sort.Strings(outside)
	want := []string{"GRANT SELECT ON ctrlz_meta.schema_migrations", "GRANT SELECT ON system.disks"}
	if strings.Join(outside, "|") != strings.Join(want, "|") {
		t.Errorf("ctrlz_ingest has %v outside ctrlz, want %v", outside, want)
	}
}
