package lint_test

import (
	"go/ast"
	"go/constant"
	"go/parser"
	"go/token"
	"go/types"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// P5 11.2 A9 (T-334, D19): the administrator has no view of what a user looked up. The other halves of A9 are elsewhere (the schema of the
// admin document, internal/apispec TestNoAdminSchemaCarriesALogField; the ClickHouse driver, TestClickHouseIsImportedByFourPlacesOnly);
// this file holds that the code of the admin server cannot get at the data:
//
//  1. no package that internal/adminapi imports, at any depth, is one that reads or writes users' statistics, and the ClickHouse driver is
//     reached only through the migration runner, of which the admin server uses the schema number and nothing else;
//  2. no function of internal/adminapi reaches, through any function of this module, a SQL text that names a table or a column of
//     Postgres holding what a user's devices asked or did, or calls a SQL function whose body names one. What the spec allows is in
//     adminStatisticsAllowed, each with its reason.
//
// The second rule follows references: a call, a function value, and for a method of an interface every method of that name in the packages
// read. It is read from the source, so a text built at run time or a reflective call is outside it (both are refused elsewhere:
// TestNoDynamicSQL and the escape-hatch ban). The database is the other wall: ctrlz_admin holds no SELECT on most of these tables.

const adminServerDir = "internal/adminapi"

// statisticsPackages are the packages of the reader, the writer and the jobs over users' statistics.
var statisticsPackages = []string{"internal/analytics", "internal/hub/hubingest", "internal/worker/analytics", "internal/worker/preview", "internal/api"}

// migrateAllowed are the members of internal/migrate, the one importer of the ClickHouse driver that the admin server reaches, that it may
// use: the number of the newest migration of the binary (routes_ops_upgrade.go). Nothing that opens a connection.
var migrateAllowed = map[string]bool{"Code": true}

// statisticsTables are the tables of Postgres that hold what a user's devices asked or did, or what was counted from it, and
// statisticsColumns the columns of other tables that do.
var (
	statisticsTables = regexp.MustCompile(`\bctrlz\.(domain_tests|unblock_requests|filter_preview_jobs|filter_preview_results|clients|authorized_ips|` +
		`analytics_[a-z_]+|activity_coverage|free_dns_counters|free_dns_counter_batches|feedback_items)\b`)
	statisticsColumns = regexp.MustCompile(`\b(first_query_at|last_query_at|last_seen_at|activity_lossy_at)\b`)
	sqlFunctionCall   = regexp.MustCompile(`\bctrlz(?:_fn)?\.([a-z_0-9]+)\s*\(`)
)

// statisticsIn is what a SQL text names of users' statistics, sorted.
func statisticsIn(text string, readers map[string]string) []string {
	found := map[string]bool{}
	for _, m := range statisticsTables.FindAllStringSubmatch(text, -1) {
		found[m[1]] = true
	}
	for _, m := range statisticsColumns.FindAllStringSubmatch(text, -1) {
		found[m[1]] = true
	}
	for _, m := range sqlFunctionCall.FindAllStringSubmatch(text, -1) {
		if _, ok := readers[m[1]]; ok {
			found[m[1]+"()"] = true
		}
	}
	out := make([]string, 0, len(found))
	for k := range found {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// sqlStatisticsFunctions is the SQL functions whose body, as the last migration leaves it, names a statistics table or column, with what it
// names, by the function's name without its schema. A definer function reads what its caller may not, so a call of one is a read.
func sqlStatisticsFunctions(fns []sqlFunction) map[string]string {
	out := map[string]string{}
	for _, f := range fns {
		if names := statisticsIn(f.body, nil); len(names) > 0 {
			out[f.name] = strings.Join(names, ", ")
		}
	}
	return out
}

// importClosure is the set of directories of this module that the directory from imports, itself included.
func importClosure(files []file, from string) map[string]bool {
	imports := map[string][]string{}
	for _, f := range files {
		if f.test {
			continue
		}
		dir := filepath.ToSlash(filepath.Dir(f.path))
		for _, imp := range f.ast.Imports {
			p, _ := strconv.Unquote(imp.Path.Value)
			if rest, ok := strings.CutPrefix(p, module+"/"); ok {
				imports[dir] = append(imports[dir], rest)
			}
		}
	}
	seen := map[string]bool{from: true}
	queue := []string{from}
	for len(queue) > 0 {
		dir := queue[0]
		queue = queue[1:]
		for _, next := range imports[dir] {
			if !seen[next] {
				seen[next] = true
				queue = append(queue, next)
			}
		}
	}
	return seen
}

// adminImportProblems is rule 1 over the closure of the admin server.
func adminImportProblems(files []file) (problems []string, closure map[string]bool) {
	closure = importClosure(files, adminServerDir)
	for dir := range closure {
		for _, s := range statisticsPackages {
			if dir == s || strings.HasPrefix(dir, s+"/") {
				problems = append(problems, "the admin server imports "+dir+", a package of users' statistics (P5 11.2 A9)")
			}
		}
	}
	for _, f := range files {
		dir := filepath.ToSlash(filepath.Dir(f.path))
		if f.test || !closure[dir] {
			continue
		}
		migrateName := ""
		for _, imp := range f.ast.Imports {
			p, _ := strconv.Unquote(imp.Path.Value)
			if (p == "github.com/ClickHouse/clickhouse-go/v2" || strings.HasPrefix(p, "github.com/ClickHouse/clickhouse-go/v2/")) && dir != "internal/migrate" {
				problems = append(problems, f.path+" is linked into the admin server and imports the ClickHouse driver (P5 11.2 A9)")
			}
			if p == module+"/internal/migrate" {
				migrateName = "migrate"
				if imp.Name != nil {
					migrateName = imp.Name.Name
				}
			}
		}
		if migrateName == "" {
			continue
		}
		ast.Inspect(f.ast, func(n ast.Node) bool {
			sel, ok := n.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			if x, ok := sel.X.(*ast.Ident); ok && x.Name == migrateName && !migrateAllowed[sel.Sel.Name] {
				problems = append(problems, f.path+" uses migrate."+sel.Sel.Name+": the admin server reaches the migration runner, which holds the ClickHouse driver, for "+
					"its schema number only (P5 11.2 A9)")
			}
			return true
		})
	}
	sort.Strings(problems)
	return dedupe(problems), closure
}

// adminReader is one function of the module that the admin server reaches and whose SQL names users' statistics.
type adminReader struct {
	name  string // package.Receiver.Function
	reads []string
	path  string // how adminapi reaches it
}

// adminStatisticsReaders is rule 2: every function reached from internal/adminapi that names users' statistics, and how many functions
// were reached. readers are the SQL functions that read them.
func adminStatisticsReaders(fset *token.FileSet, files []file, readers map[string]string) ([]adminReader, int) {
	info, ok := typeInfo(fset, files)
	if !ok {
		return nil, 0
	}
	// What a reference leads to: the syntax of a function or of a package-level variable of this module.
	bodies := map[types.Object]ast.Node{}
	methods := map[string][]types.Object{}
	var roots []types.Object
	for _, f := range files {
		if f.test {
			continue
		}
		root := filepath.ToSlash(filepath.Dir(f.path)) == adminServerDir
		add := func(id *ast.Ident, n ast.Node) {
			obj := info.Defs[id]
			if obj == nil {
				return
			}
			bodies[obj] = n
			if root {
				roots = append(roots, obj)
			}
		}
		for _, d := range f.ast.Decls {
			switch d := d.(type) {
			case *ast.FuncDecl:
				add(d.Name, d)
				if obj := info.Defs[d.Name]; obj != nil && d.Recv != nil {
					methods[d.Name.Name] = append(methods[d.Name.Name], obj)
				}
			case *ast.GenDecl:
				for _, s := range d.Specs {
					if v, ok := s.(*ast.ValueSpec); ok && d.Tok == token.VAR {
						for _, n := range v.Names {
							add(n, v)
						}
					}
				}
			}
		}
	}
	name := func(o types.Object) string {
		n := o.Name()
		if fn, ok := o.(*types.Func); ok {
			if recv := fn.Type().(*types.Signature).Recv(); recv != nil {
				t := recv.Type()
				if p, ok := t.(*types.Pointer); ok {
					t = p.Elem()
				}
				if named, ok := t.(*types.Named); ok {
					n = named.Obj().Name() + "." + n
				}
			}
		}
		return strings.TrimPrefix(o.Pkg().Path(), module+"/") + "." + n
	}
	from := map[types.Object]types.Object{}
	seen := map[types.Object]bool{}
	var queue []types.Object
	visit := func(o, by types.Object) {
		if _, ok := bodies[o]; ok && !seen[o] {
			seen[o] = true
			from[o] = by
			queue = append(queue, o)
		}
	}
	for _, r := range roots {
		visit(r, nil)
	}
	var out []adminReader
	for len(queue) > 0 {
		o := queue[0]
		queue = queue[1:]
		reads := map[string]bool{}
		text := func(s string) {
			for _, n := range statisticsIn(s, readers) {
				reads[n] = true
			}
		}
		ast.Inspect(bodies[o], func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.BasicLit:
				if n.Kind == token.STRING {
					if s, err := strconv.Unquote(n.Value); err == nil {
						text(s)
					}
				}
			case *ast.Ident:
				switch use := info.Uses[n].(type) {
				case *types.Const:
					if use.Pkg() != nil && use.Val().Kind() == constant.String {
						text(constant.StringVal(use.Val()))
					}
				case *types.Func:
					visit(use.Origin(), o)
					if recv := use.Type().(*types.Signature).Recv(); recv != nil && types.IsInterface(recv.Type()) {
						for _, m := range methods[use.Name()] {
							visit(m, o)
						}
					}
				case *types.Var:
					visit(use.Origin(), o)
				}
			}
			return true
		})
		if len(reads) == 0 {
			continue
		}
		r := adminReader{name: name(o)}
		for k := range reads {
			r.reads = append(r.reads, k)
		}
		sort.Strings(r.reads)
		var path []string
		for at := o; at != nil; at = from[at] {
			path = append(path, name(at))
		}
		r.path = strings.Join(path, " <- ")
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].name < out[j].name })
	return out, len(seen)
}

// adminStatisticsAllowed are the functions the admin server may reach although their SQL names users' statistics: the function, each table
// or column it may name, and why the administrator seeing it is allowed. A function that names something its entry does not list fails, and
// so does an entry or a name that nothing matches.
func adminStatisticsAllowed() map[string]struct {
	reads []string
	why   string
} {
	const (
		instants = "the instants of an Endpoint's first and last answered query (P7 8): a time and no more, as internal/apispec notLogFields says"
		report   = "a report a tenant chose to send to the operator, with the one domain it names (P5 8.7, P7 8.2); no other row of the tenant"
	)
	return map[string]struct {
		reads []string
		why   string
	}{
		"internal/store.Tx.AdminEndpoints":    {[]string{"first_query_at", "last_query_at"}, instants},
		"internal/store.Tx.AdminEndpointHold": {[]string{"first_query_at", "last_query_at"}, instants},
		"internal/store.Tx.AdminTenantUsage": {[]string{"admin_tenant_usage()"},
			"how many of each capped thing an account has, clients among them, with no name (P7 5.1, ctrlz_fn.admin_tenant_usage)"},
		"internal/store.Tx.AdminOpenFeedback":   {[]string{"feedback_items"}, "how many reports of the account wait for an answer (P7 5.1)"},
		"internal/store.GlobalTx.FeedbackInbox": {[]string{"feedback_items"}, report},
		"internal/store.Tx.FeedbackGet":         {[]string{"feedback_items"}, report},
		"internal/store.Tx.FeedbackReply":       {[]string{"feedback_items"}, report},
		"internal/store.Tx.FeedbackSetStatus":   {[]string{"feedback_items"}, report},
		"internal/store.GlobalTx.IngestRows": {[]string{"analytics_ingest_state"},
			"the state of the intake as a whole: a backlog, a time and a disk, with no tenant column (P5 8.9)"},
		"internal/store.GlobalTx.FreeCounters": {[]string{"free_dns_counters"},
			"the totals of the free resolver for one node, bucket, transport and outcome, which names no account, domain or source (P4 8, P5 8.9)"},
	}
}

// adminStatisticsProblems judges the readers against the allowed list.
func adminStatisticsProblems(found []adminReader, allowed map[string]struct {
	reads []string
	why   string
}) []string {
	var out []string
	used := map[string]bool{}
	for _, r := range found {
		e, ok := allowed[r.name]
		may := map[string]bool{}
		if ok {
			for _, n := range e.reads {
				may[n] = true
			}
		}
		for _, n := range r.reads {
			if may[n] {
				used[r.name+" "+n] = true
				continue
			}
			out = append(out, "the admin server reads "+n+" in "+r.name+" (P5 11.2 A9, D19); reached "+r.path)
		}
	}
	for name, e := range allowed {
		if strings.TrimSpace(e.why) == "" {
			out = append(out, "the entry of "+name+" gives no reason")
		}
		for _, n := range e.reads {
			if !used[name+" "+n] {
				out = append(out, "the entry of "+name+" allows "+n+", which nothing matches: remove it")
			}
		}
	}
	sort.Strings(out)
	return out
}

// TestTheAdminServerReadsNoUsersStatistics is P5 11.2 A9 over the code.
func TestTheAdminServerReadsNoUsersStatistics(t *testing.T) {
	fset, files := parseRepo(t)
	problems, closure := adminImportProblems(files)
	for _, p := range problems {
		t.Error(p)
	}
	for _, d := range []string{adminServerDir, "internal/store", "internal/migrate"} {
		if !closure[d] {
			t.Errorf("%s is not in the closure of the admin server: the scan is wrong", d)
		}
	}
	var linked []file
	for _, f := range files {
		if !f.test && closure[filepath.ToSlash(filepath.Dir(f.path))] {
			linked = append(linked, f)
		}
	}
	readers := sqlStatisticsFunctions(liveFunctions(readMigrations(t)))
	if len(readers) == 0 {
		t.Fatal("no SQL function names a statistics table: the scan of the migrations is wrong")
	}
	found, reached := adminStatisticsReaders(fset, linked, readers)
	// The admin server has some hundred routes and reaches the store through most of them.
	if reached < 500 {
		t.Fatalf("only %d functions reached from %s: the walk is wrong", reached, adminServerDir)
	}
	for _, p := range adminStatisticsProblems(found, adminStatisticsAllowed()) {
		t.Error(p)
	}
}

// TestTheAdminStatisticsLintCanFail gives each rule a planted program that breaks it.
func TestTheAdminStatisticsLintCanFail(t *testing.T) {
	load := func(sources map[string]string) (*token.FileSet, []file) {
		fset := token.NewFileSet()
		var files []file
		paths := make([]string, 0, len(sources))
		for p := range sources {
			paths = append(paths, p)
		}
		sort.Strings(paths)
		for _, p := range paths {
			af, err := parser.ParseFile(fset, p, sources[p], parser.ParseComments)
			if err != nil {
				t.Fatalf("%s: %v", p, err)
			}
			files = append(files, file{path: p, ast: af})
		}
		return fset, files
	}
	imp := func(dir string) string { return strconv.Quote(module + "/" + dir) }

	// Rule 1: the reader behind one more package, the driver outside the runner, and a second member of the runner.
	_, files := load(map[string]string{
		"internal/adminapi/a.go": "package adminapi\nimport (\n" + imp("internal/helper") + "\n" + imp("internal/migrate") + "\n)\nfunc f() { helper.F(); migrate.Code(); migrate.Analytics() }\n",
		"internal/helper/h.go":   "package helper\nimport (\n" + imp("internal/analytics") + "\n\"github.com/ClickHouse/clickhouse-go/v2\"\n)\nfunc F() {}\n",
	})
	problems, _ := adminImportProblems(files)
	for _, want := range []string{"imports internal/analytics", "internal/helper/h.go is linked into the admin server and imports the ClickHouse driver", "uses migrate.Analytics"} {
		if !strings.Contains(strings.Join(problems, "\n"), want) {
			t.Errorf("rule 1 did not report %q: %v", want, problems)
		}
	}
	if len(problems) != 3 {
		t.Errorf("rule 1 reported %v", problems)
	}

	// Rule 2: a constant in another file, a call through an interface, a SQL function, and a function nobody reaches.
	readers := sqlStatisticsFunctions(liveFunctions(map[string]string{
		"0001_a.sql": "CREATE FUNCTION ctrlz_fn.peek() RETURNS bigint LANGUAGE sql AS $$ SELECT count(*) FROM ctrlz.clients $$;\n" +
			"CREATE FUNCTION ctrlz_fn.harmless() RETURNS bigint LANGUAGE sql AS $f$ SELECT 1 -- not ctrlz.clients\n$f$;",
		"0002_b.sql": "CREATE FUNCTION ctrlz_fn.once() RETURNS bigint LANGUAGE sql AS $$ SELECT count(*) FROM ctrlz.domain_tests $$;",
		"0003_c.sql": "CREATE OR REPLACE FUNCTION ctrlz_fn.once() RETURNS bigint LANGUAGE sql AS $$ SELECT 1 $$;",
	}))
	if len(readers) != 1 || readers["peek"] != "clients" {
		t.Fatalf("the SQL functions that read statistics are %v", readers)
	}
	fset, files := load(map[string]string{
		"internal/store/q.go": "package store\ntype Tx struct{}\nconst qNames = \"SELECT qname FROM ctrlz.domain_tests\"\n" +
			"func run(string) {}\nfunc (Tx) Tests() { run(qNames) }\nfunc (Tx) Seen() { run(\"SELECT e.last_query_at FROM ctrlz.endpoints e\") }\n" +
			"func (Tx) Usage() { run(\"SELECT ctrlz_fn.peek()\") }\nfunc (Tx) Unblock() { run(\"SELECT qname FROM ctrlz.unblock_requests\") }\nfunc (Tx) Unreached() { run(\"SELECT 1 FROM ctrlz.filter_preview_results\") }\n",
		"internal/adminapi/a.go": "package adminapi\nimport " + imp("internal/store") + "\ntype lister interface{ Seen() }\n" +
			"var table = []func(store.Tx){store.Tx.Usage}\nfunc f(t store.Tx, l lister) { t.Tests(); t.Unblock(); l.Seen(); _ = table }\n",
	})
	found, reached := adminStatisticsReaders(fset, files, readers)
	var got []string
	for _, r := range found {
		got = append(got, r.name+": "+strings.Join(r.reads, ", "))
	}
	want := []string{"internal/store.Tx.Seen: last_query_at", "internal/store.Tx.Tests: domain_tests", "internal/store.Tx.Unblock: unblock_requests",
		"internal/store.Tx.Usage: peek()"}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("rule 2 found %q among %d functions, want %q", got, reached, want)
	}
	allowed := map[string]struct {
		reads []string
		why   string
	}{
		"internal/store.Tx.Seen":  {[]string{"last_query_at"}, "a time"},
		"internal/store.Tx.Tests": {[]string{"clients"}, "another table than it names"},
		"internal/store.Tx.Gone":  {[]string{"clients"}, "a function that is not there"},
	}
	all := strings.Join(adminStatisticsProblems(found, allowed), "\n")
	for _, w := range []string{"reads domain_tests in internal/store.Tx.Tests", "reads peek() in internal/store.Tx.Usage",
		"Tx.Tests allows clients, which nothing matches", "Tx.Gone allows clients, which nothing matches"} {
		if !strings.Contains(all, w) {
			t.Errorf("the judgement did not report %q:\n%s", w, all)
		}
	}
	if strings.Contains(all, "Tx.Seen") {
		t.Errorf("an allowed read was reported:\n%s", all)
	}
}
