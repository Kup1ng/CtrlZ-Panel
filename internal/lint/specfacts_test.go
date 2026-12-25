package lint_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/google/uuid"
	"gopkg.in/yaml.v3"

	"github.com/Kup1ng/CtrlZ-Panel/api"
	"github.com/Kup1ng/CtrlZ-Panel/internal/auth/audit"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store/catalogtest"
)

// The registries that the spec's fact tables copy (rule spec-fact-drift). Each function
// turns one registry into plain data, and the comparisons in speccompare_test.go take
// that data as a parameter, so TestSpecFactsCanFail can hand them a changed copy.

// ---- audit events (13.2) ----------------------------------------------------

// auditFact is one event as reflection sees it.
type auditFact struct {
	Action string
	// Target is the shape of the target, "" for a tenant event or an event with none:
	// ids are written <id>, a domain name <name>.
	Target string
	// Params are the json keys of the params object, sorted.
	Params []string
}

var (
	uuidRE   = regexp.MustCompile(`[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`)
	sampleID = uuid.MustParse("11111111-2222-7333-8444-555555555555")
)

// paramNames reads the json keys a struct marshals to. A field tagged "-" is not in the
// params (the ids that go in the target are tagged so).
func paramNames(t reflect.Type) []string {
	var out []string
	for i := 0; i < t.NumField(); i++ {
		tag := t.Field(i).Tag.Get("json")
		name, _, _ := strings.Cut(tag, ",")
		if name == "-" {
			continue
		}
		if name == "" {
			name = t.Field(i).Name
		}
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

// targetShape fills the fields that go in the target with a sample id or name and reads
// the target back. Nothing else about the event matters to it.
func targetShape(ev audit.AdminEvent) string {
	v := reflect.New(reflect.TypeOf(ev)).Elem()
	for i := 0; i < v.NumField(); i++ {
		if name, _, _ := strings.Cut(v.Type().Field(i).Tag.Get("json"), ","); name != "-" {
			continue
		}
		switch f := v.Field(i); f.Kind() {
		case reflect.Array:
			if f.Type() == reflect.TypeOf(sampleID) {
				f.Set(reflect.ValueOf(sampleID))
			}
		case reflect.String:
			f.SetString("NAME")
		}
	}
	target := v.Interface().(audit.AdminEvent).Target()
	target = strings.ReplaceAll(target, sampleID.String(), "<id>")
	return strings.ReplaceAll(target, "NAME", "<name>")
}

func auditFacts() (tenant, admin []auditFact) {
	for _, e := range audit.TenantEvents() {
		tenant = append(tenant, auditFact{Action: e.Action(), Params: paramNames(reflect.TypeOf(e))})
	}
	for _, e := range audit.AdminEvents() {
		admin = append(admin, auditFact{Action: e.Action(), Target: targetShape(e), Params: paramNames(reflect.TypeOf(e))})
	}
	return tenant, admin
}

// ---- grants (16.2) ----------------------------------------------------------

// grantFacts is grants.yaml: table to role to privilege notation.
func grantFacts(t *testing.T) map[string]map[string]string {
	t.Helper()
	fx, err := catalogtest.Load()
	if err != nil {
		t.Fatal(err)
	}
	return fx.Grants.Tables
}

// ---- routes (14.2, 15.2) ----------------------------------------------------

// routeFact is one operation of an OpenAPI document as the spec table shows it.
type routeFact struct {
	Key  string // "POST /auth/login", the path relative to the server URL
	Auth string
	Rate string
	// Body is the schema name of the request body ("" for none) and BodyFields its
	// properties with whether each is required. Query lists the query parameters.
	Body       string
	BodyFields map[string]bool
	Query      []string
	// Status is the lowest 2xx; Result is the schema name of its body, or ResultKeys the
	// properties of an inline one.
	Status     string
	Result     string
	ResultKeys []string
	Errors     []string
	// Refs are the names of the shared responses the operation points at (RateLimited, SessionExpired),
	// which document a code without the Errors sentence.
	Refs []string
	// Tag is the first tag of the operation. It no longer says which spec owns the route: P3 retagged the P2 operations by
	// public group (P3 6.5), so the owner is the table that lists the route (see tenantRoutes).
	Tag string
	// Token is x-ctrlz-token: what an API token may do with the operation (none, read or write).
	Token string
	// Audit is x-ctrlz-audit, the event of the audit row a P7 admin mutation writes (p7-admin-ops 13.2 X1); empty when none is declared.
	Audit string
	// ID is the operationId.
	ID string
}

type oaDoc map[string]any

func loadOpenAPI(t *testing.T, b []byte) oaDoc {
	t.Helper()
	// Decoded into a plain map: a named map type would be inherited by every nested
	// mapping and asMap would not recognise them.
	var d map[string]any
	if err := yaml.Unmarshal(b, &d); err != nil {
		t.Fatal(err)
	}
	return oaDoc(d)
}

func asMap(v any) map[string]any {
	m, _ := v.(map[string]any)
	return m
}

// resolve follows a $ref chain and returns the final node with the name of the last
// reference followed ("" if none).
func (d oaDoc) resolve(n map[string]any) (map[string]any, string) {
	name := ""
	for i := 0; i < 8; i++ {
		ref, _ := n["$ref"].(string)
		if ref == "" {
			return n, name
		}
		cur := any(map[string]any(d))
		for _, part := range strings.Split(strings.TrimPrefix(ref, "#/"), "/") {
			cur = asMap(cur)[part]
		}
		next := asMap(cur)
		if next == nil {
			return n, name
		}
		name = ref[strings.LastIndex(ref, "/")+1:]
		n = next
	}
	return n, name
}

// jsonSchema is the application/json schema of a body or response node, resolved.
func (d oaDoc) jsonSchema(n map[string]any) (schema map[string]any, name string) {
	n, _ = d.resolve(n)
	content := asMap(n["content"])
	media := asMap(content["application/json"])
	if media == nil {
		for _, v := range content {
			media = asMap(v)
			break
		}
	}
	if media == nil {
		return nil, ""
	}
	return d.resolve(asMap(media["schema"]))
}

func keysOf(m map[string]any) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// errorCodes reads the codes after "Errors:" in a description: backticked words at
// parenthesis depth 0, up to the first full stop outside backticks and parentheses.
// The descriptions are where the OpenAPI documents list an operation's codes (the
// default response is the one shared Problem).
func errorCodes(desc string) []string {
	i := strings.LastIndex(desc, "Errors:")
	if i < 0 {
		return nil
	}
	rest := desc[i+len("Errors:"):]
	var out []string
	depth := 0
	for j := 0; j < len(rest); j++ {
		switch c := rest[j]; {
		case c == '(':
			depth++
		case c == ')':
			depth--
		case c == '`':
			k := strings.IndexByte(rest[j+1:], '`')
			if k < 0 {
				return out
			}
			if depth == 0 {
				out = append(out, rest[j+1:j+1+k])
			}
			j += k + 1
		case c == '.' && depth == 0:
			sort.Strings(out)
			return out
		}
	}
	sort.Strings(out)
	return out
}

func routeFacts(t *testing.T, doc []byte) map[string]routeFact {
	t.Helper()
	d := loadOpenAPI(t, doc)
	out := map[string]routeFact{}
	for path, item := range asMap(d["paths"]) {
		pi := asMap(item)
		for method, opAny := range pi {
			switch method {
			case "get", "put", "post", "delete", "patch":
			default:
				continue
			}
			op := asMap(opAny)
			if tags, _ := op["tags"].([]any); len(tags) > 0 && tags[0] == "health" {
				continue
			}
			f := routeFact{Key: strings.ToUpper(method) + " " + path}
			if tags, _ := op["tags"].([]any); len(tags) > 0 {
				f.Tag, _ = tags[0].(string)
			}
			f.Auth, _ = op["x-ctrlz-auth"].(string)
			f.Rate, _ = op["x-ctrlz-rate"].(string)
			f.Token, _ = op["x-ctrlz-token"].(string)
			f.Audit, _ = op["x-ctrlz-audit"].(string)
			f.ID, _ = op["operationId"].(string)
			if rb := asMap(op["requestBody"]); rb != nil {
				if sc, name := d.jsonSchema(rb); sc != nil {
					f.Body = name
					f.BodyFields = map[string]bool{}
					req := map[string]bool{}
					for _, r := range anyList(sc["required"]) {
						req[r.(string)] = true
					}
					for _, k := range keysOf(asMap(sc["properties"])) {
						f.BodyFields[k] = req[k]
					}
				}
			}
			var params []any
			params = append(params, anyList(pi["parameters"])...)
			params = append(params, anyList(op["parameters"])...)
			for _, p := range params {
				pn, _ := d.resolve(asMap(p))
				if pn["in"] == "query" {
					f.Query = append(f.Query, pn["name"].(string))
				}
			}
			sort.Strings(f.Query)
			var codes []string
			for code := range asMap(op["responses"]) {
				if strings.HasPrefix(code, "2") {
					codes = append(codes, code)
				}
			}
			sort.Strings(codes)
			if len(codes) > 0 {
				f.Status = codes[0]
				if sc, name := d.jsonSchema(asMap(asMap(op["responses"])[codes[0]])); sc != nil {
					f.Result = name
					f.ResultKeys = keysOf(asMap(sc["properties"]))
				}
			}
			desc, _ := op["description"].(string)
			f.Errors = errorCodes(desc)
			for _, rv := range asMap(op["responses"]) {
				if ref, _ := asMap(rv)["$ref"].(string); strings.HasPrefix(ref, "#/components/responses/") {
					f.Refs = append(f.Refs, strings.TrimPrefix(ref, "#/components/responses/"))
				}
			}
			sort.Strings(f.Refs)
			out[f.Key] = f
		}
	}
	return out
}

// The tenant document is split between three tables by the table that lists a route, and not by a tag: the P2 spec lists
// the profile routes (routes-profiles), the P3 spec the Endpoint routes (routes-endpoints), AUTH 14.2 the rest. A route
// that no table lists falls to the AUTH table, which then reports it as one the table does not have, so a new route
// cannot go unlisted by being left out of both newer tables.
func tableRouteKeys(t *testing.T, spec, table string) map[string]bool {
	t.Helper()
	tb, problems := markedTables(readSpecFile(t, spec))
	if len(problems) > 0 {
		t.Fatal(strings.Join(problems, "\n"))
	}
	rt, ok := tb[table]
	if !ok {
		t.Fatalf("%s has no table marked <!-- spec-fact: %s -->", spec, table)
	}
	out := map[string]bool{}
	for _, r := range rt.rows {
		for _, k := range routeRowKeys(r[0]) {
			out[k] = true
		}
	}
	return out
}

var routeRowRE = regexp.MustCompile("^([A-Z]+(?:, [A-Z]+)*) `([^`]+)`$")

// routeRowKeys is the keys of one first cell: METHOD `path`, or METHOD, METHOD `path` for a row that holds two operations.
func routeRowKeys(cell string) []string {
	m := routeRowRE.FindStringSubmatch(cell)
	if m == nil {
		return nil
	}
	var out []string
	for _, method := range strings.Split(m[1], ", ") {
		out = append(out, method+" "+m[2])
	}
	return out
}

func tenantRouteSplit(t *testing.T) (tenant, profiles, endpoints map[string]routeFact) {
	t.Helper()
	tenant, profiles, endpoints, _ = tenantRouteSplit4(t)
	return tenant, profiles, endpoints
}

// tenantRouteSplit4 is the split with the fourth table, routes-block-page of the P4b spec (docs/specs/p4b-proxy.md 13.2), which
// lists the block page, logo, certificate and unblock request routes.
func tenantRouteSplit4(t *testing.T) (tenant, profiles, endpoints, blockPage map[string]routeFact) {
	t.Helper()
	p2 := tableRouteKeys(t, "p2-profiles.md", "routes-profiles")
	p3 := tableRouteKeys(t, "p3-endpoints.md", "routes-endpoints")
	p4b := tableRouteKeys(t, "p4b-proxy.md", "routes-block-page")
	p6 := tableRouteKeys(t, "p6-catalog.md", "routes-tenant-p6-catalog")
	p7 := tableRouteKeys(t, "p7-admin-ops.md", "routes-tenant-p7")
	tenant, profiles, endpoints, blockPage = map[string]routeFact{}, map[string]routeFact{}, map[string]routeFact{}, map[string]routeFact{}
	for k, f := range routeFacts(t, api.Tenant()) {
		if p6[k] {
			// The catalogue's own table lists it (catalogDataRoutes), so the plain tenant table does not.
			continue
		}
		n := 0
		// A route of P7 is compared against the P7 table (p7TenantRoutes) and is in none of the other four.
		if p7[k] {
			continue
		}
		for _, in := range []bool{p2[k], p3[k], p4b[k]} {
			if in {
				n++
			}
		}
		switch {
		case n > 1:
			t.Errorf("%s is listed by more than one of the P2, P3 and P4b tables", k)
		case p2[k]:
			profiles[k] = f
		case p3[k]:
			endpoints[k] = f
		case p4b[k]:
			blockPage[k] = f
		default:
			tenant[k] = f
		}
	}
	return tenant, profiles, endpoints, blockPage
}

// catalogDataRoutes are the operations of the table routes-tenant-p6-catalog of the catalogue spec (docs/specs/p6-catalog.md 15.2).
func catalogDataRoutes(t *testing.T) map[string]routeFact {
	t.Helper()
	keys := tableRouteKeys(t, "p6-catalog.md", "routes-tenant-p6-catalog")
	out := map[string]routeFact{}
	for k, f := range routeFacts(t, api.Tenant()) {
		if keys[k] {
			out[k] = f
		}
	}
	return out
}

// blockPageRoutes are the operations of the P4b table routes-block-page.
func blockPageRoutes(t *testing.T) map[string]routeFact { _, _, _, r := tenantRouteSplit4(t); return r }

// tenantRoutes are the routes of AUTH 14.2: the document without the operations of the P2 and P3 tables.
func tenantRoutes(t *testing.T) map[string]routeFact { r, _, _ := tenantRouteSplit(t); return r }

// profileRoutes are the operations of the P2 table routes-profiles.
func profileRoutes(t *testing.T) map[string]routeFact { _, r, _ := tenantRouteSplit(t); return r }

// endpointRoutes are the operations of the P3 table routes-endpoints.
func endpointRoutes(t *testing.T) map[string]routeFact { _, _, r := tenantRouteSplit(t); return r }

// p4AdminTags are the tags of the P4 admin routes. They are the operations of the table routes-admin-p4 of the P4
// spec (docs/specs/p4-nodes.md 9.2), not of AUTH 15.2 and 10.5, which list the routes of P1.
var p4AdminTags = map[string]bool{"nodes": true}

// p7Tables are the marked tables of the P7 spec (docs/specs/p7-admin-ops.md 4).
func p7Tables(t *testing.T) map[string]specTable {
	t.Helper()
	tb, problems := markedTables(readSpecFile(t, "p7-admin-ops.md"))
	if len(problems) > 0 {
		t.Fatal(strings.Join(problems, "\n"))
	}
	for _, n := range []string{"routes-admin-p7", "routes-admin-p7-gains", "routes-tenant-p7"} {
		if _, ok := tb[n]; !ok {
			t.Fatalf("the P7 spec has no table marked <!-- spec-fact: %s -->", n)
		}
	}
	return tb
}

// p7TenantRoutes are the operations of the table routes-tenant-p7: the two tenant routes P7 adds (GET /account/plan, GET /feedback).
func p7TenantRoutes(t *testing.T) map[string]routeFact {
	t.Helper()
	keys := tableRouteKeys(t, "p7-admin-ops.md", "routes-tenant-p7")
	out := map[string]routeFact{}
	for k, f := range routeFacts(t, api.Tenant()) {
		if keys[k] {
			out[k] = f
		}
	}
	return out
}

// p7AdminRoutes are the operations of the table routes-admin-p7: every admin route P7 adds.
func p7AdminRoutes(t *testing.T) map[string]routeFact {
	t.Helper()
	keys := tableRouteKeys(t, "p7-admin-ops.md", "routes-admin-p7")
	out := map[string]routeFact{}
	for k, f := range routeFacts(t, api.Admin()) {
		if keys[k] {
			out[k] = f
		}
	}
	return out
}

// adminRoutes are the routes AUTH 15.2 and 10.5 list: the admin document without the P4 routes (their own table) and without the P7
// routes (theirs). Four routes of P1 are changed by P7 and stay in the AUTH table as P1 wrote them: the table routes-admin-p7-gains
// names what each gained (a query parameter, a request field, an error code), and this function takes exactly that out of the document's
// fact before the comparison. A gain that the document does not have fails here, so the table cannot list a change that was not made.
func adminRoutes(t *testing.T) map[string]routeFact {
	t.Helper()
	p7 := p7Tables(t)
	own := map[string]bool{}
	for _, r := range p7["routes-admin-p7"].rows {
		for _, k := range routeRowKeys(r[0]) {
			own[k] = true
		}
	}
	gains := p7["routes-admin-p7-gains"]
	gained := map[string]int{}
	for i, r := range gains.rows {
		m := routeCellRE.FindStringSubmatch(r[0])
		if m == nil {
			t.Errorf("%s: %q is not METHOD `path`", specAt(gains.name, gains.lines[i]), r[0])
			continue
		}
		gained[m[1]+" "+m[2]] = i
	}
	out := map[string]routeFact{}
	for k, f := range routeFacts(t, api.Admin()) {
		if p4AdminTags[f.Tag] || own[k] {
			continue
		}
		if i, ok := gained[k]; ok {
			row := gains.rows[i]
			at := specAt(gains.name, gains.lines[i])
			for _, name := range ticks(row[gains.column("New request")]) {
				switch {
				case slices.Contains(f.Query, name):
					f.Query = slices.DeleteFunc(slices.Clone(f.Query), func(q string) bool { return q == name })
				default:
					if _, in := f.BodyFields[name]; !in {
						t.Errorf("%s: %s gained %q and the document has no such parameter or field", at, k, name)
						continue
					}
					body := map[string]bool{}
					for n, req := range f.BodyFields {
						if n != name {
							body[n] = req
						}
					}
					f.BodyFields = body
				}
			}
			for _, code := range ticks(row[gains.column("New errors")]) {
				if !slices.Contains(f.Errors, code) {
					t.Errorf("%s: %s gained the error %q and the document does not name it", at, k, code)
				}
				f.Errors = slices.DeleteFunc(slices.Clone(f.Errors), func(e string) bool { return e == code })
			}
			if a := unticked(row[gains.column("Audit")]); a != f.Audit {
				t.Errorf("%s: %s has audit %q in the spec and %q in the document", at, k, a, f.Audit)
			}
			delete(gained, k)
		}
		out[k] = f
	}
	for k := range gained {
		t.Errorf("the P7 gains table lists %s, which the admin document does not have", k)
	}
	return out
}

// ---- tests (18.7) -----------------------------------------------------------

// testIndex lists the Test functions of every _test.go file of the repository, by
// directory (slash-separated, relative to the root). It reads the source and not
// `go test -list`: the set is the same, a listing needs every test binary built, and
// the source also holds the files a build tag keeps out of the default list (the
// nightly timing tests), which the map names.
type testIndex struct {
	byDir map[string]map[string]bool
	all   map[string]bool
	files map[string]bool // every file and directory below the root that exists
	dirs  map[string]bool
}

func buildTestIndex(t *testing.T) testIndex {
	t.Helper()
	root := repoRoot(t)
	ix := testIndex{byDir: map[string]map[string]bool{}, all: map[string]bool{}, files: map[string]bool{}, dirs: map[string]bool{}}
	fset := token.NewFileSet()
	err := filepath.WalkDir(root, func(path string, de fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, path)
		rel = filepath.ToSlash(rel)
		if de.IsDir() {
			switch de.Name() {
			case "node_modules", ".git", ".codegraph", ".next":
				return filepath.SkipDir
			}
		}
		ix.files[rel] = true
		if de.IsDir() {
			ix.dirs[rel] = true
		}
		if de.IsDir() || !strings.HasSuffix(path, "_test.go") {
			return nil
		}
		src, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		f, err := parser.ParseFile(fset, path, src, 0)
		if err != nil {
			return err
		}
		dir := filepath.ToSlash(filepath.Dir(rel))
		for _, d := range f.Decls {
			fd, ok := d.(*ast.FuncDecl)
			if !ok || fd.Recv != nil || !strings.HasPrefix(fd.Name.Name, "Test") || fd.Name.Name == "TestMain" {
				continue
			}
			if ix.byDir[dir] == nil {
				ix.byDir[dir] = map[string]bool{}
			}
			ix.byDir[dir][fd.Name.Name] = true
			ix.all[fd.Name.Name] = true
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return ix
}

func anyList(v any) []any {
	l, _ := v.([]any)
	return l
}

// functionFacts is the security_definer list of functions.yaml.
func functionFacts(t *testing.T) []functionFact {
	t.Helper()
	fx, err := catalogtest.Load()
	if err != nil {
		t.Fatal(err)
	}
	var out []functionFact
	for _, f := range fx.Functions.SecurityDefiner {
		out = append(out, functionFact{Name: f.Name, Args: f.Args, Returns: f.Returns, Execute: f.Execute})
	}
	return out
}

// allAdminRoutes is every operation of the admin document, the P7 and nodes routes too, which adminRoutes leaves to their own tables. The
// Audit column of AUTH 10.5 is read against it.
func allAdminRoutes(t *testing.T) map[string]routeFact { return routeFacts(t, api.Admin()) }
