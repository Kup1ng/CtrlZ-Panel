package lint_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/keyring"
)

// T-457 (spec p7-admin-ops 11.5, 11.6). The error table of /docs/api (ROUTE_ERRORS of packages/ui/src/docs/errorCatalog.ts), the (status, code) pairs of
// the token section (tokenScopes.test.tsx) and the preamble of the public document (the `description` constant of internal/publicapi) are three
// copies of one fact: which HTTP status a code comes with. The web tests hold them to each other, to the api client's code list and to the YAML, which
// are all copies of the same prose. None of them reads the Go code that answers, so a status that the table gets wrong, or a code that the server
// stopped raising, stays green there. This test reads the table as text and holds every pair to what the Go code raises.
//
// What "raises" means: a call of httpx.New (or New inside package httpx), or an httpx.Error literal, in the non-test code under internal/ and cmd/ whose
// status and code are literals or names of constants that can be resolved from the source. internal/adminapi is left out: the public document holds
// operations of the tenant service only, and an admin route that still answers a code with the old status would hide that the tenant route changed it.
// A call of New whose status or code is a variable, and an httpx.Error literal that sets something but not both Status and Code by key, cannot be read.
// Each fails by its place rather than dropping out of the set: the fix is to write the pair out or to extend this reader, not to drop a row.
//
// An exported function of package httpx that nothing calls or names is not read, so a constructor whose last caller was removed stops counting.
//
// Not seen, because the files are parsed and not type-checked: a Status or Code assigned after the value was made (`c := *e; c.Status = 422`), a
// literal whose type is elided inside a slice or map, and a producer that is called but never reached at run time.

// httpStatusNames are the net/http names a producer may use. A name that is not in the list fails loudly, so a new one is added here on purpose
// instead of dropping its producer from the set.
var httpStatusNames = map[string]int{
	"StatusBadRequest": 400, "StatusUnauthorized": 401, "StatusPaymentRequired": 402, "StatusForbidden": 403, "StatusNotFound": 404,
	"StatusMethodNotAllowed": 405, "StatusNotAcceptable": 406, "StatusRequestTimeout": 408, "StatusConflict": 409, "StatusGone": 410,
	"StatusLengthRequired": 411, "StatusPreconditionFailed": 412, "StatusRequestEntityTooLarge": 413, "StatusRequestURITooLong": 414,
	"StatusUnsupportedMediaType": 415, "StatusUnprocessableEntity": 422, "StatusLocked": 423, "StatusPreconditionRequired": 428,
	"StatusTooManyRequests": 429, "StatusRequestHeaderFieldsTooLarge": 431, "StatusInternalServerError": 500, "StatusNotImplemented": 501,
	"StatusBadGateway": 502, "StatusServiceUnavailable": 503, "StatusGatewayTimeout": 504,
}

// producedPairs maps a code to the statuses the Go code answers it with, each with one place that raises it, for the message.
type producedPairs map[string]map[int]string

func (p producedPairs) add(code string, status int, where string) {
	if p[code] == nil {
		p[code] = map[int]string{}
	}
	if _, ok := p[code][status]; !ok {
		p[code][status] = where
	}
}

func (p producedPairs) statuses(code string) []int {
	var out []int
	for s := range p[code] {
		out = append(out, s)
	}
	sort.Ints(out)
	return out
}

// errorConsts reads the constants of one directory's files, so that a status or a code written as a name can be resolved. Variables are left out,
// unlike in packageConsts (counterwrite_test.go): a variable can be assigned again, and its first value would then be a guess.
func errorConsts(files []*ast.File) map[string]ast.Expr {
	consts := map[string]ast.Expr{}
	for _, f := range files {
		for _, d := range f.Decls {
			gd, ok := d.(*ast.GenDecl)
			if !ok || gd.Tok != token.CONST {
				continue
			}
			for _, spec := range gd.Specs {
				vs := spec.(*ast.ValueSpec)
				for i, name := range vs.Names {
					if i < len(vs.Values) {
						consts[name.Name] = vs.Values[i]
					}
				}
			}
		}
	}
	return consts
}

// resolve gives the value of an expression that is a literal, a net/http status name, a constant of the package, or `httpx.<Const>` /
// `<Const>` of the httpx package. ok is false for anything that is a variable or a computation.
func resolve(t *testing.T, e ast.Expr, local, httpxConsts map[string]ast.Expr, depth int) (value string, isInt bool, ok bool) {
	t.Helper()
	if depth > 6 {
		return "", false, false
	}
	switch x := e.(type) {
	case *ast.BasicLit:
		if x.Kind == token.STRING {
			s, err := strconv.Unquote(x.Value)
			if err != nil {
				return "", false, false
			}
			return s, false, true
		}
		if x.Kind == token.INT {
			return x.Value, true, true
		}
	case *ast.SelectorExpr:
		pkg, isIdent := x.X.(*ast.Ident)
		if !isIdent {
			return "", false, false
		}
		switch pkg.Name {
		case "http":
			if !strings.HasPrefix(x.Sel.Name, "Status") || x.Sel.Name == "StatusText" {
				return "", false, false
			}
			n, known := httpStatusNames[x.Sel.Name]
			if !known {
				t.Fatalf("http.%s is raised as a status but is not in httpStatusNames of errorcatalog_producers_test.go: add it", x.Sel.Name)
			}
			return strconv.Itoa(n), true, true
		case "httpx":
			if c, found := httpxConsts[x.Sel.Name]; found {
				return resolve(t, c, httpxConsts, httpxConsts, depth+1)
			}
		}
	case *ast.Ident:
		if c, found := local[x.Name]; found {
			return resolve(t, c, local, httpxConsts, depth+1)
		}
	case *ast.ParenExpr:
		return resolve(t, x.X, local, httpxConsts, depth+1)
	}
	return "", false, false
}

// namedInCode is every name of package httpx that the files read use: `httpx.<Name>` anywhere, and a bare name inside the package itself. The name in a
// function's own declaration is not a use, and neither is the name after the dot of a selector, a field's name or a key of a literal: a package's own
// function is never reached that way inside it, and `http.NotFound` in httpx would keep the constructor NotFound alive after its last caller went.
func namedInCode(byDir map[string][]*ast.File, httpxDir string) map[string]bool {
	used := map[string]bool{}
	for dir, files := range byDir {
		declared := map[*ast.Ident]bool{}
		for _, f := range files {
			ast.Inspect(f, func(n ast.Node) bool {
				switch x := n.(type) {
				case *ast.FuncDecl:
					declared[x.Name] = true
				case *ast.SelectorExpr:
					if id, ok := x.X.(*ast.Ident); ok && id.Name == "httpx" {
						used[x.Sel.Name] = true
					}
					// Inspect reaches Sel after this node, so the mark is in place before the *ast.Ident case sees it.
					declared[x.Sel] = true
				case *ast.Field:
					for _, name := range x.Names {
						declared[name] = true
					}
				case *ast.KeyValueExpr:
					// A function cannot be a map key or an array index, so an identifier here is never a use of one.
					if key, ok := x.Key.(*ast.Ident); ok {
						declared[key] = true
					}
				case *ast.Ident:
					if dir == httpxDir && !declared[x] {
						used[x.Name] = true
					}
				}
				return true
			})
		}
	}
	return used
}

// goErrorPairs reads every (status, code) the non-test Go code of the tenant side raises as an httpx.Error, and the places of the producers it could
// not read.
func goErrorPairs(t *testing.T, root string) (producedPairs, []string) {
	t.Helper()
	pairs := producedPairs{}
	var unread []string
	fset := token.NewFileSet()
	byDir := map[string][]*ast.File{}
	adminDir := filepath.Join(root, "internal", "adminapi")
	for _, top := range []string{"internal", "cmd"} {
		err := filepath.WalkDir(filepath.Join(root, top), func(path string, d os.DirEntry, err error) error {
			if err == nil && d.IsDir() && path == adminDir {
				return filepath.SkipDir
			}
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return err
			}
			f, perr := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
			if perr != nil {
				return perr
			}
			byDir[filepath.Dir(path)] = append(byDir[filepath.Dir(path)], f)
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	httpxDir := filepath.Join(root, "internal", "httpx")
	httpxConsts := errorConsts(byDir[httpxDir])
	used := namedInCode(byDir, httpxDir)
	for dir, files := range byDir {
		local := errorConsts(files)
		inHTTPX := dir == httpxDir
		place := func(pos token.Pos) string {
			p := fset.Position(pos)
			return filepath.ToSlash(p.Filename) + ":" + strconv.Itoa(p.Line)
		}
		take := func(statusExpr, codeExpr ast.Expr, pos token.Pos) {
			where := place(pos)
			status, statusInt, ok1 := resolve(t, statusExpr, local, httpxConsts, 0)
			code, codeInt, ok2 := resolve(t, codeExpr, local, httpxConsts, 0)
			n, err := strconv.Atoi(status)
			if !ok1 || !ok2 || !statusInt || codeInt || err != nil {
				unread = append(unread, where)
				return
			}
			pairs.add(code, n, where)
		}
		visit := func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.FuncDecl:
				if !inHTTPX || x.Recv != nil {
					return true
				}
				// The body of New is the one literal that takes its pair from arguments; its callers are what is read.
				return x.Name.Name != "New" && (!x.Name.IsExported() || used[x.Name.Name])
			case *ast.CallExpr:
				if len(x.Args) == 2 && isHTTPXNew(x.Fun, inHTTPX) {
					take(x.Args[0], x.Args[1], x.Pos())
				}
			case *ast.CompositeLit:
				if !isHTTPXError(x.Type, inHTTPX) {
					return true
				}
				var status, code ast.Expr
				for _, el := range x.Elts {
					kv, ok := el.(*ast.KeyValueExpr)
					if !ok {
						continue
					}
					if k, ok := kv.Key.(*ast.Ident); ok {
						switch k.Name {
						case "Status":
							status = kv.Value
						case "Code":
							code = kv.Value
						}
					}
				}
				switch {
				case status != nil && code != nil:
					take(status, code, x.Pos())
				case len(x.Elts) > 0:
					// Unkeyed, or half of the pair: dropping it would leave the table held to less than the server answers.
					unread = append(unread, place(x.Pos()))
				}
			}
			return true
		}
		for _, f := range files {
			ast.Inspect(f, visit)
		}
	}
	sort.Strings(unread)
	return pairs, unread
}

func isHTTPXNew(fun ast.Expr, inHTTPX bool) bool {
	switch f := fun.(type) {
	case *ast.SelectorExpr:
		id, ok := f.X.(*ast.Ident)
		return ok && id.Name == "httpx" && f.Sel.Name == "New"
	case *ast.Ident:
		return inHTTPX && f.Name == "New"
	}
	return false
}

func isHTTPXError(typ ast.Expr, inHTTPX bool) bool {
	switch f := typ.(type) {
	case *ast.SelectorExpr:
		id, ok := f.X.(*ast.Ident)
		return ok && id.Name == "httpx" && f.Sel.Name == "Error"
	case *ast.Ident:
		return inHTTPX && f.Name == "Error"
	}
	return false
}

var (
	catalogRow = regexp.MustCompile(`\{status:\s*(\d{3}),\s*code:\s*"([a-z][a-z0-9_]*)"\}`)
	// In backticks, as the preamble writes a pair: without them "365 days" reads as status 365.
	statusAndCode = regexp.MustCompile("`([1-5]\\d\\d) ([a-z][a-z0-9_]*)`")
	quotedPair    = regexp.MustCompile(`"([1-5]\d\d) ([a-z][a-z0-9_]*)"`)
)

type docPair struct {
	status int
	code   string
	from   string
}

// catalogPairs reads the rows of ROUTE_ERRORS, and nothing else of the file.
func catalogPairs(t *testing.T, root string) []docPair {
	t.Helper()
	path := filepath.Join(root, "packages", "ui", "src", "docs", "errorCatalog.ts")
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	_, block, found := strings.Cut(string(b), "export const ROUTE_ERRORS")
	block, _, closed := strings.Cut(block, "];")
	if !found || !closed {
		t.Fatal("errorCatalog.ts: the ROUTE_ERRORS list was not found")
	}
	// A row written in another shape must not leave the check without a word.
	if rest := catalogRow.ReplaceAllString(block, ""); strings.Contains(rest, "code:") {
		t.Fatalf("errorCatalog.ts: ROUTE_ERRORS holds a row that the pattern does not read:\n%s", rest)
	}
	var out []docPair
	for _, m := range catalogRow.FindAllStringSubmatch(block, -1) {
		n, _ := strconv.Atoi(m[1])
		out = append(out, docPair{n, m[2], "ROUTE_ERRORS of errorCatalog.ts"})
	}
	return out
}

// holdToGo returns one message for each way the document's pairs and the Go code differ, naming the claim and what the code does. A code is held in
// both directions: every status the document gives it is one the code raises, and every status the code raises it with is one the document gives.
func holdToGo(pairs []docPair, produced producedPairs) []string {
	claimed := map[string]map[int]bool{}
	for _, p := range pairs {
		if claimed[p.code] == nil {
			claimed[p.code] = map[int]bool{}
		}
		claimed[p.code][p.status] = true
	}
	var wrong []string
	for _, p := range pairs {
		claim := p.from + " says " + strconv.Itoa(p.status) + " " + p.code
		have := produced[p.code]
		if len(have) == 0 {
			wrong = append(wrong, claim+", but no Go code raises the code "+p.code+" (no httpx.New or httpx.Error with both written out)")
			continue
		}
		var others []string
		for _, s := range produced.statuses(p.code) {
			if have[p.status] == "" || !claimed[p.code][s] {
				others = append(others, strconv.Itoa(s)+" at "+have[s])
			}
		}
		if len(others) > 0 {
			wrong = append(wrong, claim+", but the Go code answers "+p.code+" with "+strings.Join(others, ", "))
		}
	}
	sort.Strings(wrong)
	return slices.Compact(wrong)
}

// Mutation caught: a row of the error table whose status the server does not use (a 409 that is 422 in the code), a code that the server never
// raises (a renamed or deleted constructor, or one that lost its last caller), a table that stops being read or loses rows (fewer than
// catalogRowFloor), a tenant producer that hides its pair in a variable, and a reader that finds no producer.
func TestErrorCatalogMatchesTheGoErrors(t *testing.T) {
	// The rows ROUTE_ERRORS has. A floor and not an exact count: a new row is held to the code like the others, and a removed one has to be removed
	// here on purpose.
	const catalogRowFloor = 28
	root := repoRoot(t)
	produced, unread := goErrorPairs(t, root)
	if len(unread) > 0 {
		t.Errorf("these producers of an API error cannot be read, so the table is not held to them:\n%s", strings.Join(unread, "\n"))
	}
	// A guard against a reader that finds nothing: these pairs are raised through the ways the reader follows (a literal status, a name of net/http,
	// a constant of httpx, and the package constant of the lock status).
	for _, must := range []docPair{{409, "conflict", ""}, {422, "validation_failed", ""}, {423, "profile_locked", ""}, {401, "token_invalid", ""}, {429, "rate_limited", ""}} {
		if produced[must.code][must.status] == "" {
			t.Fatalf("the reader of the Go code did not find %d %s: it no longer follows how the code raises it", must.status, must.code)
		}
	}
	rows := catalogPairs(t, root)
	if len(rows) < catalogRowFloor {
		t.Fatalf("errorCatalog.ts: %d rows read, the table has had %d: a row was removed, or the pattern no longer reads ROUTE_ERRORS", len(rows), catalogRowFloor)
	}
	if wrong := holdToGo(rows, produced); len(wrong) > 0 {
		t.Errorf("the error table of /docs/api is not what the Go code answers:\n%s", strings.Join(wrong, "\n"))
	}
}

// Mutation caught: a token-section pair (`pairs: ["403 token_read_only"]`, IN_PREAMBLE) that is a row of the table and so passes the web test, while the
// server answers the code with another status, or no more raises it.
func TestTokenSectionPairsMatchTheGoErrors(t *testing.T) {
	root := repoRoot(t)
	b, err := os.ReadFile(filepath.Join(root, "packages", "ui", "src", "docs", "tokenScopes.test.tsx"))
	if err != nil {
		t.Fatal(err)
	}
	var pairs []docPair
	for _, m := range quotedPair.FindAllStringSubmatch(string(b), -1) {
		n, _ := strconv.Atoi(m[1])
		pairs = append(pairs, docPair{n, m[2], "tokenScopes.test.tsx"})
	}
	if len(pairs) < 6 {
		t.Fatalf("tokenScopes.test.tsx: %d pairs read, the section has at least six: the pattern no longer reads it", len(pairs))
	}
	produced, _ := goErrorPairs(t, root)
	if wrong := holdToGo(pairs, produced); len(wrong) > 0 {
		t.Errorf("the token section of /docs/api is not what the Go code answers:\n%s", strings.Join(wrong, "\n"))
	}
}

// publicDescription is the value of the `description` constant of internal/publicapi: a concatenation of string literals.
func publicDescription(t *testing.T, root string) string {
	t.Helper()
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, filepath.Join(root, "internal", "publicapi", "publicapi.go"), nil, parser.SkipObjectResolution)
	if err != nil {
		t.Fatal(err)
	}
	var join func(e ast.Expr) (string, bool)
	join = func(e ast.Expr) (string, bool) {
		switch x := e.(type) {
		case *ast.BasicLit:
			s, err := strconv.Unquote(x.Value)
			return s, err == nil && x.Kind == token.STRING
		case *ast.BinaryExpr:
			l, ok1 := join(x.X)
			r, ok2 := join(x.Y)
			return l + r, ok1 && ok2 && x.Op == token.ADD
		}
		return "", false
	}
	for _, d := range f.Decls {
		gd, ok := d.(*ast.GenDecl)
		if !ok || gd.Tok != token.CONST {
			continue
		}
		for _, spec := range gd.Specs {
			vs := spec.(*ast.ValueSpec)
			for i, name := range vs.Names {
				if name.Name == "description" && i < len(vs.Values) {
					if s, ok := join(vs.Values[i]); ok {
						return s
					}
				}
			}
		}
	}
	t.Fatal("publicapi.go: the description constant was not found, or is not a concatenation of literals")
	return ""
}

// Mutation caught: the preamble of the public document names a status or code the server does not answer (`401 token_invalid` written 403, a code
// that was renamed), and a life in days that is not keyring.LifeAPIToken (the preamble says 365 days while the key's life is changed).
func TestPublicDocumentPreambleMatchesTheGoErrors(t *testing.T) {
	root := repoRoot(t)
	text := publicDescription(t, root)
	var pairs []docPair
	for _, m := range statusAndCode.FindAllStringSubmatch(text, -1) {
		n, _ := strconv.Atoi(m[1])
		pairs = append(pairs, docPair{n, m[2], "the description of internal/publicapi"})
	}
	if len(pairs) < 6 {
		t.Fatalf("the description holds %d status and code pairs, it has had six: the pattern no longer reads it", len(pairs))
	}
	produced, _ := goErrorPairs(t, root)
	if wrong := holdToGo(pairs, produced); len(wrong) > 0 {
		t.Errorf("the preamble of the public document is not what the Go code answers:\n%s", strings.Join(wrong, "\n"))
	}

	lives := regexp.MustCompile(`lives (\d+) days`).FindStringSubmatch(text)
	if lives == nil {
		t.Fatal("the description does not say how many days a token lives: the sentence this test reads is gone")
	}
	days, _ := strconv.Atoi(lives[1])
	if got := time.Duration(days) * 24 * time.Hour; got != keyring.LifeAPIToken {
		t.Errorf("the description of internal/publicapi says a token lives %d days, but keyring.LifeAPIToken is %v", days, keyring.LifeAPIToken)
	}
}

// The reader and the comparison on a planted tree, so that a reader that stops seeing a shape, or a comparison that stops refusing, fails here.
// Mutation caught: a producer written through a constant, a net/http name or an httpx.Error literal is no more read; an admin route is read again; a
// producer with a variable code, an unkeyed literal or a literal with half the pair drops out in silence; a constructor nothing calls counts again, or
// one that is called stops counting; a selector of another package, a field's name or a literal's key in httpx counts as a use of the constructor
// that shares its name; holdToGo passes a wrong status, an unknown code or a second status of a code.
func TestErrorCatalogReaderCanFail(t *testing.T) {
	root := t.TempDir()
	for name, src := range map[string]string{
		"internal/httpx/errors.go": `package httpx
const (
	CodeConflict = "conflict"
	CodeNotFound = "not_found"
)
func New(status int, code string) *Error { return &Error{Status: status, Code: code} }
func NotFound() *Error                   { return New(http.StatusNotFound, CodeNotFound) }
func Gone() *Error                       { return New(http.StatusGone, "gone_unused") }
func Locked() *Error                     { return New(http.StatusLocked, "locked_unused") }
func Teapot() *Error                     { return New(http.StatusConflict, "teapot_unused") }
type shape struct{ Locked int }
func serve(w http.ResponseWriter, r *http.Request) {
	http.Gone(w, r)
	_ = shape{Teapot: 1}
}
`,
		"internal/api/routes.go": `package api
const statusLocked = 423
func f(code string) {
	_ = httpx.New(409, httpx.CodeConflict)
	_ = httpx.New(statusLocked, "profile_locked")
	_ = &httpx.Error{Status: http.StatusTooManyRequests, Code: "rate_limited"}
	_ = httpx.New(422, code)
	_ = &httpx.Error{422, code}
	_ = &httpx.Error{Status: 422}
	_ = &httpx.Error{Code: "conflict"}
	_ = httpx.NotFound()
}
`,
		"internal/adminapi/routes.go": `package adminapi
func f() { _ = httpx.New(422, httpx.CodeConflict) }
`,
		"cmd/tool/main.go": "package main\n",
	} {
		path := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(src), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	produced, unread := goErrorPairs(t, root)
	var places []string
	for _, u := range unread {
		places = append(places, u[strings.LastIndex(u, "/internal/")+1:])
	}
	wantUnread := []string{"internal/api/routes.go:10", "internal/api/routes.go:7", "internal/api/routes.go:8", "internal/api/routes.go:9"}
	if !reflect.DeepEqual(places, wantUnread) {
		t.Errorf("the producers not read: %v, want %v (a variable code, an unkeyed literal, a status alone, a code alone)", places, wantUnread)
	}
	got := map[string][]int{}
	for code := range produced {
		got[code] = produced.statuses(code)
	}
	want := map[string][]int{"conflict": {409}, "not_found": {404}, "profile_locked": {423}, "rate_limited": {429}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("the pairs read: %v, want %v", got, want)
	}

	if wrong := holdToGo([]docPair{{404, "not_found", "doc"}, {409, "conflict", "doc"}}, produced); len(wrong) != 0 {
		t.Errorf("pairs the code raises are refused: %v", wrong)
	}
	for name, c := range map[string]struct {
		claim docPair
		says  string
	}{
		"another status": {docPair{422, "conflict", "doc"}, "doc says 422 conflict, but the Go code answers conflict with 409 at "},
		"no producer":    {docPair{410, "gone", "doc"}, "doc says 410 gone, but no Go code raises the code gone"},
	} {
		wrong := holdToGo([]docPair{c.claim}, produced)
		if len(wrong) != 1 || !strings.HasPrefix(wrong[0], c.says) {
			t.Errorf("%s: %v, want one message that starts %q", name, wrong, c.says)
		}
	}
	two := producedPairs{}
	two.add("conflict", 409, "a.go:1")
	two.add("conflict", 422, "b.go:2")
	wrong := holdToGo([]docPair{{409, "conflict", "doc"}}, two)
	if len(wrong) != 1 || wrong[0] != "doc says 409 conflict, but the Go code answers conflict with 422 at b.go:2" {
		t.Errorf("a second status of a code passes: %v", wrong)
	}
}
