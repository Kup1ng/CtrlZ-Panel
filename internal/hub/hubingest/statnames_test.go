package hubingest

import (
	"go/ast"
	"go/parser"
	gotoken "go/token"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// A counter whose name is not in the closed set of statlog.go is logged as "invalid", which says neither what failed nor that two
// failures are two (S4-3). So every name the package counts under is read from its own source and asked of Valid: a name written at
// the call, a refusal reason behind "refused_", and a stream behind "writer_error_". A call of any other shape fails, so that a new way
// of making a name is added here and not left unchecked.
//
// Mutations: a counter added without its constant in Valid; a new refusal reason with no statRefused name.
func TestEveryCountedNameIsInTheClosedSet(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	fset := gotoken.NewFileSet()
	var files []*ast.File
	for _, e := range entries {
		if name := e.Name(); strings.HasSuffix(name, ".go") && !strings.HasSuffix(name, "_test.go") {
			f, err := parser.ParseFile(fset, name, nil, 0)
			if err != nil {
				t.Fatal(err)
			}
			files = append(files, f)
		}
	}
	text := func(e ast.Expr) (string, bool) {
		lit, ok := e.(*ast.BasicLit)
		if !ok || lit.Kind != gotoken.STRING {
			return "", false
		}
		s, err := strconv.Unquote(lit.Value)
		return s, err == nil
	}
	// The refusal reasons: the constants r... of judge.go.
	reason := regexp.MustCompile(`^r[A-Z]`)
	var reasons []string
	for _, f := range files {
		ast.Inspect(f, func(n ast.Node) bool {
			if v, ok := n.(*ast.ValueSpec); ok {
				for i, name := range v.Names {
					if reason.MatchString(name.Name) && i < len(v.Values) {
						if s, ok := text(v.Values[i]); ok {
							reasons = append(reasons, s)
						}
					}
				}
			}
			return true
		})
	}
	behind := map[string][]string{"refused_": reasons, "writer_error_": {streamLogs.name(), streamCounters.name()}}
	calls := 0
	for _, f := range files {
		ast.Inspect(f, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok || len(call.Args) != 2 {
				return true
			}
			add, ok := call.Fun.(*ast.SelectorExpr)
			if !ok || add.Sel.Name != "add" {
				return true
			}
			if st, ok := add.X.(*ast.SelectorExpr); !ok || st.Sel.Name != "st" {
				return true
			}
			calls++
			at := fset.Position(call.Pos())
			var names []string
			if s, ok := text(call.Args[0]); ok {
				names = []string{s}
			} else if b, ok := call.Args[0].(*ast.BinaryExpr); ok {
				if prefix, ok := text(b.X); ok {
					for _, rest := range behind[prefix] {
						names = append(names, prefix+rest)
					}
				}
			}
			if len(names) == 0 {
				t.Errorf("%s: a counter name this test cannot read", at)
			}
			for _, name := range names {
				if !statName(name).Valid() {
					t.Errorf("%s: counter %q is not in the closed set of statlog.go", at, name)
				}
			}
			return true
		})
	}
	// Both lists are empty if the source stops looking as it does here, and then nothing above is checked.
	if calls < 20 || len(reasons) < 10 {
		t.Fatalf("read %d calls and %d reasons, fewer than the package has", calls, len(reasons))
	}
}
