package lint_test

import (
	"go/ast"
	"path"
	"sort"
	"strings"
	"testing"
)

// The result of a container RunMain is the only way a container that did not start fails a package (int-42 review round 3, C42-3-2 and S42-3-1).
// testpg.RunMain and testvalkey.RunMain answer 1 without calling m.Run when the container cannot start. A TestMain that drops that answer returns
// normally, Go then exits with the code m.Run recorded, which is 0, and `go test` prints ok with no test run. So each use of the two is either the
// argument of os.Exit, or is kept in a variable that the same function gives to os.Exit; anything else is refused, a dropped result first of all.

var containerRunMainPackages = []string{"internal/testpg", "internal/testvalkey"}

// runMainUses returns how many uses of a container RunMain src holds, and the files that hold one whose result does not reach os.Exit.
func runMainUses(src map[string]string) (uses int, dropped []string, err error) {
	for p, text := range src {
		if !strings.HasSuffix(p, "_test.go") {
			continue
		}
		gf, err := parseGoFile(p, text)
		if err != nil {
			return 0, nil, err
		}
		isRunMain := func(e ast.Expr) bool {
			switch x := e.(type) {
			case *ast.SelectorExpr:
				pkg, ok := x.X.(*ast.Ident)
				if !ok || x.Sel.Name != "RunMain" {
					return false
				}
				for _, want := range containerRunMainPackages {
					if strings.HasSuffix(gf.imports[pkg.Name], "/"+want) {
						return true
					}
				}
			case *ast.Ident: // a test inside the package itself
				for _, want := range containerRunMainPackages {
					if x.Name == "RunMain" && path.Dir(p) == want && gf.ast.Name.Name == path.Base(want) {
						return true
					}
				}
			}
			return false
		}
		bad := false
		for _, d := range gf.ast.Decls {
			exited := map[string]bool{}   // names given to os.Exit in this declaration
			direct := map[ast.Expr]bool{} // calls that are the argument of os.Exit
			kept := map[ast.Expr]string{} // calls assigned to one name
			ast.Inspect(d, func(n ast.Node) bool {
				switch x := n.(type) {
				case *ast.CallExpr:
					sel, ok := x.Fun.(*ast.SelectorExpr)
					if !ok || sel.Sel.Name != "Exit" || len(x.Args) != 1 {
						return true
					}
					if pkg, ok := sel.X.(*ast.Ident); !ok || gf.imports[pkg.Name] != "os" {
						return true
					}
					if id, ok := x.Args[0].(*ast.Ident); ok {
						exited[id.Name] = true
					}
					direct[x.Args[0]] = true
				case *ast.AssignStmt:
					if len(x.Lhs) == 1 && len(x.Rhs) == 1 {
						if id, ok := x.Lhs[0].(*ast.Ident); ok && id.Name != "_" {
							kept[x.Rhs[0]] = id.Name
						}
					}
				}
				return true
			})
			// A second walk, since os.Exit(code) stands after the assignment it judges.
			reaches := map[ast.Expr]bool{}
			for e := range direct {
				if c, ok := e.(*ast.CallExpr); ok {
					reaches[c.Fun] = true
				}
			}
			for e, name := range kept {
				if c, ok := e.(*ast.CallExpr); ok && exited[name] {
					reaches[c.Fun] = true
				}
			}
			if fn, ok := d.(*ast.FuncDecl); ok {
				d = &ast.FuncDecl{Name: ast.NewIdent("_"), Type: fn.Type, Body: fn.Body} // the declared name of RunMain itself is no use of it
			}
			ast.Inspect(d, func(n ast.Node) bool {
				e, ok := n.(ast.Expr)
				if !ok || !isRunMain(e) {
					return true
				}
				uses++
				bad = bad || !reaches[e]
				return false
			})
		}
		if bad {
			dropped = append(dropped, p)
		}
	}
	sort.Strings(dropped)
	return uses, dropped, nil
}

func TestEveryContainerRunMainResultReachesExit(t *testing.T) {
	uses, dropped, err := runMainUses(realImageSources(t).goFiles)
	if err != nil {
		t.Fatal(err)
	}
	if uses < 20 {
		t.Fatalf("only %d uses of a container RunMain were found: the gate would judge nothing", uses)
	}
	if len(dropped) > 0 {
		t.Fatalf("the result of RunMain does not reach os.Exit, so a container that cannot start passes the package: %s", strings.Join(dropped, ", "))
	}
}

func TestRunMainGateCanFail(t *testing.T) {
	const head = "package a_test\n\nimport (\n\t\"os\"\n\t\"testing\"\n\n\tpg \"example.com/m/internal/testpg\"\n\t\"example.com/m/internal/testvalkey\"\n)\n\nfunc TestMain(m *testing.M) {\n\t"
	body := func(s string) string { return head + s + "\n}\n" }
	uses, dropped, err := runMainUses(map[string]string{
		"a/direct_test.go":  body("os.Exit(pg.RunMain(m, nil))"),
		"a/kept_test.go":    body("code := testvalkey.RunMain(m, nil)\n\tos.Exit(code)"),
		"a/dropped_test.go": body("pg.RunMain(m, nil)"),
		"a/blank_test.go":   body("_ = testvalkey.RunMain(m, nil)"),
		"a/unused_test.go":  body("code := pg.RunMain(m, nil)\n\t_ = code"),
		"a/value_test.go":   body("run := pg.RunMain\n\trun(m, nil)"),
		"a/defer_test.go":   body("defer pg.RunMain(m, nil)"),
		"a/other_test.go":   "package a_test\n\nfunc f(x struct{ RunMain func() }) { x.RunMain() }\n",

		"internal/testpg/own_test.go": "package testpg\n\nimport \"testing\"\n\nfunc TestMain(m *testing.M) { RunMain(m, nil) }\n",
	})
	if err != nil {
		t.Fatal(err)
	}
	want := "a/blank_test.go,a/defer_test.go,a/dropped_test.go,a/unused_test.go,a/value_test.go,internal/testpg/own_test.go"
	if got := strings.Join(dropped, ","); got != want || uses != 8 {
		t.Fatalf("dropped = %s (%d uses), want %s (8 uses)", got, uses, want)
	}
}
