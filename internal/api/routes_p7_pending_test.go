package api

import (
	"go/ast"
	"go/parser"
	"go/token"
	"testing"
)

// TestP7PendingNamesOnlyStubs keeps p7Pending equal to the stubs of routes_p7_pending.go, so a package that builds a route cannot leave its id
// on the list (which would hide the route from the isolation harness) and a stub cannot outlive its package.
func TestP7PendingNamesOnlyStubs(t *testing.T) {
	file, err := parser.ParseFile(token.NewFileSet(), "routes_p7_pending.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	stubs := map[string]bool{}
	for _, d := range file.Decls {
		if fn, ok := d.(*ast.FuncDecl); ok && fn.Recv != nil && fn.Name.IsExported() {
			stubs[fn.Name.Name] = true
		}
	}
	for id := range p7Pending() {
		if !stubs[string(rune(id[0]-32))+id[1:]] {
			t.Errorf("p7Pending names %s and routes_p7_pending.go has no stub for it", id)
		}
	}
	if len(stubs) != len(p7Pending()) {
		t.Errorf("%d stubs and %d ids in p7Pending", len(stubs), len(p7Pending()))
	}
}
