package adminapi

import (
	"go/ast"
	"go/parser"
	"go/token"
	"slices"
	"testing"
)

// TestP7PendingNamesOnlyStubs keeps p7Pending equal to the stubs of routes_p7_pending.go: every listed id is an operation of the document
// whose handler is a stub, and every stub is listed. A package that builds a route and forgets to delete its list line (which would hide the
// route from the isolation harness) or its stub (which would shadow nothing but rot) fails here.
func TestP7PendingNamesOnlyStubs(t *testing.T) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "routes_p7_pending.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	stubs := map[string]bool{}
	for _, d := range file.Decls {
		fn, ok := d.(*ast.FuncDecl)
		if ok && fn.Recv != nil && fn.Name.IsExported() {
			stubs[fn.Name.Name] = true
		}
	}
	var docIDs []string
	for _, op := range adminOps(t) {
		docIDs = append(docIDs, op.ID)
	}
	for id := range p7Pending() {
		if !slices.Contains(docIDs, id) {
			t.Errorf("p7Pending names %s, which is no operation of the document", id)
		}
		// operationId getTenant is the method GetTenant.
		if !stubs[string(rune(id[0]-32))+id[1:]] {
			t.Errorf("p7Pending names %s and routes_p7_pending.go has no stub for it", id)
		}
	}
	if len(stubs) != len(p7Pending()) {
		t.Errorf("%d stubs and %d ids in p7Pending", len(stubs), len(p7Pending()))
	}
}
