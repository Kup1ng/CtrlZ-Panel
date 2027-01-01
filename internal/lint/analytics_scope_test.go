package lint_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"maps"
	"reflect"
	"slices"
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/analytics"
)

// The server half of P5 11.2 A2: the two-tenant case of a Scope method against the fake (internal/analytics
// TestEveryScopeMethodIsBoundToATwoTenantCase) cannot show what ClickHouse returns, so every method is also asked of the real server, on a
// fixture of two tenants, by TestAnalyticsReaderOnClickHouse. This reads that function's source and needs no container.
func TestEveryScopeMethodIsAskedOfTheRealServer(t *testing.T) {
	const reader = "TestAnalyticsReaderOnClickHouse"
	_, files := parseRepo(t)
	called := map[string]bool{}
	for _, f := range files {
		if f.path != "internal/lint/analytics_reader_container_test.go" {
			continue
		}
		for _, d := range f.ast.Decls {
			if fn, ok := d.(*ast.FuncDecl); ok && fn.Name.Name == reader {
				called = askedOfAScope(fn.Body)
			}
		}
	}
	if len(called) == 0 {
		t.Fatalf("no call on a Scope was found in %s: the scan is wrong", reader)
	}
	typ := reflect.TypeOf((*analytics.Scope)(nil))
	for i := 0; i < typ.NumMethod(); i++ {
		// Tenant is the accessor: it asks nothing of any server.
		if name := typ.Method(i).Name; name != "Tenant" && !called[name] {
			t.Errorf("Scope.%s is never asked in %s: no test shows what the real server returns for it to two tenants (P5 11.2 A2)", name, reader)
		}
	}
}

// askedOfAScope is the methods body calls on a Scope. A call counts by its receiver, not by its name alone: the reader's test also closes
// connections and reads errors, so a new Scope method called Close, Err or Scan would pass without ever being asked. The receivers are read
// from the syntax (test files are not type-checked here): what Open returns, and a parameter or a struct field declared *analytics.Scope. A
// Scope held any other way is not counted, which fails the lint instead of passing it.
func askedOfAScope(body *ast.BlockStmt) map[string]bool {
	isScope := func(e ast.Expr) bool {
		star, ok := e.(*ast.StarExpr)
		if !ok {
			return false
		}
		sel, ok := star.X.(*ast.SelectorExpr)
		if !ok {
			return false
		}
		pkg, ok := sel.X.(*ast.Ident)
		return ok && pkg.Name == "analytics" && sel.Sel.Name == "Scope"
	}
	// The variables of the function, and the fields of its table rows.
	vars, fields := map[string]bool{}, map[string]bool{}
	declare := func(into map[string]bool, list *ast.FieldList) {
		for _, f := range list.List {
			if isScope(f.Type) {
				for _, n := range f.Names {
					into[n.Name] = true
				}
			}
		}
	}
	ast.Inspect(body, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.StructType:
			declare(fields, n.Fields)
		case *ast.FuncType:
			declare(vars, n.Params)
		case *ast.AssignStmt:
			if len(n.Lhs) != len(n.Rhs) {
				return true
			}
			for i, rhs := range n.Rhs {
				c, ok := rhs.(*ast.CallExpr)
				if !ok {
					continue
				}
				if s, ok := c.Fun.(*ast.SelectorExpr); ok && s.Sel.Name == "Open" {
					if id, ok := n.Lhs[i].(*ast.Ident); ok {
						vars[id.Name] = true
					}
				}
			}
		}
		return true
	})
	called := map[string]bool{}
	ast.Inspect(body, func(n ast.Node) bool {
		c, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		s, ok := c.Fun.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		switch x := s.X.(type) {
		case *ast.Ident:
			if vars[x.Name] {
				called[s.Sel.Name] = true
			}
		case *ast.SelectorExpr:
			if fields[x.Sel.Name] {
				called[s.Sel.Name] = true
			}
		}
		return true
	})
	return called
}

// TestOnlyACallOnAScopeCountsAsAsked fails if a method is counted by its name whatever it is called on.
func TestOnlyACallOnAScopeCountsAsAsked(t *testing.T) {
	const src = `package p
func f() {
	a := r.Open(ctx, ten, access)
	a.Summary()
	collect := func(s *analytics.Scope) { s.Logs() }
	for _, c := range []struct {
		s    *analytics.Scope
		conn *sql.DB
	}{{a, db}} {
		c.s.Export()
		c.conn.Query()
	}
	conn.Close()
	err.Error()
}`
	af, err := parser.ParseFile(token.NewFileSet(), "p.go", src, 0)
	if err != nil {
		t.Fatal(err)
	}
	got := slices.Sorted(maps.Keys(askedOfAScope(af.Decls[0].(*ast.FuncDecl).Body)))
	if want := []string{"Export", "Logs", "Summary"}; !slices.Equal(got, want) {
		t.Errorf("counted %v, want %v", got, want)
	}
}
