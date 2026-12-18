package apispec_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/api"
	"github.com/Kup1ng/CtrlZ-Panel/internal/apispec"
	"github.com/Kup1ng/CtrlZ-Panel/internal/ratelimit"
)

// TestEveryAdminGetReachesTheStoreReadOnly is the last clause of X1 (p7-admin-ops 13.2): a GET of the admin document runs in a read-only
// transaction, so a write added to a view later is refused by the database and not found in review. The store has no hook that says which
// transaction a call used (a seam for it would be code only a test reads), so the check is on the handlers: every GET operation's method of
// *adminapi.Server, and every method of *Server it reaches, opens a transaction only through a read helper (readGlobal, tenantRead,
// catalogRead, opsRead) or through a store call whose options say ReadOnly: true. A write helper (global, ops, catalogWrite, tenantTx), or a
// store call with other options, anywhere on a GET's path fails it, and so does a GET handler with no source (the name drifted).
func TestEveryAdminGetReachesTheStoreReadOnly(t *testing.T) {
	ops, err := apispec.Parse(api.Admin(), ratelimit.Admin)
	if err != nil {
		t.Fatal(err)
	}
	type method struct {
		pos     string
		calls   map[string]bool // s.X(...) of the same receiver
		writers []string        // what opens a transaction that may write
		readers int             // transactions opened read-only
	}
	fset := token.NewFileSet()
	files, err := filepath.Glob("../adminapi/*.go")
	if err != nil || len(files) == 0 {
		t.Fatalf("no sources of internal/adminapi: %v", err)
	}
	methods := map[string]*method{}
	// writeHelpers open a transaction that may write; readHelpers open a read-only one (helpers.go, routes_tenants.go, catalog_store.go, ops_store.go).
	writeHelpers := map[string]bool{"global": true, "ops": true, "catalogWrite": true, "tenantTx": true}
	readHelpers := map[string]bool{"readGlobal": true, "tenantRead": true, "catalogRead": true, "opsRead": true}
	storeCalls := map[string]bool{"WithGlobal": true, "WithTenant": true, "WithCatalog": true, "WithOps": true}
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		af, err := parser.ParseFile(fset, f, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range af.Decls {
			fd, ok := d.(*ast.FuncDecl)
			if !ok || fd.Body == nil || fd.Recv == nil {
				continue
			}
			m := &method{pos: filepath.Base(f) + ":" + fd.Name.Name, calls: map[string]bool{}}
			ast.Inspect(fd.Body, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				se, ok := call.Fun.(*ast.SelectorExpr)
				if !ok {
					return true
				}
				name := se.Sel.Name
				if id, ok := se.X.(*ast.Ident); ok && id.Name == "s" {
					m.calls[name] = true
				}
				switch {
				case writeHelpers[name] && isServerCall(se):
					m.writers = append(m.writers, name)
				case readHelpers[name] && isServerCall(se):
					m.readers++
				case storeCalls[name]:
					if readOnlyOpts(call) {
						m.readers++
					} else {
						m.writers = append(m.writers, name+" without ReadOnly: true")
					}
				}
				return true
			})
			methods[fd.Name.Name] = m
		}
	}
	var checked int
	for _, o := range ops {
		if o.Method != "GET" {
			continue
		}
		name := strings.ToUpper(o.ID[:1]) + o.ID[1:]
		root, ok := methods[name]
		if !ok {
			t.Errorf("%s: no method %s on the admin server", o.Key(), name)
			continue
		}
		checked++
		seen := map[string]bool{}
		var walk func(n string)
		walk = func(n string) {
			if seen[n] {
				return
			}
			seen[n] = true
			m := methods[n]
			if m == nil {
				return
			}
			for _, w := range m.writers {
				t.Errorf("%s (%s) reaches %s, which opens %s: a GET reads in a read-only transaction", o.Key(), root.pos, m.pos, w)
			}
			callees := make([]string, 0, len(m.calls))
			for c := range m.calls {
				callees = append(callees, c)
			}
			sort.Strings(callees)
			for _, c := range callees {
				walk(c)
			}
		}
		walk(name)
	}
	if checked < 50 {
		t.Errorf("only %d GET operations were checked", checked)
	}
}

// isServerCall is s.name(...) on the Server, and s.d.name(...) is not one: only the helpers of the Server are judged by name.
func isServerCall(se *ast.SelectorExpr) bool {
	id, ok := se.X.(*ast.Ident)
	return ok && id.Name == "s"
}

// readOnlyOpts says a call of the store opens a read-only transaction: its store.TxOpts literal has ReadOnly: true, or (the catalogue and
// operations seams, whose argument is a bool) the argument is the literal true.
func readOnlyOpts(call *ast.CallExpr) bool {
	for _, a := range call.Args {
		if id, ok := a.(*ast.Ident); ok && id.Name == "true" {
			return true
		}
		cl, ok := a.(*ast.CompositeLit)
		if !ok {
			continue
		}
		for _, e := range cl.Elts {
			kv, ok := e.(*ast.KeyValueExpr)
			if !ok {
				continue
			}
			if k, ok := kv.Key.(*ast.Ident); ok && k.Name == "ReadOnly" {
				if v, ok := kv.Value.(*ast.Ident); ok && v.Name == "true" {
					return true
				}
			}
		}
	}
	return false
}
