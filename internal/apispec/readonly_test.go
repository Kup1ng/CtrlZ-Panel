package apispec_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/api"
	"github.com/Kup1ng/CtrlZ-Panel/internal/apispec"
	"github.com/Kup1ng/CtrlZ-Panel/internal/ratelimit"
)

// TestEveryAdminGetReachesTheStoreReadOnly is the last clause of X1 (p7-admin-ops 13.2): a GET of the admin document runs in a read-only
// transaction, so a write added to a view later is refused by the database and not found in review. The store has no hook that says which
// transaction a call used (a seam for it would be code only a test reads), so the check is on the handlers: from each GET operation's method of
// *adminapi.Server it follows everything the handler names, and none of it may open a transaction that can write. What it follows: a method of
// the same receiver (s.x), a method by name on any other value (s.d.x, v.x: every method of that name in the package, because the type of the
// value is not known without type checking), and a function of the package named as a call or as a value (loadView(...), or f := loadView).
// Methods are keyed by receiver type and name, so two types with a method of one name are both read. A transaction is opened only through a read
// helper (readGlobal, tenantRead, catalogRead, opsRead) or through a store call whose options say ReadOnly: true; a write helper (global, ops,
// catalogWrite, tenantTx) named on the receiver, even as a method value that is never called, or a store call with other options, anywhere on a
// GET's path fails it, and so does a GET handler with no source (the name drifted).
func TestEveryAdminGetReachesTheStoreReadOnly(t *testing.T) {
	ops, err := apispec.Parse(api.Admin(), ratelimit.Admin)
	if err != nil {
		t.Fatal(err)
	}
	type fn struct {
		pos     string
		self    []string // the methods of the same receiver this function names: s.x
		anyOf   []string // names selected on another value: every method of that name
		funcs   []string // package-level functions named
		writers []string // what opens a transaction that may write
	}
	fset := token.NewFileSet()
	files, err := filepath.Glob("../adminapi/*.go")
	if err != nil || len(files) == 0 {
		t.Fatalf("no sources of internal/adminapi: %v", err)
	}
	funcs := map[string]*fn{} // "Type.name" for a method, ".name" for a function of the package
	byName := map[string][]string{}
	pkgFuncs := map[string]bool{}
	selfType := map[string]string{} // the receiver type of each key
	// writeHelpers open a transaction that may write; readHelpers open a read-only one (helpers.go, routes_tenants.go, catalog_store.go, ops_store.go).
	writeHelpers := map[string]bool{"global": true, "ops": true, "catalogWrite": true, "tenantTx": true}
	storeCalls := map[string]bool{"WithGlobal": true, "WithTenant": true, "WithCatalog": true, "WithOps": true}
	var decls []*ast.FuncDecl
	declFile := map[*ast.FuncDecl]string{}
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		af, err := parser.ParseFile(fset, f, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range af.Decls {
			if fd, ok := d.(*ast.FuncDecl); ok && fd.Body != nil {
				decls = append(decls, fd)
				declFile[fd] = filepath.Base(f)
				if fd.Recv == nil {
					pkgFuncs[fd.Name.Name] = true
				}
			}
		}
	}
	for _, fd := range decls {
		recvType, recvName := "", ""
		if fd.Recv != nil && len(fd.Recv.List) == 1 {
			recvType = typeName(fd.Recv.List[0].Type)
			if names := fd.Recv.List[0].Names; len(names) == 1 {
				recvName = names[0].Name
			}
		}
		key := recvType + "." + fd.Name.Name
		m := &fn{pos: declFile[fd] + ":" + fd.Name.Name}
		ast.Inspect(fd.Body, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.CallExpr:
				// A store call opens a transaction here, whatever it is called on.
				if se, ok := x.Fun.(*ast.SelectorExpr); ok && storeCalls[se.Sel.Name] && !readOnlyOpts(x) {
					m.writers = append(m.writers, se.Sel.Name+" without ReadOnly: true")
				}
			case *ast.SelectorExpr:
				// Called or not: a method value that is passed on is reached as well. A write helper named on any plain variable (the receiver,
				// or the server a package-level function was handed) is a writer; one named on a chain (s.d.ops(), the store seam of the
				// same name on Deps) is not the helper of the Server, so it is not followed by name either.
				id, plain := x.X.(*ast.Ident)
				switch {
				case plain && writeHelpers[x.Sel.Name]:
					m.writers = append(m.writers, x.Sel.Name)
				case plain && recvName != "" && id.Name == recvName:
					m.self = append(m.self, x.Sel.Name)
				case !storeCalls[x.Sel.Name] && !writeHelpers[x.Sel.Name]:
					m.anyOf = append(m.anyOf, x.Sel.Name)
				}
			case *ast.Ident:
				// A function of the package: its body is read through its name (the declaration itself is an Ident too, which is harmless).
				if pkgFuncs[x.Name] && x.Name != fd.Name.Name {
					m.funcs = append(m.funcs, x.Name)
				}
			}
			return true
		})
		funcs[key] = m
		byName[fd.Name.Name] = append(byName[fd.Name.Name], key)
		selfType[key] = recvType
	}
	var checked int
	for _, o := range ops {
		if o.Method != "GET" {
			continue
		}
		name := strings.ToUpper(o.ID[:1]) + o.ID[1:]
		rootKey := "Server." + name
		root, ok := funcs[rootKey]
		if !ok {
			t.Errorf("%s: no method %s on the admin server", o.Key(), name)
			continue
		}
		checked++
		seen := map[string]bool{}
		var walk func(k string)
		walk = func(k string) {
			if seen[k] {
				return
			}
			seen[k] = true
			m := funcs[k]
			if m == nil {
				return
			}
			for _, w := range m.writers {
				t.Errorf("%s (%s) reaches %s, which opens %s: a GET reads in a read-only transaction", o.Key(), root.pos, m.pos, w)
			}
			for _, c := range m.self {
				walk(selfType[k] + "." + c)
			}
			for _, c := range m.anyOf {
				for _, k2 := range byName[c] {
					walk(k2)
				}
			}
			for _, c := range m.funcs {
				walk("." + c)
			}
		}
		walk(rootKey)
	}
	if checked < 50 {
		t.Errorf("only %d GET operations were checked", checked)
	}
}

// typeName is the name of a receiver type, `*Server` and `Server` both.
func typeName(e ast.Expr) string {
	switch v := e.(type) {
	case *ast.StarExpr:
		return typeName(v.X)
	case *ast.Ident:
		return v.Name
	case *ast.IndexExpr:
		return typeName(v.X)
	}
	return ""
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
