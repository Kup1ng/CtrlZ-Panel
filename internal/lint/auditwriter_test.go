package lint_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// The rows of a tenant's audit log have one writer in Go (p1-auth 13.2, DOS-5). The bound of the rows of a day lives in the
// statement of store.Tx.AuditAdd, so a second INSERT anywhere else is a way to fill the trail without end again. The database
// functions that write rows of their own (an admin's or the operator's action) are in the migrations and not read here.

var insertTenantAudit = regexp.MustCompile(`(?is)\binsert\s+into\s+(?:"?ctrlz"?\s*\.\s*)?"?tenant_audit_log"?\b`)

// auditWriters returns the places of the source whose text inserts into tenant_audit_log, as "path:line".
func auditWriters(fset *token.FileSet, files []file) []string {
	var out []string
	for _, f := range files {
		if f.test || strings.HasPrefix(f.path, "internal/authtest/") || strings.HasPrefix(f.path, "internal/store/catalogtest/") {
			continue
		}
		ast.Inspect(f.ast, func(n ast.Node) bool {
			lit, ok := n.(*ast.BasicLit)
			if !ok || lit.Kind != token.STRING {
				return true
			}
			if s, err := strconv.Unquote(lit.Value); err == nil && insertTenantAudit.MatchString(s) {
				out = append(out, f.path+":"+strconv.Itoa(fset.Position(lit.Pos()).Line))
			}
			return true
		})
	}
	return out
}

func TestTenantAuditRowsHaveOneWriter(t *testing.T) {
	fset, files := parseRepo(t)
	got := auditWriters(fset, files)
	if len(got) != 1 || !strings.HasPrefix(got[0], "internal/store/tenant_auth.go:") {
		t.Errorf("an INSERT into tenant_audit_log must be the one bounded statement of internal/store/tenant_auth.go; found %v", got)
	}
}

func TestTenantAuditWriterLintCanFail(t *testing.T) {
	fset := token.NewFileSet()
	for _, c := range []struct {
		name, src string
		want      int
	}{
		{"an insert elsewhere", "package x\nconst q = `INSERT INTO ctrlz.tenant_audit_log (tenant_id) VALUES ($1)`", 1},
		{"a quoted spelling", "package x\nconst q = `insert into \"ctrlz\".\"tenant_audit_log\" default values`", 1},
		{"a read", "package x\nconst q = `SELECT 1 FROM ctrlz.tenant_audit_log`", 0},
		{"the admin log", "package x\nconst q = `INSERT INTO ctrlz.audit_log (id) VALUES ($1)`", 0},
	} {
		af, err := parser.ParseFile(fset, "internal/worker/x.go", c.src, 0)
		if err != nil {
			t.Fatal(err)
		}
		if n := len(auditWriters(fset, []file{{path: "internal/worker/x.go", ast: af}})); n != c.want {
			t.Errorf("%s: %d found, want %d", c.name, n, c.want)
		}
	}
}
