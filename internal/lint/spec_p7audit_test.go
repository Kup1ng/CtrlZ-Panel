package lint_test

import (
	"sort"
	"strings"
	"testing"
)

// withP7Audit adds the rows of every table of the P7 spec (docs/specs/p7-admin-ops.md) whose marker starts with audit-admin-p7 to the admin
// audit table of AUTH 13.2, the way withP4Audit does for P4: the registry is one list, and each package of P7 writes its events beside its
// routes and its own table (audit-admin-p7b2, audit-admin-p7b3, audit-admin-p7b5, ...). It takes the marker by prefix so a package that adds a
// table needs no change here. The P7 spec must hold at least one such table, so the rule cannot be switched off by deleting the markers.
func withP7Audit(t *testing.T, base specTable) specTable {
	t.Helper()
	p7, problems := markedTables(readSpecFile(t, "p7-admin-ops.md"))
	if len(problems) > 0 {
		t.Fatal(strings.Join(problems, "\n"))
	}
	var names []string
	for n := range p7 {
		if strings.HasPrefix(n, "audit-admin-p7") {
			names = append(names, n)
		}
	}
	sort.Strings(names)
	if len(names) == 0 {
		t.Fatal("the P7 spec has no table marked <!-- spec-fact: audit-admin-p7... -->")
	}
	// A P7 table may restate an action that AUTH 13.2 lists, when P7 changed its params (user.create gained plan_id in package B2F). AUTH
	// is text a package of P7 does not edit, so the P7 row replaces the AUTH row for that action instead of being a second row of it.
	restated := map[string]bool{}
	for _, n := range names {
		col := p7[n].column("Action")
		for _, r := range p7[n].rows {
			for _, a := range ticks(r[col]) {
				restated[a] = true
			}
		}
	}
	out := base
	out.rows, out.lines = nil, nil
	baseCol := base.column("Action")
	for i, r := range base.rows {
		replaced := false
		for _, a := range ticks(r[baseCol]) {
			replaced = replaced || restated[a]
		}
		if !replaced {
			out.rows = append(out.rows, r)
			out.lines = append(out.lines, base.lines[i])
		}
	}
	for _, n := range names {
		out.rows = append(out.rows, p7[n].rows...)
		out.lines = append(out.lines, p7[n].lines...)
	}
	return out
}
