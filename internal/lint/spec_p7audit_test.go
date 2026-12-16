package lint_test

import (
	"slices"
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
	out := base
	out.rows = slices.Clone(base.rows)
	out.lines = slices.Clone(base.lines)
	for _, n := range names {
		out.rows = append(out.rows, p7[n].rows...)
		out.lines = append(out.lines, p7[n].lines...)
	}
	return out
}
