package build

import (
	"fmt"
	"sort"

	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/base"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/check"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/source"
)

// reportNames is how many names the report keeps per rule and list for the never-proxied list (6.4: 500; 20 elsewhere).
const reportNames = 500

// Lists are the lists of the base with the admin's changes applied, as the build reads them.
type Lists struct {
	Protected, Denylist, Deny, Parents *check.Set
	// Rows are the never-proxied rows of the base and the admin, before the domains of Iranian services and the import (9.1).
	Rows []check.Row
	// Issues name the override entries that were not canonical and so reached no set; the route refuses them, so this is a defence.
	Issues []string
}

func addAll(s *check.Set, list []string, issues *[]string, what string) {
	for _, n := range list {
		if !check.IsCanonical(n) {
			*issues = append(*issues, fmt.Sprintf("%s: %q is not a canonical name", what, n))
			continue
		}
		s.Add(n)
	}
}

// minus returns the canonical members of list that are not in drop.
func minus(list, drop []string) []string {
	d := map[string]bool{}
	for _, x := range drop {
		d[x] = true
	}
	var out []string
	for _, x := range list {
		if !d[x] {
			out = append(out, x)
		}
	}
	return out
}

// ApplyOverrides applies the admin's overrides of the lists (3.2 item 8) to the base's.
func ApplyOverrides(b *base.Base, o Overrides) *Lists {
	l := &Lists{Protected: check.NewSet(), Denylist: check.NewSet(), Deny: check.NewSet(), Parents: check.NewSet()}
	addAll(l.Protected, minus(append(append([]string(nil), b.Protected...), o.ProtectedAdd...), o.ProtectedRemove), &l.Issues, "protected")
	addAll(l.Denylist, minus(append(append([]string(nil), b.Denylist...), o.DenylistAdd...), o.DenylistRemove), &l.Issues, "infra-denylist")
	addAll(l.Deny, b.NoRedirectDeny, &l.Issues, "no-redirect-deny")
	addAll(l.Parents, b.Parents, &l.Issues, "parent-domains")
	gone := map[string]bool{}
	for _, p := range o.NoRedirectRemove {
		gone[p] = true
	}
	var rows []check.Row
	for _, r := range b.NoRedirect {
		if check.IsCanonical(r.Row.Pattern) && !gone[r.Row.Pattern] {
			rows = append(rows, r.Row)
		}
	}
	for _, r := range o.NoRedirectAdd {
		r.Origin = check.OriginAdmin
		if check.IsCanonical(r.Pattern) {
			rows = append(rows, r)
		} else {
			l.Issues = append(l.Issues, fmt.Sprintf("no-redirect: %q is not a canonical name", r.Pattern))
		}
	}
	l.Rows = check.MergeRows(rows)
	return l
}

// ListsReport is the part of the report of 6.4 that the never-proxied list gives (9.1).
type ListsReport struct {
	Rows int `json:"rows"`
	// ByOrigin counts the rows of the list by who wrote them.
	ByOrigin map[check.Origin]int `json:"by_origin"`
	// Import are the rules that left an import name out (ImportOutcome), with at most 500 names each.
	Import DropMap `json:"import"`
	// Ranked are import rows left out because they are equal to, under or above a base or admin domain of a service (rank 2).
	Ranked Drops `json:"ranked"`
	// Added and Removed are the rows that differ from the current version's, at most 500 names each (6.4).
	Added   Drops `json:"added"`
	Removed Drops `json:"removed"`
}

// ImportOf turns the names of bootmortis and geosite/category-ir into rows by 9.1 item 2, and counts what it leaves out.
func ImportOf(names []string, ctx check.ImportContext, drops DropMap) []check.Row {
	var rows []check.Row
	for _, n := range names {
		row, outcome := check.ClassifyImport(n, ctx)
		if outcome != check.ImportRow {
			drops.add(string(outcome), n, reportNames)
			continue
		}
		rows = append(rows, row)
	}
	return rows
}

// FinalRows makes the never-proxied list of a version (9.1): the base and admin rows, the domains of the Iranian services and
// the import, with the ranks of item 3 and the admin's removes.
//
//   - svc.Rows holds the first group. An import row equal to, under or above a base or admin domain of a service that is not
//     Iranian is left out of the list (rank 2); an import row and an import domain both stay.
//   - retained are the import rows that item 4 keeps because their sources did not list them for less than two runs.
//   - previous is the current version's list, for the report and for S11.
func FinalRows(svc *ServicesOutput, imports, retained []check.Row, o Overrides, previous []check.Row) ([]check.Row, ListsReport, error) {
	rep := ListsReport{ByOrigin: map[check.Origin]int{}, Import: DropMap{}}
	domains := check.NewSet()
	iranian := map[string]bool{}
	for _, s := range svc.Services {
		for _, d := range s.Domains {
			switch {
			case s.Iranian:
				iranian[d.Pattern] = true
			case d.Origin == check.OriginBase || d.Origin == check.OriginAdmin:
				domains.Add(d.Pattern)
			}
		}
	}
	rows := append([]check.Row(nil), svc.Rows...)
	for _, set := range [][]check.Row{imports, retained} {
		for _, r := range set {
			if domains.Related(r.Pattern) {
				rep.Ranked.add(r.Pattern, reportNames)
				continue
			}
			rows = append(rows, r)
		}
	}
	gone := map[string]bool{}
	for _, p := range o.NoRedirectRemove {
		// The removal of a row an Iranian service gives is refused as an edit (9.1 item 6); if one arrives anyway the row stays.
		if !iranian[p] {
			gone[p] = true
		}
	}
	var final []check.Row
	for _, r := range check.MergeRows(rows) {
		if gone[r.Pattern] {
			continue
		}
		final = append(final, r)
		rep.ByOrigin[r.Origin]++
	}
	rep.Rows = len(final)
	if len(final) > source.MaxNoRedirect {
		return nil, rep, fmt.Errorf("the never-proxied list has %d rows, over the limit of %d", len(final), source.MaxNoRedirect)
	}
	cur := map[string]bool{}
	for _, r := range final {
		cur[r.Key()] = true
	}
	old := map[string]bool{}
	for _, r := range previous {
		old[r.Key()] = true
		if !cur[r.Key()] {
			rep.Removed.add(r.Key(), reportNames)
		}
	}
	for _, r := range final {
		if !old[r.Key()] && len(previous) > 0 {
			rep.Added.add(r.Key(), reportNames)
		}
	}
	sort.Strings(rep.Removed.Names)
	sort.Strings(rep.Added.Names)
	return final, rep, nil
}
