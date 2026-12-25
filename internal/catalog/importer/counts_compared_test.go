package importer

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/source"
)

// T-157, p6-catalog 6.8 item 6: the worker writes counts.added and counts.removed for every revision it compared with an accepted one, so that a revision
// held with no name changed has counts of 0 (a number the route answers as 0) and not a missing key (which it answers as unknown, null). The tests read the
// raw JSON of the column, since the typed reader would make a missing key and a 0 look alike.

// Mutations, each failing the assertion beside it:
//   - the two counts made plain int64 with `omitempty` (no pointer): "added":0 and "removed":0 are missing from the licence hold;
//   - the counts written only when a sample exists (`if cmp != nil && nr.Sample != nil`-shaped): the accepted row below has no sample and loses its 5 and 5.
func TestACompareRevisionHeldWithNoNameChangedWritesCountsOfZero(t *testing.T) {
	r := newRig(t, baseMap())
	r.importFilters(fetchOf(t, source.ClassFilters, "nocoin", testLicence, t0, hosts("a", 100)))

	// Accepted, with files present, 5 names replaced: the counts are there although the row has no sample.
	r.db.now = t0.Add(time.Hour)
	r.importFilters(fetchOf(t, source.ClassFilters, "nocoin", testLicence, t0.Add(time.Hour), hosts("a", 95)+hosts("b", 5)))
	acc := r.acceptedOf("nocoin")
	if acc == nil || acc.Sample != nil {
		t.Fatalf("setup: accepted %+v, want a row with no sample", acc)
	}
	if s := string(acc.Counts); !strings.Contains(s, `"added":5`) || !strings.Contains(s, `"removed":5`) {
		t.Errorf("an accepted compared revision: counts %s, want added 5 and removed 5", s)
	}

	// The same names under another licence text: held for the licence alone, and compared, so both counts are written as 0.
	r.db.now = t0.Add(2 * time.Hour)
	r.importFilters(fetchOf(t, source.ClassFilters, "nocoin", "A different licence", t0.Add(2*time.Hour), hosts("a", 95)+hosts("b", 5)))
	h := r.heldOf("nocoin")
	if h == nil || !slices.Equal(h.Reasons, []string{reasonLicence}) {
		t.Fatalf("held %+v, want one row held for [licence] alone", h)
	}
	if s := string(h.Counts); !strings.Contains(s, `"added":0`) || !strings.Contains(s, `"removed":0`) {
		t.Errorf("a licence hold with no name changed: counts %s, want written added 0 and removed 0", s)
	}
	m := countsMap(t, h)
	if v, ok := m["added"].(float64); !ok || v != 0 {
		t.Errorf("counts.added = %v, want a written 0", m["added"])
	}
	if v, ok := m["removed"].(float64); !ok || v != 0 {
		t.Errorf("counts.removed = %v, want a written 0", m["removed"])
	}
}

// A geosite export held with churn is a compared revision too (6.8 item 6): its counts are those of the key sets (rules, not names), and, since an export's
// rules are not names a person reads, its sample names nothing. The first revision has to be inside `expect` (50,000 to 5,000,000), so the lists are that big.
//
// Mutations: the counts written only on a path that has a sample list (the export's sample has none): added and removed missing; the counts made plain
// int64 with omitempty: still there here (they are not 0), so this case is not what catches that one (the licence test above is).
func TestAGeositeExportHeldWithChurnAnswersItsKeySetCounts(t *testing.T) {
	r := newRigWith(t, baseMap(), "geosite")
	const n, moved = 60000, 20000
	r.importFilters(fetchOf(t, source.ClassFilters, "geosite", testLicence, t0, exportOf(exportList{"category-x", "x", 0, n})))
	acc := r.acceptedOf("geosite")
	if acc == nil {
		t.Fatalf("setup: the export was not accepted: held %+v, source %+v", r.heldOf("geosite"), r.db.sources["geosite"])
	}

	// 20,000 rules out and 20,000 in: 40,000 of 60,000 changed, past 30% and past 20 entries.
	r.db.now = t0.Add(time.Hour)
	r.importFilters(fetchOf(t, source.ClassFilters, "geosite", testLicence, t0.Add(time.Hour), exportOf(exportList{"category-x", "x", moved, n + moved})))
	h := r.heldOf("geosite")
	if h == nil || !slices.Equal(h.Reasons, []string{reasonChurn}) {
		t.Fatalf("held %+v, want one row held for [churn] alone", h)
	}
	m := countsMap(t, h)
	if v, ok := m["added"].(float64); !ok || v != moved {
		t.Errorf("counts.added = %v (%s), want %d", m["added"], h.Counts, moved)
	}
	if v, ok := m["removed"].(float64); !ok || v != moved {
		t.Errorf("counts.removed = %v (%s), want %d", m["removed"], h.Counts, moved)
	}
	// The export's rules are not names a person reads, so the name pass gives nothing; the sample is nil or `{}` (today `{}`) and the test does not pin
	// which. The route does not read either as 0 (6.8 item 6), so the counts above are the only number the page can show, and they are what is under test.
	if s := string(h.Sample); s != "" && s != "{}" && s != "null" {
		t.Errorf("the export's sample is %q, want nil or {}", s)
	}
}
