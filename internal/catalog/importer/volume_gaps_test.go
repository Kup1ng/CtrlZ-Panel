package importer

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/parse"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/source"
	"github.com/Kup1ng/CtrlZ-Panel/internal/updates"
)

// T-157, p6-catalog 6.3 and 17.4 ("a 90-entry list that becomes an HTML page or empty"): the volume rules on the path an import takes, over the fake
// database. The judge's own edges are in limits_nofiles_test.go and size_churn_edges_test.go; what these tests add is what happens to the rows.

// rowsSnapshot is what an import that must change nothing is compared by.
type rowsSnapshot struct {
	revs    []string
	current int64
	versns  int
}

func snapOf(r *rig) rowsSnapshot {
	var s rowsSnapshot
	for _, x := range r.db.revs {
		s.revs = append(s.revs, fmt.Sprintf("%s/%s/%s", x.ID, x.SourceID, x.State))
	}
	slices.Sort(s.revs)
	s.current, s.versns = currentOf(r.db), len(r.db.versions)
	return s
}

// A body with no entry is refused (`empty`) whatever the accepted revision is: it is a 100% drop that no size or churn rule may hold as a revision a
// person could accept, because accepting it would empty a table. The accepted revision, the revisions and the version stay as they were, the source
// is `failing` with last_error `empty` and one more failure, and the next good body is accepted again.
//
// Mutation: a checkScan that let an empty body through would hold it as size and churn (a held row appears and the outcome is held, not failed); one
// that refused it with another text fails the last_error assertion; one that wrote no failure leaves the counter at 0.
func TestAnEmptyBodyOfAnAcceptedListIsRefusedAndChangesNothing(t *testing.T) {
	r := newRig(t, baseMap())
	r.importFilters(fetchOf(t, source.ClassFilters, "nocoin", testLicence, t0, hosts("a", 90)))
	acc := r.acceptedOf("nocoin")
	if acc == nil {
		t.Fatal("setup: the 90-entry list was not accepted")
	}
	before := snapOf(r)

	r.db.now = t0.Add(time.Hour)
	res := r.importFilters(fetchOf(t, source.ClassFilters, "nocoin", testLicence, t0.Add(time.Hour), ""))
	if res.Outcome() != updates.OutcomeFailed || res.Code() != updates.CodeBadFile {
		t.Fatalf("an empty body: outcome %v code %q reason %q, want failed/bad_file", res.Outcome(), res.Code(), res.Reason())
	}
	row := r.db.sources["nocoin"]
	if row.State != stateFailing || row.Failures != 1 || row.LastError == nil || *row.LastError != lastErrEmpty {
		t.Errorf("source row: state %s failures %d last_error %v, want failing, 1, empty", row.State, row.Failures, row.LastError)
	}
	if got := r.acceptedOf("nocoin"); got == nil || got.ID != acc.ID {
		t.Errorf("the accepted revision changed")
	}
	if h := r.heldOf("nocoin"); h != nil {
		t.Errorf("an empty body was held for a person (%v) instead of refused", h.Reasons)
	}
	if after := snapOf(r); !slices.Equal(before.revs, after.revs) || before.current != after.current || before.versns != after.versns {
		t.Errorf("an empty body changed rows: %+v -> %+v", before, after)
	}

	// The failure is not a freeze: the next good body is accepted and the source is ok again.
	r.db.now = t0.Add(2 * time.Hour)
	res = r.importFilters(fetchOf(t, source.ClassFilters, "nocoin", testLicence, t0.Add(2*time.Hour), hosts("a", 85)+hosts("c", 5)))
	if res.Outcome() != updates.OutcomeActivated {
		t.Fatalf("a good body after the refusal: outcome %v reason %q", res.Outcome(), res.Reason())
	}
	if row := r.db.sources["nocoin"]; row.State != stateOK || row.Failures != 0 {
		t.Errorf("after a good body: state %s failures %d", row.State, row.Failures)
	}
}

// A 90-entry list that becomes an HTML page (17.4): every line of the page that is not a name is a bad line, so `parse_rate` holds it, and so do `size`
// and `churn`, because the three names of the page that do parse are 87 fewer than the accepted list. The spec says a revision is held "with every
// reason that applies", so the test pins all three and not parse_rate alone, and pins that the accepted revision keeps serving.
//
// Mutation: deleting `if next.stats.ParseFails() { add(reasonParseRate) }` in judge leaves [churn size]; holding the page for size alone does the same.
func TestAnHTMLPageInPlaceOfAListIsHeldForItsParseRate(t *testing.T) {
	r := newRig(t, baseMap())
	r.importFilters(fetchOf(t, source.ClassFilters, "nocoin", testLicence, t0, hosts("a", 90)))
	acc := r.acceptedOf("nocoin")
	cur := currentOf(r.db)

	var page strings.Builder
	for i := 0; i < 90; i++ {
		// One token a line: in a hosts file a line of two tokens whose first is no address is a rule that is dropped, and only a line of one token is bad.
		fmt.Fprintf(&page, "<tr><td>row%d</td></tr>\n", i)
	}
	// Three lines that happen to read as hosts entries, as a real page's text sometimes does.
	page.WriteString(hosts("a", 3))
	r.db.now = t0.Add(time.Hour)
	res := r.importFilters(fetchOf(t, source.ClassFilters, "nocoin", testLicence, t0.Add(time.Hour), page.String()))
	if res.Outcome() != updates.OutcomeHeld {
		t.Fatalf("an HTML page: outcome %v code %q reason %q, want held", res.Outcome(), res.Code(), res.Reason())
	}
	h := r.heldOf("nocoin")
	if h == nil {
		t.Fatalf("the page was not held")
	}
	got := slices.Clone(h.Reasons)
	slices.Sort(got)
	if want := []string{reasonChurn, reasonParseRate, reasonSize}; !slices.Equal(got, want) {
		t.Errorf("reasons %v, want %v", got, want)
	}
	if a := r.acceptedOf("nocoin"); a == nil || a.ID != acc.ID {
		t.Errorf("the accepted revision does not keep serving")
	}
	if currentOf(r.db) != cur {
		t.Errorf("a version was released for a held page")
	}
}

// The edges of `parse_rate` (6.3: more than 1% AND more than 5 of the lines), through judge, for a first revision and for one that has an accepted
// revision. 1% of 600 lines is exactly 6, so 6 bad lines of 600 pass and 7 hold; 5 bad lines never hold; 1% of 1000 is 10, so 10 pass and 11 hold. The
// accepted revision and the new one have the same entries, so no other reason hides behind the one under test.
//
// Mutation: deleting the ParseFails line of judge fails every "holds" row; dropping the "more than 5" half (Bad > 5) fails "5 of 100" in Stats, and
// reading ">= 1%" fails "6 of 600" and "10 of 1000".
func TestParseRateIsJudgedAtItsEdges(t *testing.T) {
	reg, err := source.Load()
	if err != nil {
		t.Fatal(err)
	}
	src, ok := reg.Get("nocoin")
	if !ok {
		t.Fatal("no nocoin")
	}
	c := &Catalog{}
	yesterday := parse.Stamps{Version: t0.Add(-48 * 3600e9), Modified: t0.Add(-48 * 3600e9)}
	today := parse.Stamps{Version: t0.Add(-3600e9), Modified: t0.Add(-3600e9)}
	for _, tc := range []struct {
		name       string
		bad, lines int64
		holds      bool
	}{
		{"5 bad of 100 lines", 5, 100, false},
		{"6 bad of 100 lines", 6, 100, true},
		{"6 bad of 600 lines, exactly 1%", 6, 600, false},
		{"7 bad of 600 lines", 7, 600, true},
		{"10 bad of 1000 lines, exactly 1%", 10, 1000, false},
		{"11 bad of 1000 lines", 11, 1000, true},
		{"no bad line", 0, 1000, false},
	} {
		next := &scanned{keys: seqKeys(1, 100), stamps: today, same: true}
		next.stats.Bad, next.stats.Lines = tc.bad, tc.lines
		// First revision.
		got, err := c.judge(decideIn{src: src}, next, loaded{}, nil, t0)
		if err != nil {
			t.Fatal(err)
		}
		if has := slices.Contains(got, reasonParseRate); has != tc.holds {
			t.Errorf("%s, first revision: reasons %v, parse_rate held = %v want %v", tc.name, got, has, tc.holds)
		}
		// An accepted revision with files and the same entries.
		keys := seqKeys(1, 100)
		acc := loaded{has: true, files: true, keys: keys, stamp: yesterday, c: counts{Entries: 100}}
		got, err = c.judge(decideIn{src: src}, next, acc, &scanned{keys: keys, stamps: yesterday}, t0)
		if err != nil {
			t.Fatal(err)
		}
		if tc.holds && !slices.Equal(got, []string{reasonParseRate}) {
			t.Errorf("%s, accepted revision: reasons %v, want [parse_rate] alone", tc.name, got)
		}
		if !tc.holds && len(got) != 0 {
			t.Errorf("%s, accepted revision: reasons %v, want none", tc.name, got)
		}
	}
}

// decodeSample reads the sample column of a held revision.
func decodeSample(t *testing.T, h *fakeRev) sample {
	t.Helper()
	var s sample
	if err := json.Unmarshal(h.Sample, &s); err != nil {
		t.Fatalf("the sample does not read: %v: %s", err, h.Sample)
	}
	return s
}

// A held filters revision carries a sample of at most 100 added and 100 removed names (6.3), from a second pass: the added names are the new body's, the
// removed ones the accepted body's, and the two lists are not swapped or mixed. 300 names are replaced by 300 others, so 300 of each changed and the
// sample is the cap.
//
// Mutations: no cap (all 300 each), an empty sample, the two lists swapped, or a sample of names that did not change each fail one assertion.
func TestAHeldRevisionCarriesACappedSampleOfTheChangedNames(t *testing.T) {
	r := newRig(t, baseMap())
	r.importFilters(fetchOf(t, source.ClassFilters, "nocoin", testLicence, t0, hosts("old", 300)))
	r.db.now = t0.Add(time.Hour)
	res := r.importFilters(fetchOf(t, source.ClassFilters, "nocoin", testLicence, t0.Add(time.Hour), hosts("new", 300)))
	if res.Outcome() != updates.OutcomeHeld {
		t.Fatalf("outcome %v reason %q", res.Outcome(), res.Reason())
	}
	h := r.heldOf("nocoin")
	if h == nil {
		t.Fatal("no held row")
	}
	s := decodeSample(t, h)
	if s.Truncated {
		t.Errorf("a sample of 200 short names was truncated")
	}
	if len(s.Added) != sampleMax || len(s.Removed) != sampleMax {
		t.Fatalf("sample sizes: %d added, %d removed, want %d each", len(s.Added), len(s.Removed), sampleMax)
	}
	for _, n := range s.Added {
		if !strings.HasPrefix(n, "new") {
			t.Errorf("added name %q is not from the new body", n)
		}
	}
	for _, n := range s.Removed {
		if !strings.HasPrefix(n, "old") {
			t.Errorf("removed name %q is not from the accepted body", n)
		}
	}
	if len(slices.Compact(slices.Sorted(slices.Values(s.Added)))) != len(s.Added) {
		t.Errorf("the added sample repeats a name")
	}
	// The counts carry the real numbers, beyond the cut of the sample (R1-A1). Fails on counts written only for the three sources a person puts back (the
	// route would then show 100), or on a count taken from the sample's length.
	cn := parseCounts(h.Counts)
	if cn.Added == nil || *cn.Added != 300 || cn.Removed == nil || *cn.Removed != 300 {
		t.Errorf("counts of a 300 for 300 churn: added %v removed %v, want 300 each", cn.Added, cn.Removed)
	}
	if cn.Leaves != nil || cn.Lacks != nil {
		t.Errorf("a hagezi-class source got a never-proxied number: leaves %v lacks %v", cn.Leaves, cn.Lacks)
	}
}

// A sample too big for its column (64 KiB; the importer keeps 60) is replaced by the counts alone with the mark, and the revision is still held: the
// second pass can shrink a sample and can never fail the run. A second pass that finds nothing (the accepted files are gone) gives a held revision with
// a sample of nothing, again with no failure. The names are made long by hand, because canonical names are too short to fill the column (200 names of
// 253 bytes are 51 KB).
//
// Mutation: dropping the `len(b) > sampleBytes` branch leaves the long sample in; dropping Truncated leaves the mark out.
func TestASampleTooBigForItsColumnIsTruncatedAndNeverFailsTheRun(t *testing.T) {
	r := newRig(t, baseMap())
	nocoin, _ := r.reg.Get("nocoin")
	next := &scanned{keys: seqKeys(1, 150), sha: []byte("n")}
	cmp := &scanned{keys: seqKeys(1000, 150), sha: []byte("o")}
	long := func(_ context.Context, want map[uint64]struct{}) []string {
		out := make([]string, 0, len(want))
		for range want {
			out = append(out, strings.Repeat("x", 800))
		}
		return out
	}
	b := r.cat.sampleOf(context.Background(), nocoin, decideIn{src: nocoin, names: long}, next, cmp)
	var s sample
	if err := json.Unmarshal(b, &s); err != nil {
		t.Fatalf("the truncated sample does not read: %v", err)
	}
	if !s.Truncated || s.Added != nil || s.Removed != nil {
		t.Errorf("a sample of %d bytes: truncated %v, added %d, removed %d, want the mark and no names", len(b), s.Truncated, len(s.Added), len(s.Removed))
	}
	if len(b) > sampleBytes {
		t.Errorf("the stored sample is %d bytes, above the %d of its column", len(b), sampleBytes)
	}

	// The same pass with a names function that finds nothing (a failed read) is a sample with no names, not an error and not the mark.
	none := func(context.Context, map[uint64]struct{}) []string { return nil }
	b = r.cat.sampleOf(context.Background(), nocoin, decideIn{src: nocoin, names: none}, next, cmp)
	s = sample{}
	if err := json.Unmarshal(b, &s); err != nil || s.Truncated || len(s.Added)+len(s.Removed) != 0 {
		t.Errorf("a pass that found nothing: %s (%v)", b, err)
	}
	// And with nothing to compare with there is no sample at all.
	if b := r.cat.sampleOf(context.Background(), nocoin, decideIn{src: nocoin, names: long}, next, nil); b != nil {
		t.Errorf("a sample with no compared files: %s", b)
	}
}

// exportOf writes a geosite export of the lists given: each list is a name and the rules `domain:<prefix><i>.example` for i in [from, to).
type exportList struct {
	name     string
	prefix   string
	from, to int
}

func exportOf(lists ...exportList) string {
	var b strings.Builder
	b.WriteString("lists:\n")
	for _, l := range lists {
		fmt.Fprintf(&b, "  - name: %s\n    length: %d\n", l.name, l.to-l.from)
		if l.to == l.from {
			b.WriteString("    rules: []\n")
			continue
		}
		b.WriteString("    rules:\n")
		for i := l.from; i < l.to; i++ {
			fmt.Fprintf(&b, "      - domain:%s%d.example\n", l.prefix, i)
		}
	}
	return b.String()
}

// geosite/category-ir is a cut of the export judged as a revision of its own, with the tighter limits of 5% removed and 10% added (6.3, 5.4), and a cut
// that is emptied inside an export that is otherwise whole is refused (`empty`) without touching the others (17.4). Three exports go through Import:
//
//  1. category-ir with 1,000 names and category-games with 100: both accepted;
//  2. category-ir without its first 51 names, category-games the same: category-ir is held for `churn` alone (5.1% removed, past the 5% of its limits and
//     far under the 30% a cut without the limit would need), and category-games, whose list did not change though the export's digest did, is accepted;
//  3. category-ir with no rule, category-games the same: category-ir is refused `empty` and keeps its accepted revision and the held one of step 2,
//     and category-games is untouched by it.
//
// Mutations: scanning a cut with the parent's counts, or judging it without its own Limits, accepts step 2's category-ir (a first-revision-only
// judgement); a cut whose hold leaks into the others holds category-games in step 2; an emptied cut let through accepts step 3's category-ir as a
// revision of 0 entries.
func TestAGeositeCutIsJudgedOnItsOwnThroughImport(t *testing.T) {
	r := newRigWith(t, baseMap(), "geosite")
	const ir, games = "geosite/category-ir", "geosite/category-games"
	imp := func(at time.Time, e string) {
		t.Helper()
		r.db.now = at
		r.importFilters(fetchOf(t, source.ClassFilters, "geosite", testLicence, at, e))
	}
	gamesList := exportList{"category-games", "g", 0, 100}

	imp(t0, exportOf(exportList{"category-ir", "ir", 0, 1000}, gamesList))
	irAcc, gamesAcc := r.acceptedOf(ir), r.acceptedOf(games)
	if irAcc == nil || gamesAcc == nil {
		t.Fatalf("setup: category-ir accepted %v, category-games accepted %v (sources: ir %+v)", irAcc != nil, gamesAcc != nil, r.db.sources[ir])
	}

	// 51 of 1,000 removed: 5.1%.
	imp(t0.Add(time.Hour), exportOf(exportList{"category-ir", "ir", 51, 1000}, gamesList))
	h := r.heldOf(ir)
	if h == nil || !slices.Equal(h.Reasons, []string{reasonChurn}) {
		t.Fatalf("category-ir after 51 removed: held %+v, want a row held for [churn]", h)
	}
	if a := r.acceptedOf(ir); a == nil || a.ID != irAcc.ID {
		t.Errorf("category-ir: the accepted revision changed under a hold")
	}
	if r.heldOf(games) != nil {
		t.Errorf("the hold of category-ir leaked into category-games: %v", r.heldOf(games).Reasons)
	}
	if a := r.acceptedOf(games); a == nil || a.ID == gamesAcc.ID {
		t.Errorf("category-games was not accepted as a new revision of the new export (the digest of a cut is the export's)")
	}
	if got := r.db.sources[ir].State; got != stateHeld {
		t.Errorf("category-ir source state %s, want held", got)
	}
	// 50 of 1,000 would have passed: the limit is strict. Checked on a second rig so the held row above is not in the way.
	r2 := newRigWith(t, baseMap(), "geosite")
	r2.importFilters(fetchOf(t, source.ClassFilters, "geosite", testLicence, t0, exportOf(exportList{"category-ir", "ir", 0, 1000}, gamesList)))
	r2.db.now = t0.Add(time.Hour)
	r2.importFilters(fetchOf(t, source.ClassFilters, "geosite", testLicence, t0.Add(time.Hour), exportOf(exportList{"category-ir", "ir", 50, 1000}, gamesList)))
	if r2.heldOf(ir) != nil {
		t.Errorf("category-ir with 50 of 1,000 removed was held")
	}

	// Emptied inside an export that is otherwise whole.
	imp(t0.Add(2*time.Hour), exportOf(exportList{"category-ir", "ir", 0, 0}, gamesList))
	row := r.db.sources[ir]
	if row.State != stateFailing || row.LastError == nil || *row.LastError != lastErrEmpty || row.Failures != 1 {
		t.Errorf("an emptied category-ir: state %s failures %d last_error %v, want failing, 1, empty", row.State, row.Failures, row.LastError)
	}
	if a := r.acceptedOf(ir); a == nil || a.ID != irAcc.ID {
		t.Errorf("an emptied category-ir changed its accepted revision")
	}
	if hh := r.heldOf(ir); hh == nil || hh.ID != h.ID {
		t.Errorf("an emptied category-ir changed the held revision of step 2")
	}
	if r.db.sources[games].State != stateOK || r.heldOf(games) != nil {
		t.Errorf("category-games was touched by the emptied cut: state %s", r.db.sources[games].State)
	}
}
