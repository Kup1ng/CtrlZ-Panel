package importer

import (
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/source"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
	"github.com/Kup1ng/CtrlZ-Panel/internal/updates"
)

// T-157 (gaps A and B), p6-catalog 6.3 and 6.8: an `uncompared` hold of bootmortis or geosite/category-ir carries `counts.lacks`, the import rows of the
// never-proxied list that neither the new body nor the other import source's accepted revision gives. The tests drive Import with the accepted raw files
// really removed from the disk (Disk.RemoveRaw), the case the hand-built `loaded{files: false}` of limits_nofiles_test.go only imitates.

// lacksNames is n names `<prefix><i>.com`, i from 0.
func lacksNames(prefix string, n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = fmt.Sprintf("%s%04d.com", prefix, i)
	}
	return out
}

// lacksFetch is the directory a fetch of the source leaves for a body of these names: a list of plain names for bootmortis, a geosite export holding one list
// (category-ir) for the cut.
func lacksFetch(t *testing.T, id string, at time.Time, ns []string) fstest.MapFS {
	t.Helper()
	if id == sourceBootmortis {
		return fetchOf(t, source.ClassServices, id, testLicence, at, strings.Join(ns, "\n")+"\n")
	}
	var b strings.Builder
	fmt.Fprintf(&b, "lists:\n  - name: category-ir\n    length: %d\n    rules:\n", len(ns))
	for _, n := range ns {
		b.WriteString("      - domain:" + n + "\n")
	}
	return fetchOf(t, source.ClassFilters, "geosite", testLicence, at, b.String())
}

// lacksImport imports the body of one of the two sources.
func (r *rig) lacksImport(id string, at time.Time, ns []string) {
	r.t.Helper()
	r.db.now = at
	dir := lacksFetch(r.t, id, at, ns)
	class := source.ClassFilters
	if id == sourceBootmortis {
		class = source.ClassServices
	}
	res, err := r.cat.Importer(class).Import(r.t.Context(), dir, nil, updates.OriginOnline)
	if err != nil {
		r.t.Fatalf("import %s: %v (%v)", id, err, res)
	}
}

// removeAcceptedFiles takes the raw files of the accepted revision of a source from the disk, as a lost volume would.
func (r *rig) removeAcceptedFiles(id string) {
	r.t.Helper()
	acc := r.acceptedOf(id)
	if acc == nil {
		r.t.Fatalf("setup: %s has no accepted revision", id)
	}
	src, _ := r.reg.Get(id)
	if err := r.cat.cfg.Disk.RemoveRaw(r.cat.filesDir(src), acc.SHA256); err != nil {
		r.t.Fatal(err)
	}
	if r.cat.hasFiles(src, acc.SHA256) {
		r.t.Fatalf("setup: %s still has its files", id)
	}
}

func countsMap(t *testing.T, rev *fakeRev) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(rev.Counts, &m); err != nil {
		t.Fatalf("counts %q: %v", rev.Counts, err)
	}
	return m
}

// The list in force and the bodies, by name:
//
//	old body of the tested source:   a0000..a0999            (accepted, its files then removed)
//	new body of the tested source:   a0000..a0948, www.wonly.com, n0000..n0049   (1,000 entries: no size reason hides the one under test)
//	accepted body of the other:      o0000..o0999
//
// Import rows in force, and what each one is for:
//
//	a0000..a0004   the new body gives them
//	wonly.com      the new body gives it only as www. of a registrable name (ClassifyImport turns www.wonly.com into the row wonly.com)
//	o0000..o0002   only the other source's accepted revision gives them
//	a0990, a0991, gone1.com, gone2.net   neither gives them: the old body's alone and rows nobody gives: 4 rows an accept would take away
//	keep.com       origin base, which an import accept never takes away
func lacksWorld(t *testing.T, tested string) (r *rig, newBody []string) {
	t.Helper()
	other := sourceCategoryIR
	if tested == sourceCategoryIR {
		other = sourceBootmortis
	}
	r = newRigWith(t, baseMap(), "bootmortis", "geosite")
	r.lacksImport(other, t0, lacksNames("o", 1000))
	r.lacksImport(tested, t0, lacksNames("a", 1000))
	if r.acceptedOf(other) == nil || r.acceptedOf(tested) == nil {
		t.Fatalf("setup: %s accepted %v, %s accepted %v", other, r.acceptedOf(other) != nil, tested, r.acceptedOf(tested) != nil)
	}
	// The first builds may have written rows; the list in force is the one under test.
	r.db.noredir = map[string]store.CatalogNoRedirect{}
	put := func(origin string, patterns ...string) {
		for _, p := range patterns {
			r.db.noredir[p] = store.CatalogNoRedirect{Pattern: p, Scope: "domain", Origin: origin}
		}
	}
	put("import", lacksNames("a", 5)...)
	put("import", "wonly.com")
	put("import", lacksNames("o", 3)...)
	put("import", "a0990.com", "a0991.com", "gone1.com", "gone2.net")
	put("base", "keep.com")
	put("admin", "adminrow.com") // not an import row either

	newBody = append(newBody, lacksNames("a", 949)...)
	newBody = append(newBody, "www.wonly.com")
	newBody = append(newBody, lacksNames("n", 50)...)
	return r, newBody
}

// Mutations, each failing the assertion beside it:
//   - `lacks` written only when cmp != nil (the compared path): no `lacks` key on a hold, which has no cmp;
//   - the other source's accepted revision not subtracted: 7 instead of 4 (o0000..o0002 counted);
//   - ClassifyImport left out, names matched as they are: 5 (wonly.com counted, since the body only has www.wonly.com);
//   - the origin filter dropped: 6 (the base and admin rows counted);
//   - the other source's files missing taken as "gives nothing": a number where there must be none (the second half).
func TestUncomparedHoldCarriesTheNeverProxiedRowsItLacks(t *testing.T) {
	for _, tested := range []string{sourceBootmortis, sourceCategoryIR} {
		t.Run(tested, func(t *testing.T) {
			r, body := lacksWorld(t, tested)
			other := sourceCategoryIR
			if tested == sourceCategoryIR {
				other = sourceBootmortis
			}
			r.removeAcceptedFiles(tested)
			acc := r.acceptedOf(tested)

			r.lacksImport(tested, t0.Add(time.Hour), body)
			h := r.heldOf(tested)
			if h == nil {
				t.Fatalf("the body of %s was not held: sources %+v", tested, r.db.sources[tested])
			}
			if !slices.Equal(h.Reasons, []string{reasonUncompared}) {
				t.Fatalf("reasons %v, want [uncompared] alone", h.Reasons)
			}
			if h.Sample != nil {
				t.Errorf("an uncompared hold has a sample: %s", h.Sample)
			}
			if a := r.acceptedOf(tested); a == nil || a.ID != acc.ID {
				t.Errorf("the accepted revision changed under a hold")
			}
			m := countsMap(t, h)
			if got, ok := m["lacks"].(float64); !ok || got != 4 {
				t.Errorf("counts.lacks = %v (%s), want 4: a0990, a0991, gone1.com, gone2.net", m["lacks"], h.Counts)
			}
			// Unknown, not zero: nothing compared the two bodies, so no count of names added is written.
			if _, ok := m["added"]; ok {
				t.Errorf("an uncompared hold wrote counts.added: %s", h.Counts)
			}
			// Same for the names removed (spec 6.8 item 6: both counts are unknown on this path). Mutation: "Removed written on the uncompared path"
			// (a zero here would make the route answer removed_count 0 for a body nobody compared).
			if _, ok := m["removed"]; ok {
				t.Errorf("an uncompared hold wrote counts.removed: %s", h.Counts)
			}

			// The other source's accepted files are gone too: the number cannot be made, and the key stays out (unknown, never 0).
			r.removeAcceptedFiles(other)
			body2 := slices.Clone(body)
			body2[len(body2)-1] = "n9999.com" // other content, so the held row is replaced and judged again
			r.lacksImport(tested, t0.Add(2*time.Hour), body2)
			h2 := r.heldOf(tested)
			if h2 == nil || h2.ID == h.ID {
				t.Fatalf("the newer body did not replace the held one: %+v", h2)
			}
			if !slices.Equal(h2.Reasons, []string{reasonUncompared}) {
				t.Fatalf("second hold: reasons %v, want [uncompared]", h2.Reasons)
			}
			if _, ok := countsMap(t, h2)["lacks"]; ok {
				t.Errorf("lacks written with the other source's files gone: %s", h2.Counts)
			}
			// Mutation: "Removed written on the uncompared path", second hold.
			if _, ok := countsMap(t, h2)["removed"]; ok {
				t.Errorf("second uncompared hold wrote counts.removed: %s", h2.Counts)
			}
		})
	}
}

// With no accepted revision of the other source its patterns are none, and an empty list gives 0 (a number, not unknown).
//
// Mutations: no accepted revision of the other source taken as a failed pass (no key); an empty list taken as unknown.
func TestUncomparedHoldWithNoOtherSourceAndAnEmptyList(t *testing.T) {
	r := newRigWith(t, baseMap(), "bootmortis", "geosite")
	r.lacksImport(sourceBootmortis, t0, lacksNames("a", 1000))
	r.removeAcceptedFiles(sourceBootmortis)
	r.db.noredir = map[string]store.CatalogNoRedirect{}
	body := append(lacksNames("a", 949), lacksNames("n", 51)...)
	r.lacksImport(sourceBootmortis, t0.Add(time.Hour), body)
	h := r.heldOf(sourceBootmortis)
	if h == nil || !slices.Equal(h.Reasons, []string{reasonUncompared}) {
		t.Fatalf("held %+v", h)
	}
	if got, ok := countsMap(t, h)["lacks"].(float64); !ok || got != 0 {
		t.Errorf("counts.lacks = %v (%s), want 0", countsMap(t, h)["lacks"], h.Counts)
	}
	// A row the new body does not give is counted when there is no other source to give it.
	r.db.noredir["a0999.com"] = store.CatalogNoRedirect{Pattern: "a0999.com", Scope: "domain", Origin: "import"}
	body[0] = "m0000.com"
	r.lacksImport(sourceBootmortis, t0.Add(2*time.Hour), body)
	if got, ok := countsMap(t, r.heldOf(sourceBootmortis))["lacks"].(float64); !ok || got != 1 {
		t.Errorf("counts.lacks = %v, want 1", countsMap(t, r.heldOf(sourceBootmortis))["lacks"])
	}
}

// A body that is the digest of a `previous` revision and is judged again (6.8 item 4): the row takes the new counts with its new state, so a held row shows
// this judgement's `lacks` and not the `leaves` it got when it was demoted.
//
// Mutation: install without CatalogRevisionCountsSet on the previous row: the row keeps `leaves` and has no `lacks`.
func TestAPreviousRowThatIsHeldAgainTakesTheNewCounts(t *testing.T) {
	r := newRigWith(t, baseMap(), "bootmortis", "geosite")
	a := lacksNames("a", 1000)
	b := append(slices.Clone(a), lacksNames("b", 50)...)
	r.lacksImport(sourceBootmortis, t0, a)
	first := r.acceptedOf(sourceBootmortis)
	r.lacksImport(sourceBootmortis, t0.Add(time.Hour), b)
	second := r.acceptedOf(sourceBootmortis)
	if second == nil || second.ID == first.ID || first.State != revPrevious {
		t.Fatalf("setup: the second body was not accepted over the first (first %s)", first.State)
	}
	if _, ok := countsMap(t, first)["leaves"]; !ok {
		t.Fatalf("setup: the demoted row has no leaves: %s", first.Counts)
	}
	r.removeAcceptedFiles(sourceBootmortis) // the accepted one is `second`
	r.db.noredir = map[string]store.CatalogNoRedirect{"b0001.com": {Pattern: "b0001.com", Scope: "domain", Origin: "import"}}
	// The row was held once with a sample and accepted by a person before it became previous: it still holds that sample. The shape is what
	// an earlier hold writes; the test needs only that something is there to be cleared.
	first.Sample = []byte(`{"added":["old-hold.com"],"removed":["old-gone.com"]}`)

	r.lacksImport(sourceBootmortis, t0.Add(2*time.Hour), a) // the digest of the previous row
	if first.State != revHeld || !slices.Equal(first.Reasons, []string{reasonUncompared}) {
		t.Fatalf("the previous row is %s %v, want held [uncompared]", first.State, first.Reasons)
	}
	m := countsMap(t, first)
	if _, ok := m["leaves"]; ok {
		t.Errorf("the held row keeps the leaves of its time as previous: %s", first.Counts)
	}
	if got, ok := m["lacks"].(float64); !ok || got != 1 {
		t.Errorf("counts.lacks = %v, want 1 (b0001.com): %s", m["lacks"], first.Counts)
	}
	// Mutation: install without CatalogRevisionSampleSet on the previous row (R2-1): the uncompared hold keeps the sample of the earlier hold.
	if first.Sample != nil {
		t.Errorf("the uncompared re-hold keeps the sample of its earlier hold: %s", first.Sample)
	}
}

// garbleAcceptedFiles puts files under the accepted revision of a source that are all there (hasFiles is true) and that no reader can parse: a disk
// that kept the names and lost the bytes.
func (r *rig) garbleAcceptedFiles(id string) {
	r.t.Helper()
	acc := r.acceptedOf(id)
	if acc == nil {
		r.t.Fatalf("setup: %s has no accepted revision", id)
	}
	src, _ := r.reg.Get(id)
	r.removeAcceptedFiles(id)
	junk := func() (io.ReadCloser, error) {
		return io.NopCloser(strings.NewReader("this is not a gzip stream")), nil
	}
	var files []RawFile
	for _, n := range r.cat.fileNamesOf(src) {
		files = append(files, RawFile{Name: n, Src: junk})
	}
	if err := r.cat.cfg.Disk.PutRaw(r.cat.filesDir(src), acc.SHA256, files); err != nil {
		r.t.Fatal(err)
	}
	if !r.cat.hasFiles(src, acc.SHA256) {
		r.t.Fatalf("setup: %s has no files after the garbled ones were put", id)
	}
}

func otherImportSource(tested string) string {
	if tested == sourceCategoryIR {
		return sourceBootmortis
	}
	return sourceCategoryIR
}

// 6.8 item 1: the other import source's accepted revision counts whether that source is switched on or off. A switch that took its patterns out would
// push the number up (o0000..o0002 would count) for a person deciding an accept.
//
// Mutation: an `Enabled` filter on the other source in lacksOf: 7 instead of 4, in both parametrisations.
func TestLacksCountsTheOtherSourceWhetherItIsOnOrOff(t *testing.T) {
	for _, tested := range []string{sourceBootmortis, sourceCategoryIR} {
		t.Run(tested, func(t *testing.T) {
			r, body := lacksWorld(t, tested)
			other := otherImportSource(tested)
			r.removeAcceptedFiles(tested)
			r.db.sources[other].Enabled = false
			r.lacksImport(tested, t0.Add(time.Hour), body)
			h := r.heldOf(tested)
			if h == nil || !slices.Equal(h.Reasons, []string{reasonUncompared}) {
				t.Fatalf("held %+v, want one held [uncompared]", h)
			}
			if got, ok := countsMap(t, h)["lacks"].(float64); !ok || got != 4 {
				t.Errorf("counts.lacks = %v (%s) with %s switched off, want 4", countsMap(t, h)["lacks"], h.Counts, other)
			}
		})
	}
}

// 6.8 item 3: a pass that cannot parse gives no key, and the hold stands with its reasons. The other source's files are all there but are not a gzip
// stream; a count made from what could be read would be too high (the 3 rows only that source gives would count as lacking, so 7), and a zero would
// hide the loss.
//
// Mutation: a parse error of the other source's pass taken as "gives nothing": counts.lacks = 7 appears.
func TestLacksIsUnknownWhenTheOtherSourcesFilesDoNotParse(t *testing.T) {
	for _, tested := range []string{sourceBootmortis, sourceCategoryIR} {
		t.Run(tested, func(t *testing.T) {
			r, body := lacksWorld(t, tested)
			r.removeAcceptedFiles(tested)
			r.garbleAcceptedFiles(otherImportSource(tested))
			r.lacksImport(tested, t0.Add(time.Hour), body)
			h := r.heldOf(tested)
			if h == nil || !slices.Equal(h.Reasons, []string{reasonUncompared}) {
				t.Fatalf("held %+v, want one held [uncompared]: an unreadable other source must not change the hold", h)
			}
			if v, ok := countsMap(t, h)["lacks"]; ok {
				t.Errorf("counts.lacks = %v written with the other source's files unparseable: %s", v, h.Counts)
			}
		})
	}
}

// 6.8 item 1 and 6.3: `lacks` is written for a revision held with `uncompared` and for no other: not for an accepted row, not for a churn hold that has
// its files to compare, and it is written when `uncompared` comes with another reason (size).
//
// Mutations: the `uncompared` half of the guard deleted: lacksOf runs for every accepted or churn-held bootmortis and category-ir row, and the first two
// checks fail (a key on an accepted row and on a churn hold); the guard made `reasons == [uncompared]`: the third fails.
func TestLacksIsWrittenForAnUncomparedHoldAndForNoOtherRow(t *testing.T) {
	for _, tested := range []string{sourceBootmortis, sourceCategoryIR} {
		t.Run(tested, func(t *testing.T) {
			r, _ := lacksWorld(t, tested)
			base := lacksNames("a", 1000)

			// 2% of the names replaced, files present: accepted, compared, with no `lacks`.
			body2 := append(slices.Clone(base[:980]), lacksNames("m", 20)...)
			r.lacksImport(tested, t0.Add(time.Hour), body2)
			acc := r.acceptedOf(tested)
			if acc == nil || r.heldOf(tested) != nil {
				t.Fatalf("setup: the 2%% change was not accepted alone (held %+v)", r.heldOf(tested))
			}
			if v, ok := countsMap(t, acc)["lacks"]; ok {
				t.Errorf("an accepted row has counts.lacks = %v: %s", v, acc.Counts)
			}

			// 6% removed with the files present: held for churn, compared, with no `lacks`.
			r.lacksImport(tested, t0.Add(2*time.Hour), body2[60:])
			h := r.heldOf(tested)
			if h == nil || !slices.Contains(h.Reasons, reasonChurn) || slices.Contains(h.Reasons, reasonUncompared) {
				t.Fatalf("the 6%% removal: held %+v, want churn and no uncompared", h)
			}
			if v, ok := countsMap(t, h)["lacks"]; ok {
				t.Errorf("a churn hold has counts.lacks = %v: %s", v, h.Counts)
			}

			// The files gone and the body 31% over the stored count: uncompared with size, and the number is there.
			r.removeAcceptedFiles(tested)
			r.lacksImport(tested, t0.Add(3*time.Hour), append(slices.Clone(body2), lacksNames("z", 310)...))
			h = r.heldOf(tested)
			if h == nil || !slices.Contains(h.Reasons, reasonUncompared) || !slices.Contains(h.Reasons, reasonSize) {
				t.Fatalf("uncompared with size: held %+v, want both reasons", h)
			}
			if _, ok := countsMap(t, h)["lacks"].(float64); !ok {
				t.Errorf("an uncompared hold with a size reason has no counts.lacks: %s", h.Counts)
			}
		})
	}
}
