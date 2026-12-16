package importer

import (
	"context"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/Kup1ng/CtrlZ-Shared/gtable"
	"github.com/Kup1ng/CtrlZ-Shared/names"
	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/base"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/build"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/parse"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/source"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// baseWithServices is baseMap with its list of services replaced, so a test can drop one the first base had.
func baseWithServices(svcs ...string) fstest.MapFS {
	f := baseMap()
	f[base.FileServices] = &fstest.MapFile{Data: []byte("[" + strings.Join(svcs, ",") + "]")}
	return f
}

// wiresOf answers the wire ids a name has in the service table of the current version, read the way a node reads it.
func wiresOf(t *testing.T, r *rig, name string) []uint32 {
	t.Helper()
	cur := currentOf(r.db)
	for _, f := range r.db.files[cur] {
		if f.Kind != "service" {
			continue
		}
		data, err := r.cat.cfg.Disk.Open(f.Hash)
		if err != nil {
			t.Fatal(err)
		}
		tab, err := gtable.Open(data)
		if err != nil {
			t.Fatal(err)
		}
		n, err := names.ParseUser(name)
		if err != nil {
			t.Fatal(err)
		}
		var out []uint32
		tab.Services(names.SuffixKey(names.Hash64(tab.Key(), n.Wire())), func(w uint32) bool { out = append(out, w); return true })
		return out
	}
	t.Fatalf("version %d has no service table", cur)
	return nil
}

// dropBase makes `next` the accepted base through a person's decision, as a base that drops a service must be held (8.1) and then taken.
func dropBase(t *testing.T, r *rig, next fstest.MapFS) {
	t.Helper()
	ctx := context.Background()
	if _, err := r.cat.acceptBaseFS(ctx, next, originBundle, nil); err != nil {
		t.Fatal(err)
	}
	if held := r.heldOf(sourceBase); held != nil {
		if code, err := r.cat.decideRevision(ctx, ReqAccept, held.ID, uuid.New()); err != nil || code != "" {
			t.Fatalf("accept: %q %v", code, err)
		}
	}
	r.db.now = r.db.now.Add(2 * 3600e9)
	r.cat.lastHourly.Add(-2 * 3600 * 1e9)
	r.step()
}

// CT1-r1-1 and CT1-r1-5 (T-171): a service that a new base no longer lists is deprecated, and it still acts: its domains stay in the service table
// of the next version under its wire id, so a profile that blocks it keeps blocking. Before the fix the table was built from the base alone.
func TestServiceTheBaseDroppedStaysInTheServiceTable(t *testing.T) {
	r := newRig(t, baseMap())
	r.step()
	if got := wiresOf(t, r, "gmail.com"); !slices.Equal(got, []uint32{2}) {
		t.Fatalf("before the drop gmail.com has wire ids %v", got)
	}
	first := currentOf(r.db)
	dropBase(t, r, baseWithServices(
		svcJSON("google", 1, "tools", false, "google.com"),
		svcJSON("youtube", 3, "video", false, "youtube.com"),
		svcJSON("digikala", 4, "shop", true, "digikala.com", "digikala.ir"),
	))
	if currentOf(r.db) == first {
		t.Fatalf("the new base was not built")
	}
	if got := r.db.services["gmail"]; got.State != svcDeprecated || got.WireID != 2 {
		t.Errorf("gmail after the drop: %+v", got)
	}
	if _, ok := r.db.domains[domainKey{"gmail", "gmail.com"}]; !ok {
		t.Errorf("the dropped service lost its domain row")
	}
	if got := wiresOf(t, r, "gmail.com"); !slices.Equal(got, []uint32{2}) {
		t.Errorf("gmail.com after the drop has wire ids %v: a profile that blocks the service now blocks nothing", got)
	}
	if got := wiresOf(t, r, "youtube.com"); !slices.Equal(got, []uint32{3}) {
		t.Errorf("youtube.com has wire ids %v", got)
	}
}

// A domain that a listed service now owns is not kept by the dropped one: two owners would fail S3 and refuse the release for good.
func TestDroppedServiceGivesUpWhatAListedServiceOwns(t *testing.T) {
	r := newRig(t, baseMap())
	r.step()
	dropBase(t, r, baseWithServices(
		svcJSON("google", 1, "tools", false, "google.com"),
		svcJSON("mail2", 7, "tools", false, "gmail.com"),
		svcJSON("youtube", 3, "video", false, "youtube.com"),
		svcJSON("digikala", 4, "shop", true, "digikala.com", "digikala.ir"),
	))
	if got := r.db.services["gmail"]; got.State != svcDeprecated {
		t.Fatalf("gmail: %+v (the build was refused?) versions %+v", got, r.db.versions)
	}
	if got := wiresOf(t, r, "gmail.com"); !slices.Equal(got, []uint32{7}) {
		t.Errorf("gmail.com has wire ids %v, want the listed service's alone", got)
	}
	if _, ok := r.db.domains[domainKey{"gmail", "gmail.com"}]; ok {
		t.Errorf("the dropped service still holds a pattern that mail2 owns")
	}
}

// CT1-r1-3 (9.1 item 4): while one of the two import sources is off none of its rows leaves, also in the build that takes a revision a person decided.
func TestImportRowsStayWhileASourceIsOffWhoeverDecided(t *testing.T) {
	c := &Catalog{}
	s := &snapshot{sources: map[string]store.CatalogSource{
		sourceBootmortis: {ID: sourceBootmortis, Enabled: false},
		sourceCategoryIR: {ID: sourceCategoryIR, Enabled: true},
	}, accepted: map[string]store.CatalogRevision{sourceCategoryIR: {SHA256: []byte{1}}}, decided: map[string]bool{sourceCategoryIR: true}}
	if !c.importRowsStay(s, 5) {
		t.Errorf("a row left in the first build of a decided revision while bootmortis is off")
	}
	s.sources[sourceBootmortis] = store.CatalogSource{ID: sourceBootmortis, Enabled: true}
	if c.importRowsStay(s, 0) {
		t.Errorf("control: with both sources on, a decided revision ends the wait at once")
	}
}

// CT1-r1-4 (9.1 item 4): "two runs" are two runs of the import sources. A build over the same import revisions as the version in force counts for
// nothing, so a daily filter update cannot drop a row on unchanged data.
func TestMissingRunsCountOnlyNewImportRevisions(t *testing.T) {
	c := &Catalog{}
	same := inputsDoc{Sources: map[string]string{sourceBootmortis: "01", sourceCategoryIR: "02"}}
	s := &snapshot{
		sources: map[string]store.CatalogSource{sourceBootmortis: {Enabled: true}, sourceCategoryIR: {Enabled: true}},
		accepted: map[string]store.CatalogRevision{
			sourceBootmortis: {SHA256: []byte{1}}, sourceCategoryIR: {SHA256: []byte{2}},
		},
		decided:  map[string]bool{},
		versions: []store.CatalogVersion{{State: "current", Inputs: same.json()}},
	}
	if c.importRunAdvances(s) {
		t.Fatalf("the same import revisions are a new run")
	}
	// A row that has been missing for one run stays through any number of builds over the same revisions...
	if !c.importRowsStay(s, 1) {
		t.Errorf("a row missing for one run left on unchanged data")
	}
	// ...and leaves in the first build of a new import revision, which is its second run.
	s.accepted[sourceBootmortis] = store.CatalogRevision{SHA256: []byte{9}}
	if !c.importRunAdvances(s) || c.importRowsStay(s, 1) {
		t.Errorf("a new revision did not count as the second run")
	}
	if !c.importRowsStay(s, 0) {
		t.Errorf("a row missing for the first time left")
	}
}

// CT1-r1-2 (6.3 `range`): a revision that could take the never-proxied list over its limit of 14 is held, and one that cannot is not.
func TestRevisionThatCouldOverflowTheNeverProxiedListIsHeld(t *testing.T) {
	reg, err := source.Load()
	if err != nil {
		t.Fatal(err)
	}
	src, ok := reg.Get(sourceBootmortis)
	if !ok {
		t.Fatal("no bootmortis")
	}
	c := &Catalog{}
	yesterday := parse.Stamps{Version: t0.Add(-48 * 3600e9), Modified: t0.Add(-48 * 3600e9)}
	today := parse.Stamps{Version: t0.Add(-3600e9), Modified: t0.Add(-3600e9)}
	keys := seqKeys(1, 1000)
	acc := loaded{has: true, files: true, keys: keys, stamp: yesterday, c: counts{Entries: 1000}}
	// The same 1,000 names plus 50 new ones (1,050 entries, each charged as a row): far inside the 5% and 10% limits of the source, so only the size of the list can hold it.
	next := &scanned{keys: append(slices.Clone(keys), seqKeys(5000, 50)...), stamps: today, same: true}
	cmp := &scanned{keys: keys, stamps: yesterday}
	judge := func(rows int64) []string {
		t.Helper()
		got, err := c.judge(decideIn{src: src, listOthers: rows, listKnown: true}, next, acc, cmp, t0)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	if got := judge(source.MaxNoRedirect - 1050); len(got) != 0 {
		t.Errorf("a list that ends at exactly the limit was held for %v", got)
	}
	if got := judge(source.MaxNoRedirect - 1049); !slices.Equal(got, []string{reasonRange}) {
		t.Errorf("a list one row over the limit: %v, want range", got)
	}
}

// keptSnapshot is a stored service of origin base with the domains the test names, as the importer reads it before a build.
func keptSnapshot(iranian bool, domains ...store.CatalogServiceDomain) *snapshot {
	return &snapshot{
		services: []store.CatalogSvc{{Slug: "foo", WireID: 900, Category: "tools", NameEN: "Foo", Origin: "base", State: svcAvailable, Iranian: iranian}},
		domains:  map[string][]store.CatalogServiceDomain{"foo": domains},
	}
}

// CT1-r2-1 (9.1 item 3): a kept service keeps the stored origin of its import domains; an Iranian one has none, as its lists give no import rows.
func TestKeptServiceKeepsTheOriginOfItsImportDomains(t *testing.T) {
	stored := []store.CatalogServiceDomain{
		{Slug: "foo", Pattern: "a.example", Kind: "domain", Origin: "import"},
		{Slug: "foo", Pattern: "b.example", Kind: "domain", Origin: "base"},
	}
	k := keptServices(keptSnapshot(false, stored...), &base.Base{}, overrideSet{})
	if len(k.services) != 1 {
		t.Fatalf("kept services: %+v", k.services)
	}
	for _, d := range k.services[0].Domains {
		want := map[string]string{"a.example": "import", "b.example": "base"}[d.Pattern]
		if string(d.Origin) != want {
			t.Errorf("%s has origin %s, want %s", d.Pattern, d.Origin, want)
		}
	}
	k = keptServices(keptSnapshot(true, stored...), &base.Base{}, overrideSet{})
	if got := k.services[0].Domains; len(got) != 1 || got[0].Pattern != "b.example" {
		t.Errorf("an Iranian kept service has domains %+v, want the base one alone", got)
	}
}

// CT1-r2-5 (8.6, 9.1 item 1): the admin's `set` holds for a service the base dropped, in the build and in the row written back, so a service marked
// Iranian gives its non-.ir domains to the never-proxied list.
func TestAdminSetHoldsForAKeptService(t *testing.T) {
	yes, name, cat := true, "فو", "shop"
	set := map[string]ServiceValue{"foo": {Iranian: &yes, NameFA: &name, Category: &cat}}
	stored := store.CatalogServiceDomain{Slug: "foo", Pattern: "foo.example", Kind: "domain", Origin: "base"}
	k := keptServices(keptSnapshot(false, stored), &base.Base{}, overrideSet{set: set})
	if cs := k.services[0]; !cs.Iranian || cs.NameFA != name || !cs.NameFAReviewed || cs.Category != cat {
		t.Errorf("the kept service as the build reads it: %+v", cs)
	}
	desired := desiredServices(&build.Output{Services: []build.Service{{Service: k.services[0]}}}, overrideSet{set: set}, k.rows)
	if len(desired) != 1 || !desired[0].Iranian || desired[0].State != svcDeprecated || desired[0].NameFA != name || !desired[0].NameFAReviewed {
		t.Errorf("the row written back: %+v", desired)
	}
}

// CT1-r2-3 (9.1 item 4): the release writes the counter of a row the sources no longer give only when the build read a new import revision. Two builds
// over the same revisions (here forced, as a filter update or an override would cause) leave it as it was; if the release counted them, the next
// build of a new revision would drop the row after one real run.
func TestReleaseDoesNotCountABuildOverTheSameImportRevisions(t *testing.T) {
	r := newRig(t, baseMap())
	r.step()
	r.db.noredir["gone.example"] = store.CatalogNoRedirect{Pattern: "gone.example", Scope: "domain", Origin: "import"}
	for i := 0; i < 2; i++ {
		res, _, err := r.cat.maybeBuild(context.Background(), buildPlan{trigger: TriggerAdmin, force: true})
		if err != nil || res != builtReleased {
			t.Fatalf("build %d: %v %v", i, res, err)
		}
		row, ok := r.db.noredir["gone.example"]
		if !ok {
			t.Fatalf("build %d dropped a row that its sources stopped giving only once", i)
		}
		if row.MissingRuns != 0 {
			t.Fatalf("build %d over unchanged import revisions counted a run: missing_runs = %d", i, row.MissingRuns)
		}
	}
}

// CT1-r2-2 and CT1-r2-6 (6.3 `range`): the accepted revision's entries are not subtracted from a count of rows, since an entry under `.ir` is no row;
// what the list holds apart from the source is charged whole, and so is the accepted revision of the other import source.
func TestRangeChargesWhatTheListHoldsApartFromTheSource(t *testing.T) {
	reg, err := source.Load()
	if err != nil {
		t.Fatal(err)
	}
	src, _ := reg.Get(sourceBootmortis)
	c := &Catalog{}
	yesterday := parse.Stamps{Version: t0.Add(-48 * 3600e9), Modified: t0.Add(-48 * 3600e9)}
	today := parse.Stamps{Version: t0.Add(-3600e9), Modified: t0.Add(-3600e9)}
	keys := seqKeys(1, 1000)
	acc := loaded{has: true, files: true, keys: keys, stamp: yesterday, c: counts{Entries: 1000}}
	next := &scanned{keys: append(slices.Clone(keys), seqKeys(5000, 50)...), stamps: today, same: true}
	cmp := &scanned{keys: keys, stamps: yesterday}
	// With the old formula this was 1,000 under the limit; the accepted revision's 1,000 entries are not rows that this revision replaces.
	got, err := c.judge(decideIn{src: src, listOthers: source.MaxNoRedirect - 1049, listKnown: true}, next, acc, cmp, t0)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got, []string{reasonRange}) {
		t.Errorf("a revision that can reach the limit was not held: %v", got)
	}

	r := newRig(t, baseMap())
	r.db.noredir["base.example"] = store.CatalogNoRedirect{Pattern: "base.example", Scope: "domain", Origin: "base"}
	r.db.noredir["imported.example"] = store.CatalogNoRedirect{Pattern: "imported.example", Scope: "domain", Origin: "import"}
	r.db.revs = append(r.db.revs,
		&fakeRev{CatalogRevision: store.CatalogRevision{SourceID: sourceCategoryIR, State: revAccepted, Counts: []byte(`{"entries":100}`)}},
		&fakeRev{CatalogRevision: store.CatalogRevision{SourceID: sourceBootmortis, State: revAccepted, Counts: []byte(`{"entries":7}`)}})
	var n int64
	var known bool
	if err := r.cat.do(context.Background(), func(tx Tx) (err error) { n, known, err = listOthers(tx, sourceBootmortis); return err }); err != nil {
		t.Fatal(err)
	}
	// One base row and the other source's 100 entries; the import row in force and this source's own revision are not charged.
	if !known || n != 101 {
		t.Errorf("listOthers = %d, %v, want 101", n, known)
	}
}

// CT1-r3-2: the other import source's accepted revision is found by its state, not in a window of its newest revisions; fifty newer rejected
// revisions of a feed that keeps changing must not drop its entries from the estimate.
func TestListOthersFindsAcceptedRevisionBehindManyNewerOnes(t *testing.T) {
	r := newRig(t, baseMap())
	r.db.revs = append(r.db.revs, &fakeRev{CatalogRevision: store.CatalogRevision{
		SourceID: sourceCategoryIR, State: revAccepted, Counts: []byte(`{"entries":100}`), FetchedAt: t0.Add(-100 * 24 * time.Hour)}})
	for i := 0; i < 60; i++ {
		r.db.revs = append(r.db.revs, &fakeRev{CatalogRevision: store.CatalogRevision{
			SourceID: sourceCategoryIR, State: "rejected", Counts: []byte(`{"entries":5}`), FetchedAt: t0.Add(-time.Duration(i+1) * time.Hour)}})
	}
	var n int64
	if err := r.cat.do(context.Background(), func(tx Tx) (err error) { n, _, err = listOthers(tx, sourceBootmortis); return err }); err != nil {
		t.Fatal(err)
	}
	if n != 100 {
		t.Errorf("listOthers = %d, want the accepted revision's 100 entries", n)
	}
}
