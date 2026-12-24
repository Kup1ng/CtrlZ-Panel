package importer

import (
	"context"
	"maps"
	"reflect"
	"slices"
	"testing"

	"github.com/Kup1ng/CtrlZ-Shared/blob"
	"github.com/Kup1ng/CtrlZ-Shared/gtable"
	"github.com/Kup1ng/CtrlZ-Shared/names"
	"github.com/Kup1ng/CtrlZ-Shared/policy"
)

// The tests of this file are the end of T-171 (p6-catalog 8.6, 8.7.1 item 4): a service that a new base drops keeps acting, in the tables a node
// or a preview opens and in the rows an admin reads. Each one reads the tables of the version the release made, the way a node does, and not the
// rows the importer meant to write.

// tableOf opens the file of the given kind of the current version, as the preview's FileCatalog and a node open it.
func tableOf(t *testing.T, r *rig, kind string) *gtable.Table {
	t.Helper()
	cur := currentOf(r.db)
	for _, f := range r.db.files[cur] {
		if f.Kind != kind {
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
		return tab
	}
	t.Fatalf("version %d has no %s file", cur, kind)
	return nil
}

// catalogSetOf is the set of the current version's service and never-proxied tables, as a node swaps it in.
func catalogSetOf(t *testing.T, r *rig) *policy.CatalogSet {
	t.Helper()
	cat, err := policy.NewCatalog(tableOf(t, r, "service"), nil, nil, tableOf(t, r, "no_redirect"), policy.Rewrite{})
	if err != nil {
		t.Fatal(err)
	}
	set, err := policy.NewCatalogSet(cat)
	if err != nil {
		t.Fatal(err)
	}
	return set
}

// decide runs the evaluator of a node on one name for a profile that holds the given service rules and nothing else.
func decide(t *testing.T, set *policy.CatalogSet, services []blob.ServiceSpec, name string) policy.Final {
	t.Helper()
	data, err := blob.Build(&blob.Spec{Services: services})
	if err != nil {
		t.Fatal(err)
	}
	prof, err := blob.Open(data)
	if err != nil {
		t.Fatal(err)
	}
	st := policy.NewStack(prof, nil, nil)
	env := &policy.Env{Cat: set.Cat, NeverProxied: set.NeverProxied}
	pre := policy.Pre(&policy.Input{Name: names.MustString(name), QType: policy.TypeA, Now: 1}, st, env)
	return pre.Final
}

// T-171 end to end: a profile that blocks Gmail holds the wire id of the service, and after a base drops the service the compiled service table still
// maps the service's names to that wire id, so the evaluator of a node still blocks them. Before the fix the table was built from the base alone, the
// profile kept its rule and the rule matched nothing.
func TestAProfileRuleOnADroppedServiceKeepsActing(t *testing.T) {
	r := newRig(t, baseMap())
	r.step()
	rule := []blob.ServiceSpec{{Wire: 2, Action: blob.ActBlock}}
	block := func(label, name string) {
		t.Helper()
		f := decide(t, catalogSetOf(t, r), rule, name)
		if f.Action != policy.ActionBlock || f.Stage != policy.StageService || f.Ref.Wire != 2 {
			t.Errorf("%s: %s is %v by %v (wire %d), want Block by the service rule on wire 2", label, name, f.Action, f.Stage, f.Ref.Wire)
		}
	}
	block("before the drop", "gmail.com")

	dropBase(t, r, baseWithServices(
		svcJSON("google", 1, "tools", false, "google.com"),
		svcJSON("youtube", 3, "video", false, "youtube.com"),
		svcJSON("digikala", 4, "shop", true, "digikala.com", "digikala.ir"),
	))
	if got := r.db.services["gmail"]; got.State != svcDeprecated {
		t.Fatalf("gmail was not dropped: %+v", got)
	}
	block("after the drop", "gmail.com")
	block("after the drop", "mail.gmail.com")
	// The rule is on one service only: a name of another service and a stranger are not blocked by it.
	for _, name := range []string{"youtube.com", "example.org"} {
		if f := decide(t, catalogSetOf(t, r), rule, name); f.Action == policy.ActionBlock {
			t.Errorf("%s is blocked by the rule on gmail's wire id", name)
		}
	}
}

// 9.1 item 1 with 8.6: an Iranian service the base drops stays Iranian. Its non-`.ir` domain stays on the never-proxied list, in the rows an admin reads
// and in the table a node reads, so a Redirect on it is still a Bypass (D42), and the service itself still acts.
func TestADroppedIranianServiceStaysNeverProxied(t *testing.T) {
	r := newRig(t, baseMap())
	r.step()
	if row, ok := r.db.noredir["digikala.com"]; !ok || row.Origin != "base" {
		t.Fatalf("control: before the drop digikala.com is on the never-proxied list as %+v, %v", row, ok)
	}
	if !catalogSetOf(t, r).NeverProxied(names.MustString("shop.digikala.com")) {
		t.Fatalf("control: before the drop the table does not hold digikala.com")
	}
	dropBase(t, r, baseWithServices(
		svcJSON("google", 1, "tools", false, "google.com"),
		svcJSON("gmail", 2, "tools", false, "gmail.com"),
		svcJSON("youtube", 3, "video", false, "youtube.com"),
	))
	if got := r.db.services["digikala"]; got.State != svcDeprecated || !got.Iranian || got.WireID != 4 {
		t.Fatalf("digikala after the drop: %+v", got)
	}
	if row, ok := r.db.noredir["digikala.com"]; !ok || row.Origin != "base" {
		t.Errorf("digikala.com left the never-proxied rows with its service: %+v, %v", row, ok)
	}
	set := catalogSetOf(t, r)
	for name, want := range map[string]bool{"digikala.com": true, "shop.digikala.com": true, "digikala.ir": true, "gmail.com": false} {
		if got := set.NeverProxied(names.MustString(name)); got != want {
			t.Errorf("never proxied %s = %v, want %v", name, got, want)
		}
	}
	if got := wiresOf(t, r, "digikala.com"); !slices.Equal(got, []uint32{4}) {
		t.Errorf("digikala.com has wire ids %v in the service table", got)
	}
	// A Redirect on the dropped Iranian service is a Bypass, as it was before the drop.
	redirect := []blob.ServiceSpec{{Wire: 4, Action: blob.ActRedirect, Target: &blob.TargetSpec{Kind: blob.TargetRandom}}}
	if f := decide(t, set, redirect, "digikala.com"); f.Action != policy.ActionBypass || f.Stage != policy.StageService {
		t.Errorf("a Redirect on the dropped Iranian service is %v by %v, want Bypass by the service rule", f.Action, f.Stage)
	}
}

// 8.6: a slug that a later base lists again becomes `available` with its wire id and its domains, and the tables name it once.
func TestADroppedServiceThatReturnsLeavesDeprecated(t *testing.T) {
	r := newRig(t, baseMap())
	r.step()
	gone := baseWithServices(
		svcJSON("google", 1, "tools", false, "google.com"),
		svcJSON("youtube", 3, "video", false, "youtube.com"),
		svcJSON("digikala", 4, "shop", true, "digikala.com", "digikala.ir"),
	)
	dropBase(t, r, gone)
	if got := r.db.services["gmail"]; got.State != svcDeprecated {
		t.Fatalf("gmail after the drop: %+v", got)
	}
	dropBase(t, r, baseMap())
	got := r.db.services["gmail"]
	if got.State != svcAvailable || got.WireID != 2 {
		t.Errorf("gmail after its return: %+v, want available on wire 2", got)
	}
	if _, ok := r.db.domains[domainKey{"gmail", "gmail.com"}]; !ok {
		t.Errorf("the returned service has no domain row")
	}
	if w := wiresOf(t, r, "gmail.com"); !slices.Equal(w, []uint32{2}) {
		t.Errorf("gmail.com has wire ids %v after the return, want [2]", w)
	}
	// A drop again, with the base that has it back once more, shows the deprecated mark is not sticky and not lost.
	dropBase(t, r, gone)
	if got := r.db.services["gmail"]; got.State != svcDeprecated {
		t.Errorf("gmail after a second drop: %+v", got)
	}
}

// 8.6 and 16.2: the rows an admin reads and the tables a preview or a node opens agree about a dropped service. The version carries it in its service
// table, the row says `deprecated` so the badge shows, the service has the domain rows it had, and one more build over the same base changes
// nothing (the kept rows are stable).
func TestTheVersionOfADropShowsTheKeptServiceAsDeprecated(t *testing.T) {
	r := newRig(t, baseMap())
	r.step()
	dropBase(t, r, baseWithServices(
		svcJSON("google", 1, "tools", false, "google.com"),
		svcJSON("youtube", 3, "video", false, "youtube.com"),
		svcJSON("digikala", 4, "shop", true, "digikala.com", "digikala.ir"),
	))
	cur := currentOf(r.db)
	if got := r.db.services["gmail"]; got.State != svcDeprecated || got.Origin != "base" {
		t.Fatalf("gmail: %+v", got)
	}
	for slug, want := range map[string]string{"google": svcAvailable, "youtube": svcAvailable, "digikala": svcAvailable} {
		if got := r.db.services[slug].State; got != want {
			t.Errorf("%s is %q, want %q", slug, got, want)
		}
	}
	tab := tableOf(t, r, "service")
	if tab.CatalogVersion() != uint64(cur) {
		t.Errorf("the service table is of version %d, the current is %d", tab.CatalogVersion(), cur)
	}
	if got := wiresOf(t, r, "gmail.com"); !slices.Equal(got, []uint32{2}) {
		t.Errorf("the service table of the version names gmail.com with %v", got)
	}
	// A second build over the same base keeps the same rows: no flip back to available, no second wire id, no domain moved. The build is forced
	// because maybeBuild skips one whose inputs equal the version in force, and a moved clock is no input (CT1B-r1-2).
	svcBefore, domBefore, tabBefore, verBefore := maps.Clone(r.db.services), maps.Clone(r.db.domains), tableOf(t, r, "service"), currentOf(r.db)
	res, _, err := r.cat.maybeBuild(context.Background(), buildPlan{trigger: TriggerAdmin, force: true})
	if err != nil || res != builtReleased {
		t.Fatalf("the second build: %v %v", res, err)
	}
	if currentOf(r.db) <= verBefore {
		t.Fatalf("the forced build made no new version (%d after %d), so the test would read the first build's rows", currentOf(r.db), verBefore)
	}
	if !reflect.DeepEqual(svcBefore, r.db.services) {
		t.Errorf("the service rows moved in a second build over the same base: before %+v, after %+v", svcBefore, r.db.services)
	}
	if !reflect.DeepEqual(domBefore, r.db.domains) {
		t.Errorf("the domain rows moved in a second build over the same base")
	}
	if got := wiresOf(t, r, "gmail.com"); !slices.Equal(got, []uint32{2}) {
		t.Errorf("gmail.com after the second build has wire ids %v", got)
	}
	if tab := tableOf(t, r, "service"); tab.CatalogVersion() == tabBefore.CatalogVersion() {
		t.Errorf("the service table of the second build is still of version %d", tab.CatalogVersion())
	}
}

// CT1B-r1-4 (8.6): the admin's `set` with state `available` does not bring back a service the base dropped; only a base that lists the slug does. The
// admin pages say so (the question before Make available and the note under it), and this pins what they say: a build over a dropped service keeps it
// deprecated whatever its `set` holds, and the row comes back as available when a later base lists it again (the test follows that return too).
func TestASetToAvailableDoesNotBringBackADroppedService(t *testing.T) {
	r := newRig(t, baseMap())
	r.step()
	r.db.overrides = append(r.db.overrides, ov("service", "gmail", "set", map[string]any{"state": "available"}))
	dropBase(t, r, baseWithServices(
		svcJSON("google", 1, "tools", false, "google.com"),
		svcJSON("youtube", 3, "video", false, "youtube.com"),
		svcJSON("digikala", 4, "shop", true, "digikala.com", "digikala.ir"),
	))
	if got := r.db.services["gmail"]; got.State != svcDeprecated {
		t.Fatalf("gmail with a set to available is %q, want deprecated while the base does not list it", got.State)
	}
	if got := wiresOf(t, r, "gmail.com"); !slices.Equal(got, []uint32{2}) {
		t.Errorf("gmail.com acts with %v, want the wire id 2 it had", got)
	}
	// A base that lists the slug again brings it back as available on the wire id it had, with the stale `set` still stored (CT1B-r2-2).
	dropBase(t, r, baseWithServices(
		svcJSON("google", 1, "tools", false, "google.com"),
		svcJSON("gmail", 2, "tools", false, "gmail.com"),
		svcJSON("youtube", 3, "video", false, "youtube.com"),
		svcJSON("digikala", 4, "shop", true, "digikala.com", "digikala.ir"),
	))
	if got := r.db.services["gmail"]; got.State != svcAvailable || got.WireID != 2 {
		t.Errorf("gmail after a base lists it again: %+v, want available on wire 2", got)
	}
	if got := wiresOf(t, r, "gmail.com"); !slices.Equal(got, []uint32{2}) {
		t.Errorf("gmail.com after the return acts with %v, want [2]", got)
	}
}

// CT1B-r2-1 (8.6): for a service the base no longer lists, the build reads its domains from the stored rows, so a domain the admin removed is deleted
// from them and undoing the removal cannot bring it back. The admin pages say so before Undo (a different text from the one for a listed service).
// Order: remove while listed, drop, undo, build.
func TestUndoingADomainRemovalOnADroppedServiceDoesNotBringTheRowBack(t *testing.T) {
	r := newRig(t, baseWithServices(
		svcJSON("google", 1, "tools", false, "google.com"),
		svcJSON("gmail", 2, "tools", false, "gmail.com", "mail.example.test"),
		svcJSON("youtube", 3, "video", false, "youtube.com"),
		svcJSON("digikala", 4, "shop", true, "digikala.com", "digikala.ir"),
	))
	r.step()
	if _, ok := r.db.domains[domainKey{"gmail", "mail.example.test"}]; !ok {
		t.Fatalf("control: the second domain of gmail is not stored")
	}
	r.db.overrides = append(r.db.overrides, ov("service_domain", "gmail/mail.example.test", "remove", nil))
	r.db.now = r.db.now.Add(2 * 3600e9)
	r.cat.lastHourly.Add(-2 * 3600 * 1e9)
	r.step()
	if _, ok := r.db.domains[domainKey{"gmail", "mail.example.test"}]; ok {
		t.Fatalf("control: the removal left the row while gmail is listed")
	}
	dropBase(t, r, baseWithServices(
		svcJSON("google", 1, "tools", false, "google.com"),
		svcJSON("youtube", 3, "video", false, "youtube.com"),
		svcJSON("digikala", 4, "shop", true, "digikala.com", "digikala.ir"),
	))
	if got := r.db.services["gmail"]; got.State != svcDeprecated {
		t.Fatalf("gmail was not dropped: %+v", got)
	}
	before := currentOf(r.db)
	r.db.overrides = nil
	r.db.now = r.db.now.Add(2 * 3600e9)
	r.cat.lastHourly.Add(-2 * 3600 * 1e9)
	r.step()
	if currentOf(r.db) == before {
		t.Fatalf("the undo caused no build, so the test would read an unchanged row")
	}
	if _, ok := r.db.domains[domainKey{"gmail", "mail.example.test"}]; ok {
		t.Errorf("the removed domain came back on a dropped service: no source holds it, so the page must not promise it")
	}
	if _, ok := r.db.domains[domainKey{"gmail", "gmail.com"}]; !ok {
		t.Errorf("the other domain of the dropped service was lost")
	}
	if got := wiresOf(t, r, "gmail.com"); !slices.Equal(got, []uint32{2}) {
		t.Errorf("gmail.com acts with %v, want [2]", got)
	}
}

// CT1-r3-1, option B (8.6): an admin's `set` on a service the base dropped is baked into its stored row, so removing the `set` does not bring back what
// the base last gave. It stays until the admin sets the opposite value. The page says so before the admin undoes the override. The rig is asked to
// build again after the removal and the test checks that a new version was made, so the stored row is not just unread.
func TestASetOnADroppedServiceStaysAfterItIsRemoved(t *testing.T) {
	r := newRig(t, baseMap())
	r.step()
	r.db.overrides = append(r.db.overrides, ov("service", "gmail", "set", map[string]any{"category": "shop", "name_en": "Mail", "risk": true}))
	dropBase(t, r, baseWithServices(
		svcJSON("google", 1, "tools", false, "google.com"),
		svcJSON("youtube", 3, "video", false, "youtube.com"),
		svcJSON("digikala", 4, "shop", true, "digikala.com", "digikala.ir"),
	))
	got := r.db.services["gmail"]
	if got.State != svcDeprecated || got.Category != "shop" || got.NameEN != "Mail" || !got.Risk {
		t.Fatalf("gmail with the set: %+v", got)
	}
	before := currentOf(r.db)
	r.db.overrides = nil
	r.db.now = r.db.now.Add(2 * 3600e9)
	r.cat.lastHourly.Add(-2 * 3600 * 1e9)
	r.step()
	if currentOf(r.db) == before {
		t.Fatalf("the removal of the set caused no build, so the test would read an unchanged row")
	}
	got = r.db.services["gmail"]
	if got.State != svcDeprecated || got.Category != "shop" || got.NameEN != "Mail" || !got.Risk {
		t.Errorf("gmail after the set was removed: %+v, want what the set made", got)
	}
	// The opposite value is what changes it back.
	opposite := "tools"
	r.db.overrides = append(r.db.overrides, ov("service", "gmail", "set", map[string]any{"category": opposite, "risk": false}))
	r.db.now = r.db.now.Add(2 * 3600e9)
	r.cat.lastHourly.Add(-2 * 3600 * 1e9)
	r.step()
	if got = r.db.services["gmail"]; got.Category != opposite || got.Risk {
		t.Errorf("gmail after the opposite set: %+v", got)
	}
}
