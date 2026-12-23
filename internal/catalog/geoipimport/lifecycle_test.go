package geoipimport

import (
	"context"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/geoip"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
	"github.com/Kup1ng/CtrlZ-Panel/internal/updates"
)

func twoMonths(t *testing.T) (*harness, map[string]string) {
	h := newHarness(t)
	wantActivated(t, h.online(offerOf(t, month1, "2026-11")))
	first := activeHashes(h)
	wantActivated(t, h.online(offerOf(t, month2, "2026-12")))
	return h, first
}

// 10.1: the rollback makes the previous revision accepted and active, the newer one rejected, deletes the newer one's rows, rewrites
// active.json and publishes the older files under a new version with an empty manifest.
func TestRollbackGoesBackToThePreviousRevision(t *testing.T) {
	h, first := twoMonths(t)
	bad := h.revByState("accepted")
	r, err := h.imp.Rollback(context.Background())
	must(t, err)
	if v := wantActivated(t, r); v != 3 {
		t.Errorf("version %d", v)
	}
	if got := activeHashes(h); got["city"] != first["city"] || got["country"] != first["country"] || got["asn"] != first["asn"] {
		t.Errorf("active = %v, want %v", got, first)
	}
	acc := h.revByState("accepted")
	if acc == nil || acc.ID == bad.ID || h.revByState("previous") != nil {
		t.Fatalf("revisions: %+v", h.revs())
	}
	for _, rv := range h.revs() {
		if rv.ID == bad.ID && rv.State != "rejected" {
			t.Errorf("the bad month is %q", rv.State)
		}
	}
	for _, row := range h.state().rows {
		if row.RevisionID == bad.ID {
			t.Errorf("a row of the bad month stayed: %+v", row)
		}
	}
	last := h.pub.calls[len(h.pub.calls)-1]
	if last.manifest == nil || last.manifest.Version != 0 || last.country != first["country"] || last.asn != first["asn"] {
		t.Errorf("publish after the rollback = %+v", last)
	}
	a, err := os.ReadFile(filepath.Join(h.dir, geoip.ActiveFile))
	must(t, err)
	if act, _ := geoip.ParseActive(a); act.Country != first["country"] {
		t.Errorf("active.json = %s", a)
	}
	if h.state().public["dbip"] != "2026-11" {
		t.Errorf("public = %q", h.state().public["dbip"])
	}
	// The bad month is not offered again (6.3), and the next one is.
	wantUnchanged(t, h.online(offerOf(t, month2, "2026-12")))
	wantActivated(t, h.online(offerOf(t, spec{epoch: testNow.Add(-6 * time.Hour)}, "2027-01")))
	if h.revByState("previous") == nil || h.revByState("accepted") == nil {
		t.Error("the next month did not follow the rollback")
	}
}

func TestRollbackWithNothingToGoBackToChangesNothing(t *testing.T) {
	h := newHarness(t)
	r, err := h.imp.Rollback(context.Background())
	must(t, err)
	wantFailed(t, r, updates.CodeFilesMissing)
	wantActivated(t, h.online(offerOf(t, month1, "2026-12")))
	r, err = h.imp.Rollback(context.Background())
	must(t, err)
	wantFailed(t, r, updates.CodeFilesMissing)
	if h.revByState("accepted") == nil || len(h.activeRows()) != 3 || h.pub.count() != 1 {
		t.Error("a refused rollback changed something")
	}
}

func TestRollbackWithThePreviousFilesGoneChangesNothing(t *testing.T) {
	h, _ := twoMonths(t)
	prev := h.revByState("previous")
	for _, row := range h.state().rows {
		if row.RevisionID == prev.ID && row.Kind == "city" {
			must(t, os.Remove(filepath.Join(h.dir, geoip.FileName(geoip.KindCity, hex.EncodeToString(row.SHA256)))))
		}
	}
	before := activeHashes(h)
	r, err := h.imp.Rollback(context.Background())
	must(t, err)
	wantFailed(t, r, updates.CodeFilesMissing)
	if got := activeHashes(h); got["country"] != before["country"] || h.revByState("previous") == nil || h.pub.count() != 2 {
		t.Error("a failed rollback changed something")
	}
}

// A held body offered again is not judged again and does not make a second held revision.
func TestAHeldBodyOfferedAgainStaysOneRevision(t *testing.T) {
	h := newHarness(t)
	wantActivated(t, h.online(offerOf(t, month1, "2026-11")))
	big := month2
	big.cityNets = 600
	o := offerOf(t, big, "2026-12")
	wantHeld(t, h.online(o), "size")
	wantUnchanged(t, h.online(o))
	if len(h.revs()) != 2 {
		t.Errorf("revisions = %d", len(h.revs()))
	}
}

// ---- Maintain and ResignCheck ----

func TestMaintainOnAHealthySystemChangesNothing(t *testing.T) {
	h := newHarness(t)
	wantActivated(t, h.online(offerOf(t, month1, "2026-12")))
	before := h.listing()
	must(t, h.imp.Maintain(context.Background()))
	if h.pub.count() != 1 {
		t.Errorf("a healthy system was published again: %d", h.pub.count())
	}
	if got := h.listing(); joinNames(got) != joinNames(before) {
		t.Errorf("directory %v, was %v", got, before)
	}
}

func TestMaintainRewritesActiveJSON(t *testing.T) {
	h := newHarness(t)
	wantActivated(t, h.online(offerOf(t, month1, "2026-12")))
	for _, bad := range [][]byte{nil, []byte(`{"city":"x"}`)} {
		if bad == nil {
			must(t, os.Remove(filepath.Join(h.dir, geoip.ActiveFile)))
		} else {
			must(t, os.WriteFile(filepath.Join(h.dir, geoip.ActiveFile), bad, 0o644))
		}
		must(t, h.imp.Maintain(context.Background()))
		b, err := os.ReadFile(filepath.Join(h.dir, geoip.ActiveFile))
		must(t, err)
		a, err := geoip.ParseActive(b)
		if err != nil || a.Country != hex.EncodeToString(h.activeRows()["country"].SHA256) {
			t.Errorf("active.json = %s (%v)", b, err)
		}
	}
}

// 10.1: "at start and hourly while they differ from the active rows". The rows were made active and the publish was refused; Maintain
// publishes once, with an empty manifest, and then finds nothing to do.
func TestMaintainPublishesWhatTheNodesLack(t *testing.T) {
	h := newHarness(t)
	h.pub.err = updates.ErrPublishRefused
	wantFailed(t, h.online(offerOf(t, month1, "2026-12")), updates.CodeImportFailed)
	if err := h.imp.Maintain(context.Background()); err == nil {
		t.Fatal("Maintain hid a publish that is still refused")
	}
	h.pub.err = nil
	must(t, h.imp.Maintain(context.Background()))
	if h.pub.count() != 1 || h.pub.calls[0].manifest == nil || h.pub.calls[0].manifest.Version != 0 {
		t.Fatalf("publishes: %+v", h.pub.calls)
	}
	must(t, h.imp.Maintain(context.Background()))
	if h.pub.count() != 1 {
		t.Errorf("published again: %d", h.pub.count())
	}
	// A bundle whose files are not the rows' is published over.
	last := filepath.Join(h.pub.base, "1")
	must(t, os.WriteFile(filepath.Join(last, "asn.mmdb"), []byte("changed"), 0o644))
	must(t, h.imp.Maintain(context.Background()))
	if h.pub.count() != 2 {
		t.Errorf("a changed bundle was not published over: %d", h.pub.count())
	}
}

func TestMaintainSweepsFilesNoRowNamesAfterTheGrace(t *testing.T) {
	h := newHarness(t)
	wantActivated(t, h.online(offerOf(t, month1, "2026-12")))
	old := testNow.Add(-2 * time.Hour)
	mk := func(name string, mod time.Time) {
		p := filepath.Join(h.dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		must(t, os.WriteFile(p, []byte("x"), 0o644))
		must(t, os.Chtimes(p, mod, mod))
	}
	hash := hex.EncodeToString(sum([]byte("orphan")))
	mk("city-"+hash+".mmdb", old)
	mk("country-"+hash+".mmdb", testNow.Add(-10*time.Minute)) // young: an import may be about to name it
	mk("asn-names-"+hash+".tsv", old)
	mk(".tmp-0123456789abcdef.mmdb", old)
	mk("notes.txt", old) // not a name the importer makes
	must(t, os.Mkdir(filepath.Join(h.dir, pubPrefix+"abc"), 0o755))
	must(t, os.Chtimes(filepath.Join(h.dir, pubPrefix+"abc"), old, old))
	// What the active rows name is old too, and stays.
	for _, r := range h.state().rows {
		p := filepath.Join(h.dir, geoip.FileName(kindOf(t, r.Kind), hex.EncodeToString(r.SHA256)))
		must(t, os.Chtimes(p, old, old))
	}
	must(t, h.imp.Maintain(context.Background()))
	got := map[string]bool{}
	for _, n := range h.listing() {
		got[n] = true
	}
	for _, gone := range []string{"city-" + hash + ".mmdb", "asn-names-" + hash + ".tsv", ".tmp-0123456789abcdef.mmdb", pubPrefix + "abc"} {
		if got[gone] {
			t.Errorf("%s was not swept", gone)
		}
	}
	for _, kept := range []string{"country-" + hash + ".mmdb", "notes.txt", geoip.ActiveFile} {
		if !got[kept] {
			t.Errorf("%s was swept", kept)
		}
	}
	for _, r := range h.state().rows {
		if !got[geoip.FileName(kindOf(t, r.Kind), hex.EncodeToString(r.SHA256))] {
			t.Errorf("a file a row names was swept: %+v", r)
		}
	}
	asn := hex.EncodeToString(h.activeRows()["asn"].SHA256)
	if !got[geoip.NamesFileName(asn)] {
		t.Error("the names file of the active ASN file was swept")
	}
}

func TestMaintainDeletesRowsOfRevisionsThatHoldNoPlace(t *testing.T) {
	h := twoMonthsHarnessWithStrays(t)
	must(t, h.imp.Maintain(context.Background()))
	keep := map[uuid.UUID]bool{}
	for _, r := range h.revs() {
		if r.State == "accepted" || r.State == "previous" {
			keep[r.ID] = true
		}
	}
	for _, row := range h.state().rows {
		if !keep[row.RevisionID] {
			t.Errorf("a stray row stayed: %+v", row)
		}
	}
	if n := len(h.state().rows); n != 6 {
		t.Errorf("rows = %d, want the accepted and the previous set", n)
	}
}

// twoMonthsHarnessWithStrays adds rows of a rejected revision and a row of none: what a crash between two steps or an older release left.
func twoMonthsHarnessWithStrays(t *testing.T) *harness {
	h, _ := twoMonths(t)
	rej := uuid.New()
	h.db.st.revs = append(h.db.st.revs, store.CatalogRevision{ID: rej, SourceID: "dbip", SHA256: sum([]byte("rej")), State: "rejected"})
	for _, k := range []string{"city", "asn", "country", "asn"} {
		id := rej
		if k == "asn" && len(h.state().rows)%2 == 1 {
			id = uuid.Nil
		}
		h.db.st.rows = append(h.db.st.rows, store.GeoipVersion{ID: uuid.New(), Kind: k, Version: "x", SHA256: sum([]byte(k + "stray")), RevisionID: id})
	}
	return h
}

func TestResignCheckHoldsTheBundleToTheRows(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	if err := h.imp.ResignCheck(ctx, h.imp.Kind(), h.pub.base); err == nil {
		t.Error("no rows, yet a bundle passed")
	}
	wantActivated(t, h.online(offerOf(t, month1, "2026-12")))
	dir := filepath.Join(h.pub.base, "1")
	if err := h.imp.ResignCheck(ctx, h.imp.Kind(), dir); err != nil {
		t.Fatalf("the active bundle was refused: %v", err)
	}
	if err := h.imp.ResignCheck(ctx, updates.Kind(0), dir); err == nil {
		t.Error("another kind passed")
	}
	must(t, os.WriteFile(filepath.Join(dir, "country.mmdb"), []byte("not the file"), 0o644))
	if err := h.imp.ResignCheck(ctx, h.imp.Kind(), dir); err == nil {
		t.Error("a changed file passed")
	}
	must(t, os.Remove(filepath.Join(dir, "country.mmdb")))
	if err := h.imp.ResignCheck(ctx, h.imp.Kind(), dir); err == nil {
		t.Error("a missing file passed")
	}
}

// rotate leaves the state of the older `previous` revisions, only their rows are gone, and the listing is by date. A rollback goes to the
// newest previous revision that still has its files, whatever the order puts first.
func TestRollbackSkipsAPreviousRevisionWithNoRows(t *testing.T) {
	h, first := twoMonths(t)
	third := spec{epoch: testNow.Add(-12 * time.Hour)}
	wantActivated(t, h.online(offerOf(t, third, "2027-01")))
	h.state().revs[0], h.state().revs[1] = h.state().revs[1], h.state().revs[0] // the rowless month now lists ahead of the one with files
	if got := h.state().revs[1]; got.State != "previous" {
		t.Fatalf("setup: %+v", got)
	}
	r, err := h.imp.Rollback(context.Background())
	must(t, err)
	wantActivated(t, r)
	if got := activeHashes(h); got["city"] == first["city"] {
		t.Errorf("the rollback went to the month whose rows were gone: %v", got)
	}
}

// The same order as above, with the hourly step run first: sweepRows must keep the rows of the previous revision a rollback would go to,
// not those of the first previous one it meets in the listing (which holds none).
func TestMaintainKeepsTheRowsOfThePreviousRevisionThatHasThem(t *testing.T) {
	h, first := twoMonths(t)
	third := spec{epoch: testNow.Add(-12 * time.Hour)}
	wantActivated(t, h.online(offerOf(t, third, "2027-01")))
	h.state().revs[0], h.state().revs[1] = h.state().revs[1], h.state().revs[0]
	must(t, h.imp.Maintain(context.Background()))
	r, err := h.imp.Rollback(context.Background())
	must(t, err)
	wantActivated(t, r)
	if got := activeHashes(h); got["city"] == first["city"] {
		t.Errorf("the rollback went to the month whose rows were gone: %v", got)
	}
}

// P1 round 4: sweepRows reads the revisions and then the rows. An import that commits between the two reads must not lose its rows:
// the sweep reads at one snapshot, so the held revision it never saw is not a stray.
func TestSweepRowsKeepsTheRowsOfARevisionCommittedBetweenItsReads(t *testing.T) {
	h := newHarness(t)
	held := uuid.New()
	h.db.readCommitted = true
	fired := false
	h.db.afterRead = func() {
		if fired {
			return
		}
		fired = true
		h.db.st.revs = append(h.db.st.revs, store.CatalogRevision{ID: held, SourceID: SourceID, SHA256: sum([]byte("held")), State: "held"})
		for _, k := range []string{"city", "asn", "country"} {
			h.db.st.rows = append(h.db.st.rows, store.GeoipVersion{ID: uuid.New(), Kind: k, Version: "x", SHA256: sum([]byte(k + "held")), RevisionID: held})
		}
	}
	must(t, h.imp.sweepRows(context.Background()))
	if !fired {
		t.Fatal("the concurrent commit never ran: the test does not exercise the read")
	}
	n := 0
	for _, r := range h.db.st.rows {
		if r.RevisionID == held {
			n++
		}
	}
	if n != 3 {
		t.Fatalf("the held revision has %d of its 3 rows after the sweep", n)
	}
}

// Waits is what lets the engine drop a held note that nothing stands behind. Mutations: an answer read from any other state (false while the
// big month is held), or a constant (true before it arrives, or after it is rejected).
func TestWaitsIsTrueOnlyWhileAMonthIsHeld(t *testing.T) {
	h := newHarness(t)
	waits := func(want bool) {
		t.Helper()
		got, err := h.imp.Waits(context.Background())
		must(t, err)
		if got != want {
			t.Errorf("Waits = %v, want %v", got, want)
		}
	}
	waits(false)
	wantActivated(t, h.online(offerOf(t, month1, "2026-11")))
	waits(false)
	big := month2
	big.cityNets = 600
	wantHeld(t, h.online(offerOf(t, big, "2026-12")), "size")
	waits(true)
	must(t, h.imp.Reject(context.Background(), h.revByState("held").ID, uuid.New()))
	waits(false)
}
