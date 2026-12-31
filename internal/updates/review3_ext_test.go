package updates_test

import (
	"context"
	"io/fs"
	"testing"
	"time"

	"github.com/google/uuid"

	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"

	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
	"github.com/Kup1ng/CtrlZ-Panel/internal/updates"
)

// stealingImporter takes the lease away from its own worker and then waits for the beat to end its context, as an importer reading a
// large directory does when a second worker has started. It answers what a cancelled import answers: a failed result.
type stealingImporter struct {
	k     *kit
	kind  signv1.Kind
	calls int
}

func (s *stealingImporter) Kind() updates.Kind { return s.kind }
func (s *stealingImporter) Import(ctx context.Context, _ fs.FS, _ *updates.Manifest, _ updates.Origin) (updates.Result, error) {
	s.calls++
	s.k.db.mu.Lock()
	s.k.db.stealLease = true
	s.k.db.mu.Unlock()
	<-ctx.Done()
	return updates.Failed(updates.CodeImportFailed), nil
}
func (s *stealingImporter) Rollback(context.Context) (updates.Result, error) {
	return updates.Failed(updates.CodeImportFailed), nil
}

// lostUnderTheImporter runs one pass in which the lease is lost while the importer of a filters file runs.
func lostUnderTheImporter(t *testing.T) (*kit, string) {
	t.Helper()
	var k *kit
	imp := &stealingImporter{kind: signv1.Kind_KIND_FILTERS}
	k = newKit(t, func(c *updates.Config) {
		imp.k = k
		c.Importers = []updates.Importer{imp}
	})
	imp.k = k
	updates.SetBeat(k.eng, 5*time.Millisecond)
	// The class is past its age, so an alerts step that ran would raise update_stale.
	st := k.db.status["filters"]
	old := epoch.Add(-8 * 24 * time.Hour)
	st.LastOKAt, st.State = &old, "ok"
	k.db.status["filters"] = st
	name := k.put(k.archive(signv1.Kind_KIND_FILTERS, 202612041200, map[string]string{"sources.json": "{}"}, 4))
	_ = k.eng.Tick(t.Context())
	k.db.mu.Lock()
	k.db.stealLease = false
	k.db.mu.Unlock()
	return k, name
}

// O3b-r3-4: a failed result that the lost lease caused is not the file's verdict: the file stays and the class records no failure. Since
// O3b-r5-3 the staged row stays too, for the new holder to import from (the worker that lost the lease deletes neither row nor files).
func TestAnImporterCutByALostLeaseLeavesTheFileForTheNextWorker(t *testing.T) {
	k, name := lostUnderTheImporter(t)
	if b, ok := k.db.bundle("filters", 202612041200); !ok || b.State != "staged" {
		t.Fatalf("row %+v (found %v): it must stay staged, and never be failed, which no worker imports again", b, ok)
	}
	if names := k.inboxNames(); len(names) != 1 || names[0] != name {
		t.Fatalf("inbox %v: the file was removed", names)
	}
	if st := k.db.class("filters"); st.Failures != 0 || st.LastError != "" {
		t.Fatalf("class row %+v: a failure was recorded for a cut step", st)
	}
}

// O3b-r3-1: a pass whose step lost the lease does no housekeeping and raises no alert beside the worker that has it now.
func TestAPassThatLostTheLeaseDoesNoHousekeepingAndNoAlerts(t *testing.T) {
	k, _ := lostUnderTheImporter(t)
	if k.db.swept != 0 {
		t.Fatal("the hourly sweep ran after the lease was lost")
	}
	if n := len(k.db.openAlerts("update_stale")); n != 0 {
		t.Fatalf("%d alerts raised after the lease was lost", n)
	}
	if st := k.db.class("filters"); st.State != "ok" {
		t.Fatalf("class row %+v: the alerts step wrote after the lease was lost", st)
	}
}

// O3b-r3-3, r3-6: a tree that is not there stops the work, not the report: a class past its age is stale and its alert is raised.
func TestAMissingTreeStillRaisesTheStaleAlert(t *testing.T) {
	k := newKit(t, nil)
	k.db.bundles = []store.Bundle{
		{ID: uuid.New(), Kind: "node", Version: 202612041200, State: "active"},
	}
	st := k.db.status["filters"]
	old := epoch.Add(-8 * 24 * time.Hour)
	st.LastOKAt, st.State = &old, "ok"
	k.db.status["filters"] = st
	name := k.put(k.archive(signv1.Kind_KIND_FILTERS, 202612041300, map[string]string{"sources.json": "{}"}, 4))
	if err := k.eng.Tick(t.Context()); err == nil {
		t.Fatal("the pass over a tree that is not the tree reports nothing")
	}
	if got := k.db.class("filters"); got.State != "stale" {
		t.Fatalf("class row %+v, want stale", got)
	}
	if al := k.db.openAlerts("update_stale"); len(al) != 1 || al[0].Key != "filters" {
		t.Fatalf("alerts %+v, want the stale alert of filters", al)
	}
	if names := k.inboxNames(); len(names) != 1 || names[0] != name || k.db.swept != 0 {
		t.Fatal("the pass that waits for the tree went on to the inbox or the housekeeping")
	}
}

// O3b-r3-5 (a): the panel's own row above a file is failed (its directory was lost). The file is the only way back, so it reaches the
// importer again, which publishes a new row.
func TestAGeoipFileIsImportedAgainWhenThePanelRowAboveItFailed(t *testing.T) {
	imp := &recImporter{kind: signv1.Kind_KIND_GEOIP, result: updates.Activated(202612041202)}
	k := newKit(t, func(c *updates.Config) { c.Importers = []updates.Importer{imp} })
	a := k.archive(signv1.Kind_KIND_GEOIP, 202612041201, map[string]string{"country.mmdb": "old"}, 4)
	k.put(a)
	k.tick()
	k.db.bundles = append(k.db.bundles, store.Bundle{ID: uuid.New(), Kind: "geoip", Version: 202612041202, State: "failed", ErrorCode: "files_missing", SHA256: []byte("p")})
	k.put(a)
	k.tick()
	if len(imp.calls) != 2 {
		t.Fatalf("the importer ran %d times, want 2: a failed row above the file made it \"newer\" and nothing could rebuild the kind", len(imp.calls))
	}
}

// O3b-r3-5 (b): a staged data row whose importer never answered is not dropped as unchanged because a newer row failed.
func TestAStagedFileIsNotDroppedBecauseANewerRowFailed(t *testing.T) {
	imp := &recImporter{kind: signv1.Kind_KIND_FILTERS, result: updates.Activated(202612041200)}
	k := newKit(t, func(c *updates.Config) { c.Importers = []updates.Importer{imp} })
	a := k.archive(signv1.Kind_KIND_FILTERS, 202612041200, map[string]string{"sources.json": "{}"}, 4)
	k.put(a)
	k.tick()
	for i := range k.db.bundles {
		k.db.bundles[i].State = "staged" // the worker was killed before the importer answered
	}
	k.db.bundles = append(k.db.bundles, store.Bundle{ID: uuid.New(), Kind: "filters", Version: 202612041300, State: "failed", ErrorCode: "import_failed", SHA256: []byte("p")})
	k.put(a)
	k.tick()
	if len(imp.calls) != 2 {
		t.Fatalf("the importer ran %d times, want 2: the file was answered unchanged and never imported", len(imp.calls))
	}
}

// O3b-r3-6: while the tree is missing every class the engine would run says so in last_error, so the hand step is visible on the status page.
// Nothing else of the row moves, the rows it must not touch (a switched-off class, a held one, one failing with a code of its own, the certificate class) are left as they are,
// and the next try of a class takes the code away.
func TestAMissingTreeIsNamedOnTheClassRows(t *testing.T) {
	k := newKit(t, nil)
	k.db.bundles = []store.Bundle{
		{ID: uuid.New(), Kind: "node", Version: 202612041200, State: "active"},
	}
	off := k.db.status["xray"]
	off.Enabled = false
	k.db.status["xray"] = off
	held := k.db.status["unbound"]
	held.LastError = string(updates.CodeHeld)
	k.db.status["unbound"] = held
	failing := k.db.status["filters"]
	failing.Failures, failing.LastError = 2, string(updates.CodeUnreachable)
	k.db.status["filters"] = failing

	for i := 0; i < 2; i++ { // the second pass finds the code in place and writes nothing new
		if err := k.eng.Tick(t.Context()); err == nil {
			t.Fatal("the pass over a tree that is not the tree reports nothing")
		}
	}
	want := string(updates.CodeTreeMissing)
	for _, c := range updates.Classes() {
		got := k.db.class(string(c))
		switch string(c) {
		case "xray", "unbound", "filters", "certificate":
			if got.LastError == want {
				t.Errorf("class %s must keep its own last_error, has %q", c, got.LastError)
			}
		default:
			if got.LastError != want {
				t.Errorf("class %s last_error %q, want %q", c, got.LastError, want)
			}
		}
	}
	// filters fails with a code of its own: it already shows a failure, and the row is the only place that code survives a restart (O3b review 8).
	if got := k.db.class("filters"); got.Failures != 2 || got.LastError != string(updates.CodeUnreachable) {
		t.Fatalf("the wait counted as a failure of the source or covered its code: %+v", got)
	}
	if got := k.db.class("unbound"); got.LastError != string(updates.CodeHeld) {
		t.Fatalf("a held class lost its word: %+v", got)
	}
	if !updates.CodeTreeMissing.Valid() {
		t.Fatal("tree_missing is not on the closed list")
	}
}
