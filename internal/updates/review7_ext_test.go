package updates_test

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
	"time"

	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
	"github.com/Kup1ng/CtrlZ-Panel/internal/updates"
)

// refusedAfterLoss takes the lease from its worker, makes the store refuse the write of the class row, waits for the beat to cancel its
// context and then answers with a real result: the import finished before the cancel was seen, and the write that records it fails.
type refusedAfterLoss struct {
	k    *kit
	kind signv1.Kind
}

func (r *refusedAfterLoss) Kind() updates.Kind { return r.kind }
func (r *refusedAfterLoss) Import(ctx context.Context, _ fs.FS, _ *updates.Manifest, _ updates.Origin) (updates.Result, error) {
	r.k.db.mu.Lock()
	r.k.db.stealLease = true
	r.k.db.failStatusSet = errors.New("store failover")
	r.k.db.mu.Unlock()
	<-ctx.Done()
	return updates.Activated(202612041200), nil
}
func (r *refusedAfterLoss) Rollback(context.Context) (updates.Result, error) {
	return updates.Failed(updates.CodeImportFailed), nil
}

// O3b-r1-4: a finished import whose write the store then fails still ends the pass: the lease is gone, so the next inbox file is not
// taken and no housekeeping or alert runs beside the new holder.
func TestALostLeaseSurvivesAStoreErrorInTheWriteOfAFinishedImport(t *testing.T) {
	imp := &refusedAfterLoss{kind: signv1.Kind_KIND_FILTERS}
	var k *kit
	k = newKit(t, func(c *updates.Config) { c.Importers = []updates.Importer{imp} })
	imp.k = k
	updates.SetBeat(k.eng, 5*time.Millisecond)
	oldFiltersClass(k)
	k.put(k.archive(signv1.Kind_KIND_FILTERS, 202612041200, map[string]string{"sources.json": "{}"}, 4))
	k.put(k.archive(signv1.Kind_KIND_NODE, 202612041300, map[string]string{"f": "x"}, 0, 1))
	err := k.eng.Tick(t.Context())
	k.db.mu.Lock()
	k.db.stealLease, k.db.failStatusSet = false, nil
	k.db.mu.Unlock()
	if err == nil {
		t.Fatal("the pass went on after the lease was lost")
	}
	if _, ok := k.db.bundle("node", 202612041300); ok {
		t.Fatal("the pass took the next inbox file without the lease")
	}
	if k.db.swept != 0 {
		t.Fatal("the hourly sweep ran after the lease was lost")
	}
	if n := len(k.db.openAlerts("update_stale")); n != 0 {
		t.Fatalf("%d alerts raised after the lease was lost", n)
	}
}

// O3b-r1-5: 6.2 item 3 counts a store that refuses a write as a strike. A class row the store always refuses must not send the same file
// to the importer on every pass: the row stays staged, so the file is sent again, and after three passes it is held back.
func TestAWriteTheStoreRefusesIsAStrike(t *testing.T) {
	imp := &recImporter{kind: signv1.Kind_KIND_FILTERS, result: updates.Activated(202612041200)}
	k := newKit(t, func(c *updates.Config) { c.Importers = []updates.Importer{imp} })
	k.put(k.archive(signv1.Kind_KIND_FILTERS, 202612041200, map[string]string{"sources.json": "{}"}, 4))
	k.db.mu.Lock()
	k.db.failActivate = errors.New("check constraint")
	k.db.mu.Unlock()
	for i := 0; i < 6; i++ {
		_ = k.eng.Tick(t.Context())
	}
	if len(imp.calls) != 3 {
		t.Fatalf("the importer ran %d times, want 3: a write the store refuses was no strike", len(imp.calls))
	}
}

// O3b-r1-1: the code tree_missing goes with the start that finds the tree sound, also for a class whose next try is far away, and nothing
// else of its row moves.
func TestTreeMissingGoesWhenTheTreeIsBack(t *testing.T) {
	k := newKit(t, nil)
	k.db.bundles = []store.Bundle{{ID: uuid.New(), Kind: "node", Version: 202612041200, State: "active"}}
	far := epoch.Add(24 * time.Hour)
	st := k.db.status["filters"]
	st.Failures, st.NextTryAt = 2, &far
	k.db.status["filters"] = st
	if err := k.eng.Tick(t.Context()); err == nil {
		t.Fatal("the pass over a tree that is not the tree reports nothing")
	}
	if got := k.db.class("filters"); got.LastError != string(updates.CodeTreeMissing) {
		t.Fatalf("filters last_error %q before the tree is back", got.LastError)
	}
	// The mount arrives: the directory of the named version is there.
	if err := os.MkdirAll(filepath.Join(k.bundles, "node", "202612041200"), 0o755); err != nil {
		t.Fatal(err)
	}
	k.tick()
	for _, c := range updates.Classes() {
		if got := k.db.class(string(c)); got.LastError == string(updates.CodeTreeMissing) {
			t.Errorf("class %s still says tree_missing after the tree came back", c)
		}
	}
	got := k.db.class("filters")
	if got.Failures != 2 || got.NextTryAt == nil || !got.NextTryAt.Equal(far) {
		t.Fatalf("clearing the code moved the rest of the row: %+v", got)
	}
}
