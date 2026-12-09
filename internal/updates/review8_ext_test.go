package updates_test

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
	"github.com/Kup1ng/CtrlZ-Panel/internal/updates"
)

// O3b-r1-2 and r1-5 (round 8): a class that fails for a reason of its own keeps that code through a tree wait, because the engine has
// nowhere but the row to keep it (a restart would lose it); a failing class with no code is named tree_missing and gets the empty code
// back, which is the row as it was.
func TestTreeMissingLeavesTheCodeOfAFailingClass(t *testing.T) {
	k := newKit(t, nil)
	k.db.bundles = []store.Bundle{{ID: uuid.New(), Kind: "node", Version: 202612041200, State: "active"}}
	far := epoch.Add(24 * time.Hour)
	st := k.db.status["filters"]
	st.Failures, st.LastError, st.NextTryAt = 3, string(updates.CodeUnreachable), &far
	k.db.status["filters"] = st
	st = k.db.status["services"]
	st.Failures, st.LastError, st.NextTryAt = 2, "", &far
	k.db.status["services"] = st
	for i := 0; i < 2; i++ {
		if err := k.eng.Tick(t.Context()); err == nil {
			t.Fatal("the pass over a tree that is not the tree reports nothing")
		}
	}
	if got := k.db.class("filters"); got.LastError != string(updates.CodeUnreachable) || got.Failures != 3 {
		t.Fatalf("the code of the class's own failure was overwritten in the wait: %+v", got)
	}
	if got := k.db.class("services"); got.LastError != string(updates.CodeTreeMissing) || got.Failures != 2 {
		t.Fatalf("a failing class with no code is not named: %+v", got)
	}
	if err := os.MkdirAll(filepath.Join(k.bundles, "node", "202612041200"), 0o755); err != nil {
		t.Fatal(err)
	}
	k.tick()
	if got := k.db.class("filters"); got.LastError != string(updates.CodeUnreachable) || got.Failures != 3 {
		t.Fatalf("the code of the class's own failure did not survive: %+v", got)
	}
	if got := k.db.class("services"); got.LastError != "" || got.Failures != 2 {
		t.Fatalf("the word of the wait was not cleared: %+v", got)
	}
}

// O3b-r1-5 (round 7) with r1-4: the importer activated a filters file and BundleActivate failed. The row stays staged and the file comes
// again; the importer answers Activated for what it holds, and that finishes the rows.
func TestAReofferedStagedRowIsFinishedByTheImportersActivated(t *testing.T) {
	imp := &recImporter{kind: signv1.Kind_KIND_FILTERS, result: updates.Activated(57)}
	k := newKit(t, func(c *updates.Config) { c.Importers = []updates.Importer{imp} })
	k.put(k.archive(signv1.Kind_KIND_FILTERS, 202612041200, map[string]string{"sources.json": "{}"}, 4))
	k.db.mu.Lock()
	k.db.failActivate = errors.New("store failover")
	k.db.mu.Unlock()
	_ = k.eng.Tick(t.Context())
	if b, _ := k.db.bundle("filters", 202612041200); b.State != "staged" {
		t.Fatalf("the row is %q after the failed activation, want staged", b.State)
	}
	k.db.mu.Lock()
	k.db.failActivate = nil
	k.db.mu.Unlock()
	k.tick()
	if b, _ := k.db.bundle("filters", 202612041200); b.State != "active" {
		t.Fatalf("the row is %q after the importer said Activated again, want active", b.State)
	}
	if got := k.db.class("filters"); got.ActiveVersion == nil || *got.ActiveVersion != 57 {
		t.Fatalf("the class row does not name the importer's version: %+v", got.ActiveVersion)
	}
}

// O3b-r1-4: Unchanged is "nothing was applied". A staged row that goes to the importer again and gets Unchanged (a build that skipped
// the content, a revision the admin rejected) is not made the active bundle, and the class row records nothing.
func TestUnchangedForAReofferedStagedRowActivatesNothing(t *testing.T) {
	imp := &recImporter{kind: signv1.Kind_KIND_SERVICES, result: updates.Unchanged()}
	k := newKit(t, func(c *updates.Config) { c.Importers = []updates.Importer{imp} })
	k.put(k.archive(signv1.Kind_KIND_SERVICES, 202612041200, map[string]string{"sources.json": "{}"}, 4))
	k.tick()
	k.put(k.archive(signv1.Kind_KIND_SERVICES, 202612041200, map[string]string{"sources.json": "{}"}, 4))
	k.tick()
	if len(imp.calls) < 2 {
		t.Fatalf("the staged row was not offered again: %d calls", len(imp.calls))
	}
	if b, _ := k.db.bundle("services", 202612041200); b.State != "staged" {
		t.Fatalf("the row is %q after Unchanged, want staged", b.State)
	}
	if got := k.db.class("services"); got.ActiveVersion != nil {
		t.Fatalf("the class row names a version the importer never took: %+v", got.ActiveVersion)
	}
}

// O3b-r1-3: the row's activation and the class row are one transaction. A store that refuses the class row leaves the file's row staged,
// so the file is offered again, and the one write that follows finishes both. There is no state with an active row and a class row
// that is behind.
func TestTheFileRowAndTheClassRowMoveTogether(t *testing.T) {
	imp := &recImporter{kind: signv1.Kind_KIND_FILTERS, result: updates.Activated(57)}
	k := newKit(t, func(c *updates.Config) { c.Importers = []updates.Importer{imp} })
	k.put(k.archive(signv1.Kind_KIND_FILTERS, 202612041200, map[string]string{"sources.json": "{}"}, 4))
	k.db.mu.Lock()
	k.db.failStatusSet = errors.New("store failover")
	k.db.mu.Unlock()
	_ = k.eng.Tick(t.Context())
	if b, _ := k.db.bundle("filters", 202612041200); b.State != "staged" {
		t.Fatalf("the row is %q although the class row was refused, want staged", b.State)
	}
	if got := k.db.class("filters"); got.ActiveVersion != nil {
		t.Fatalf("the class row was written although the store refused: %+v", got.ActiveVersion)
	}
	k.db.mu.Lock()
	k.db.failStatusSet = nil
	k.db.mu.Unlock()
	k.tick()
	if b, _ := k.db.bundle("filters", 202612041200); b.State != "active" {
		t.Fatalf("the row is %q, want active", b.State)
	}
	if got := k.db.class("filters"); got.ActiveVersion == nil || *got.ActiveVersion != 57 {
		t.Fatalf("the class row did not follow: %+v", got.ActiveVersion)
	}
}

// O3b-r1-1 and r1-3: an active file that comes again changes nothing, whatever the class row says. A class that was rolled back or
// moved on by an online run is not moved back, and its failure and its held note are not erased by a file that was applied long ago.
func TestAnActiveFileAgainLeavesTheClassRowAlone(t *testing.T) {
	imp := &recImporter{kind: signv1.Kind_KIND_FILTERS, result: updates.Activated(57)}
	k := newKit(t, func(c *updates.Config) { c.Importers = []updates.Importer{imp} })
	arc := k.archive(signv1.Kind_KIND_FILTERS, 202612041200, map[string]string{"sources.json": "{}"}, 4)
	k.put(arc)
	k.tick()
	if b, _ := k.db.bundle("filters", 202612041200); b.State != "active" {
		t.Fatalf("the row is %q, want active", b.State)
	}
	// An online run moved the class on to catalogue 59, and then the source failed.
	st := k.db.class("filters")
	v, ok := int64(59), epoch.Add(-time.Hour)
	st.ActiveVersion, st.Failures, st.LastError, st.LastOKAt = &v, 4, string(updates.CodeUnreachable), &ok
	k.db.mu.Lock()
	k.db.status["filters"] = st
	k.db.mu.Unlock()
	calls := len(imp.calls)
	k.put(arc)
	k.tick()
	got := k.db.class("filters")
	if got.ActiveVersion == nil || *got.ActiveVersion != 59 || got.Failures != 4 || got.LastError != string(updates.CodeUnreachable) ||
		got.LastOKAt == nil || !got.LastOKAt.Equal(ok) {
		t.Fatalf("the same file again changed the class row: %+v", got)
	}
	if len(imp.calls) != calls {
		t.Fatal("the active file went to the importer again")
	}
}
