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

// O3b-r1-1 (round 8): a class that was failing for its own reason gets that code back when the start finds the tree sound, and not an
// empty one next to a failure count.
func TestTreeMissingGivesBackTheCodeItCovered(t *testing.T) {
	k := newKit(t, nil)
	k.db.bundles = []store.Bundle{{ID: uuid.New(), Kind: "node", Version: 202612041200, State: "active"}}
	far := epoch.Add(24 * time.Hour)
	st := k.db.status["filters"]
	st.Failures, st.LastError, st.NextTryAt = 3, string(updates.CodeUnreachable), &far
	k.db.status["filters"] = st
	for i := 0; i < 2; i++ {
		if err := k.eng.Tick(t.Context()); err == nil {
			t.Fatal("the pass over a tree that is not the tree reports nothing")
		}
	}
	if got := k.db.class("filters"); got.LastError != string(updates.CodeTreeMissing) {
		t.Fatalf("filters last_error %q while the tree is missing", got.LastError)
	}
	if err := os.MkdirAll(filepath.Join(k.bundles, "node", "202612041200"), 0o755); err != nil {
		t.Fatal(err)
	}
	k.tick()
	got := k.db.class("filters")
	if got.LastError != string(updates.CodeUnreachable) || got.Failures != 3 {
		t.Fatalf("the code of the class's own failure was lost: %+v", got)
	}
}

// O3b-r1-5: the importer activated a filters file and BundleActivate failed. The row stays staged and the file comes again; the importer
// answers Unchanged for what it holds, and that answer is the activation the rows missed.
func TestAnImporterThatAnswersUnchangedForAStagedRowActivatesIt(t *testing.T) {
	imp := &recImporter{kind: signv1.Kind_KIND_FILTERS, result: updates.Activated(202612041200)}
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
	imp.result = updates.Unchanged()
	k.tick()
	if b, _ := k.db.bundle("filters", 202612041200); b.State != "active" {
		t.Fatalf("the row is %q after the importer said Unchanged, want active", b.State)
	}
	got := k.db.class("filters")
	if got.ActiveVersion == nil || *got.ActiveVersion != 202612041200 {
		t.Fatalf("the class row does not name the version in use: %+v", got.ActiveVersion)
	}
}

// O3b-r1-5, second window: the row was activated and the write of the class row failed. The file comes again as "the same file", and the
// class row is brought up to the row.
func TestAFileWhoseRowIsActiveButWhoseClassRowIsBehindCatchesUp(t *testing.T) {
	imp := &recImporter{kind: signv1.Kind_KIND_FILTERS, result: updates.Activated(202612041200)}
	k := newKit(t, func(c *updates.Config) { c.Importers = []updates.Importer{imp} })
	k.put(k.archive(signv1.Kind_KIND_FILTERS, 202612041200, map[string]string{"sources.json": "{}"}, 4))
	k.db.mu.Lock()
	k.db.failStatusSet = errors.New("store failover")
	k.db.mu.Unlock()
	_ = k.eng.Tick(t.Context())
	if b, _ := k.db.bundle("filters", 202612041200); b.State != "active" {
		t.Fatalf("the row is %q, want active", b.State)
	}
	if got := k.db.class("filters"); got.ActiveVersion != nil {
		t.Fatalf("the class row was written although the store refused: %+v", got.ActiveVersion)
	}
	k.db.mu.Lock()
	k.db.failStatusSet = nil
	k.db.mu.Unlock()
	k.tick()
	got := k.db.class("filters")
	if got.ActiveVersion == nil || *got.ActiveVersion != 202612041200 {
		t.Fatalf("the class row did not catch up: %+v", got.ActiveVersion)
	}
}
