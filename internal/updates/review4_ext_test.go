package updates_test

import (
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"

	"github.com/Kup1ng/CtrlZ-Panel/internal/updates"
)

// oldFiltersClass makes the filters class older than its age, so an alerts step that ran would raise update_stale.
func oldFiltersClass(k *kit) {
	st := k.db.status["filters"]
	old := epoch.Add(-8 * 24 * time.Hour)
	st.LastOKAt, st.State = &old, "ok"
	k.db.status["filters"] = st
}

// O3b-r4-1: a lease lost while the inbox file is being read ends the pass (no housekeeping, no alerts) and is no strike on the file.
func TestALeaseLostWhileTheInboxFileIsReadEndsThePassAndIsNoStrike(t *testing.T) {
	imp := &recImporter{kind: signv1.Kind_KIND_FILTERS, result: updates.Activated(202612041200)}
	var k *kit
	var armed atomic.Bool
	k = newKit(t, func(c *updates.Config) {
		c.Importers = []updates.Importer{imp}
		// While armed every reading of the clock is two minutes later than the last: the reader of the archive renews at its first Read.
		c.Now = func() time.Time {
			if k != nil && armed.Load() {
				k.clock.Add(2 * time.Minute)
			}
			return k.clock.Now()
		}
	})
	oldFiltersClass(k)
	name := k.put(k.archive(signv1.Kind_KIND_FILTERS, 202612041200, map[string]string{"sources.json": "{}"}, 4))
	lost := func() {
		k.db.mu.Lock()
		k.db.takes, k.db.stealAfter = 0, 1 // the pass's own take succeeds, the reader's renewal does not
		k.db.mu.Unlock()
		armed.Store(true)
		_ = k.eng.Tick(t.Context())
		armed.Store(false)
		k.db.mu.Lock()
		k.db.stealAfter = 0
		k.db.mu.Unlock()
	}
	for i := 0; i < 3; i++ {
		lost()
		if k.db.swept != 0 || len(k.db.openAlerts("update_stale")) != 0 {
			t.Fatalf("pass %d went on to the housekeeping or the alerts after the lease was lost", i+1)
		}
		if names := k.inboxNames(); len(names) != 1 || names[0] != name {
			t.Fatalf("inbox %v: the file was taken", names)
		}
	}
	// Three lost leases are no strike: the next pass, which holds the lease, reads the file at once and does not wait out a hold.
	k.tick()
	if len(imp.calls) != 1 {
		t.Fatalf("the importer ran %d times, want 1: the file was held back for lost leases", len(imp.calls))
	}
}

// rollbackStealer takes the lease from its worker inside Rollback, waits for the beat to cancel it and answers as a cut rollback does.
type rollbackStealer struct {
	k       *kit
	kind    signv1.Kind
	imports int
}

func (s *rollbackStealer) Kind() updates.Kind { return s.kind }
func (s *rollbackStealer) Import(context.Context, fs.FS, *updates.Manifest, updates.Origin) (updates.Result, error) {
	s.imports++
	return updates.Activated(202612041200), nil
}
func (s *rollbackStealer) Rollback(ctx context.Context) (updates.Result, error) {
	s.k.db.mu.Lock()
	s.k.db.stealLease = true
	s.k.db.mu.Unlock()
	<-ctx.Done()
	return updates.Failed(updates.CodeImportFailed), nil
}

// O3b-r4-2: a rollback cut by a lost lease ends the pass: the inbox, the housekeeping and the alerts do not run beside the new holder,
// and the request stays answered import_failed so the rollback is never run twice.
func TestARollbackCutByALostLeaseEndsThePass(t *testing.T) {
	imp := &rollbackStealer{kind: signv1.Kind_KIND_FILTERS}
	var k *kit
	k = newKit(t, func(c *updates.Config) { c.Importers = []updates.Importer{imp} })
	imp.k = k
	updates.SetBeat(k.eng, 5*time.Millisecond)
	oldFiltersClass(k)
	k.put(k.archive(signv1.Kind_KIND_FILTERS, 202612041200, map[string]string{"sources.json": "{}"}, 4))
	id := k.request("rollback", "filters", "", 0)
	_ = k.eng.Tick(t.Context())
	k.db.mu.Lock()
	k.db.stealLease = false
	k.db.mu.Unlock()
	if imp.imports != 0 || len(k.inboxNames()) != 1 {
		t.Fatal("the inbox step ran after the rollback lost the lease")
	}
	if k.db.swept != 0 || len(k.db.openAlerts("update_stale")) != 0 {
		t.Fatal("the housekeeping or the alerts ran after the rollback lost the lease")
	}
	if got := k.result(id); got != "import_failed" {
		t.Fatalf("request answered %q, want import_failed", got)
	}
}

// failingActivator makes the version it was given active (as a second worker that holds the lease now would) and then fails.
type failingActivator struct {
	k    *kit
	kind signv1.Kind
}

func (f *failingActivator) Kind() updates.Kind { return f.kind }
func (f *failingActivator) Import(context.Context, fs.FS, *updates.Manifest, updates.Origin) (updates.Result, error) {
	f.k.db.mu.Lock()
	for i := range f.k.db.bundles {
		f.k.db.bundles[i].State = "active"
	}
	f.k.db.mu.Unlock()
	return updates.Result{}, context.DeadlineExceeded
}
func (f *failingActivator) Rollback(context.Context) (updates.Result, error) {
	return updates.Failed(updates.CodeImportFailed), nil
}

// O3b-r4-4: the undo of a staged version removes its files only when its row was deleted. A row that turned active in the meantime keeps
// its directory.
func TestUndoStageKeepsTheFilesOfARowThatTurnedActive(t *testing.T) {
	imp := &failingActivator{kind: signv1.Kind_KIND_FILTERS}
	var k *kit
	k = newKit(t, func(c *updates.Config) { c.Importers = []updates.Importer{imp} })
	imp.k = k
	k.put(k.archive(signv1.Kind_KIND_FILTERS, 202612041200, map[string]string{"sources.json": "{}"}, 4))
	if err := k.eng.Tick(t.Context()); err == nil {
		t.Fatal("the pass over a failing importer reported nothing")
	}
	dir := filepath.Join(k.bundles, "filters", "202612041200")
	if _, err := os.Stat(dir); err != nil {
		t.Fatalf("the directory of a version in use was removed: %v", err)
	}
	if _, ok := k.db.bundle("filters", 202612041200); !ok {
		t.Fatal("the row of the version in use is gone")
	}
}
