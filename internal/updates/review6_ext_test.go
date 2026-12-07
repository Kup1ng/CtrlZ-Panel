package updates_test

import (
	"context"
	"errors"
	"io/fs"
	"testing"
	"time"

	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"

	"github.com/Kup1ng/CtrlZ-Panel/internal/updates"
)

// finishingImporter takes the lease from its worker, waits for the beat to cancel its context, and then answers with a real result: the
// import had finished its own writes before the cancel was seen.
type finishingImporter struct {
	k      *kit
	kind   signv1.Kind
	answer updates.Result
}

func (f *finishingImporter) Kind() updates.Kind { return f.kind }
func (f *finishingImporter) Import(ctx context.Context, _ fs.FS, _ *updates.Manifest, _ updates.Origin) (updates.Result, error) {
	f.k.db.mu.Lock()
	f.k.db.stealLease = true
	f.k.db.mu.Unlock()
	<-ctx.Done()
	return f.answer, nil
}
func (f *finishingImporter) Rollback(context.Context) (updates.Result, error) {
	return updates.Failed(updates.CodeImportFailed), nil
}

// O3b-r6-1, r6-3: an import that finished while the beat cancelled it is written and its file is closed, and the pass still ends: no
// housekeeping and no alert runs beside the worker that holds the lease now.
func TestAFinishedImportEndsThePassWhenTheLeaseWasLostMeanwhile(t *testing.T) {
	for _, answer := range []updates.Result{updates.Activated(202612041200), updates.Unchanged()} {
		imp := &finishingImporter{kind: signv1.Kind_KIND_FILTERS, answer: answer}
		var k *kit
		k = newKit(t, func(c *updates.Config) { c.Importers = []updates.Importer{imp} })
		imp.k = k
		updates.SetBeat(k.eng, 5*time.Millisecond)
		oldFiltersClass(k)
		k.put(k.archive(signv1.Kind_KIND_FILTERS, 202612041200, map[string]string{"sources.json": "{}"}, 4))
		err := k.eng.Tick(t.Context())
		k.db.mu.Lock()
		k.db.stealLease = false
		k.db.mu.Unlock()
		if err == nil {
			t.Fatalf("%v: the pass went on after the lease was lost", answer.Outcome())
		}
		if k.db.swept != 0 {
			t.Fatalf("%v: the hourly sweep ran after the lease was lost", answer.Outcome())
		}
		if n := len(k.db.openAlerts("update_stale")); n != 0 {
			t.Fatalf("%v: %d alerts raised after the lease was lost", answer.Outcome(), n)
		}
		if names := k.inboxNames(); len(names) != 0 {
			t.Fatalf("%v: inbox %v: the imported file stays", answer.Outcome(), names)
		}
		st := k.db.class("filters")
		if answer.Outcome() == updates.OutcomeUnchanged {
			// Unchanged of an imported file applied nothing (p6-ops 6.2 item 5, O3b review 10): the try is written and the last good time,
			// the state and the failure count stay as they were, so the old success is not renewed by a file that changed nothing.
			if st.LastTryAt == nil || !st.LastTryAt.After(epoch.Add(-time.Hour)) || st.LastOKAt == nil || st.LastOKAt.After(epoch.Add(-time.Hour)) || st.State == "ok" {
				t.Fatalf("%v: class row %+v: want last_try_at written and no success recorded", answer.Outcome(), st)
			}
			continue
		}
		if st.State != "ok" || st.LastOKAt == nil || !st.LastOKAt.After(epoch.Add(-time.Hour)) {
			t.Fatalf("%v: class row %+v: the finished import was not written", answer.Outcome(), st)
		}
	}
}

// O3b-r6-2: a store that fails the read of the upload rows is no strike on a good file, as a lost lease is none.
func TestAStoreErrorBeforeTheFileIsReadIsNoStrike(t *testing.T) {
	imp := &recImporter{kind: signv1.Kind_KIND_FILTERS, result: updates.Activated(202612041200)}
	k := newKit(t, func(c *updates.Config) { c.Importers = []updates.Importer{imp} })
	k.put(k.archive(signv1.Kind_KIND_FILTERS, 202612041200, map[string]string{"sources.json": "{}"}, 4))
	k.db.mu.Lock()
	k.db.failUploads = errors.New("store failover")
	k.db.mu.Unlock()
	for i := 0; i < 4; i++ {
		if err := k.eng.Tick(t.Context()); err == nil {
			t.Fatalf("pass %d: a store that fails is not reported", i+1)
		}
	}
	k.db.mu.Lock()
	k.db.failUploads = nil
	k.db.mu.Unlock()
	k.tick()
	if len(imp.calls) != 1 {
		t.Fatalf("the importer ran %d times, want 1: the file was held back for a store error", len(imp.calls))
	}
}

// O3b-r6-4: a store error that repeats for one kind only is no strike on its file, and the file does not starve the ones behind it: the
// pass goes on to the next file.
func TestAFileWhoseKindTheStoreCannotReadDoesNotBlockTheInbox(t *testing.T) {
	imp := &recImporter{kind: signv1.Kind_KIND_FILTERS, result: updates.Activated(202612041200)}
	k := newKit(t, func(c *updates.Config) { c.Importers = []updates.Importer{imp} })
	k.tick() // the start of the engine reads every kind; the failure is armed after it
	// The filters file is the oldest.
	k.put(k.archive(signv1.Kind_KIND_FILTERS, 202612041200, map[string]string{"sources.json": "{}"}, 4))
	k.put(k.archive(signv1.Kind_KIND_NODE, 202612041300, map[string]string{"f": "x"}, 0, 1))
	k.db.mu.Lock()
	k.db.failKind, k.db.failKindErr = "filters", errors.New("a row of this kind cannot be scanned")
	k.db.mu.Unlock()
	for i := 0; i < 4; i++ {
		if err := k.eng.Tick(t.Context()); err == nil {
			t.Fatalf("pass %d: a store that fails is not reported", i+1)
		}
	}
	if _, ok := k.db.bundle("node", 202612041300); !ok {
		t.Fatal("the file behind the one the store cannot read is still waiting")
	}
	k.db.mu.Lock()
	k.db.failKindErr = nil
	k.db.mu.Unlock()
	k.tick()
	if len(imp.calls) != 1 {
		t.Fatalf("the importer ran %d times, want 1: the file was held back for a store error", len(imp.calls))
	}
}
