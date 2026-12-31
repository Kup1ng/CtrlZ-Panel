package updates_test

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"

	"github.com/Kup1ng/CtrlZ-Panel/internal/updates"
)

// lateRollback takes the lease from its worker inside Rollback, waits for the beat to cancel it, and then answers with a real verdict: the
// importer's own tables changed whatever the lease says.
type lateRollback struct {
	k      *kit
	kind   signv1.Kind
	answer updates.Result
}

func (l *lateRollback) Kind() updates.Kind { return l.kind }
func (l *lateRollback) Import(context.Context, fs.FS, *updates.Manifest, updates.Origin) (updates.Result, error) {
	return updates.Activated(202612041200), nil
}
func (l *lateRollback) Rollback(ctx context.Context) (updates.Result, error) {
	l.k.db.mu.Lock()
	l.k.db.stealLease = true
	l.k.db.mu.Unlock()
	<-ctx.Done()
	return l.answer, nil
}

// O3b-r5-1, r5-4: a rollback that finished and said Activated is written even though the beat cancelled the importer before the answer was
// read: the request is answered ok and active_version moves. The pass still ends.
func TestAFinishedRollbackIsWrittenWhenTheLeaseWasLostMeanwhile(t *testing.T) {
	imp := &lateRollback{kind: signv1.Kind_KIND_FILTERS, answer: updates.Activated(202611010000)}
	var k *kit
	k = newKit(t, func(c *updates.Config) { c.Importers = []updates.Importer{imp} })
	imp.k = k
	updates.SetBeat(k.eng, 5*time.Millisecond)
	oldFiltersClass(k)
	id := k.request("rollback", "filters", "", 0)
	err := k.eng.Tick(t.Context())
	k.db.mu.Lock()
	k.db.stealLease = false
	k.db.mu.Unlock()
	if err == nil {
		t.Fatal("the pass went on after the lease was lost")
	}
	if got := k.result(id); got != "ok" {
		t.Fatalf("request answered %q, want ok: the finished rollback was dropped", got)
	}
	if st := k.db.class("filters"); st.ActiveVersion == nil || *st.ActiveVersion != 202611010000 {
		t.Fatalf("active_version %v, want 202611010000", st.ActiveVersion)
	}
}

// lostImporter takes the lease inside Import, waits for the beat to cancel it and answers as a cut import does.
type lostImporter struct {
	k    *kit
	kind signv1.Kind
}

func (l *lostImporter) Kind() updates.Kind { return l.kind }
func (l *lostImporter) Import(ctx context.Context, _ fs.FS, _ *updates.Manifest, _ updates.Origin) (updates.Result, error) {
	l.k.db.mu.Lock()
	l.k.db.stealLease = true
	l.k.db.mu.Unlock()
	<-ctx.Done()
	return updates.Result{}, ctx.Err()
}
func (l *lostImporter) Rollback(context.Context) (updates.Result, error) {
	return updates.Failed(updates.CodeImportFailed), nil
}

// O3b-r5-3, r5-5: a worker that lost the lease under its importer deletes neither the staged row nor its directory: the new holder may be
// importing from them.
func TestALostLeaseLeavesTheStagedRowAndItsFilesToTheNewHolder(t *testing.T) {
	imp := &lostImporter{kind: signv1.Kind_KIND_FILTERS}
	var k *kit
	k = newKit(t, func(c *updates.Config) { c.Importers = []updates.Importer{imp} })
	imp.k = k
	updates.SetBeat(k.eng, 5*time.Millisecond)
	k.put(k.archive(signv1.Kind_KIND_FILTERS, 202612041200, map[string]string{"sources.json": "{}"}, 4))
	if err := k.eng.Tick(t.Context()); err == nil {
		t.Fatal("the pass went on after the lease was lost")
	}
	k.db.mu.Lock()
	k.db.stealLease = false
	k.db.mu.Unlock()
	if _, ok := k.db.bundle("filters", 202612041200); !ok {
		t.Fatal("the staged row was deleted by a worker that no longer holds the lease")
	}
	if _, err := os.Stat(filepath.Join(k.bundles, "filters", "202612041200")); err != nil {
		t.Fatalf("the version directory was removed by a worker that no longer holds the lease: %v", err)
	}
	if len(k.inboxNames()) != 1 {
		t.Fatalf("inbox %v: the file must stay for the new holder", k.inboxNames())
	}
}

// O3b-r5-2: a store that fails the renewal inside the reader is no strike on a good file, as a lost lease is none.
func TestAStoreErrorWhileTheInboxFileIsReadIsNoStrike(t *testing.T) {
	imp := &recImporter{kind: signv1.Kind_KIND_FILTERS, result: updates.Activated(202612041200)}
	var k *kit
	var armed atomic.Bool
	k = newKit(t, func(c *updates.Config) {
		c.Importers = []updates.Importer{imp}
		c.Now = func() time.Time {
			if k != nil && armed.Load() {
				k.clock.Add(2 * time.Minute)
			}
			return k.clock.Now()
		}
	})
	k.put(k.archive(signv1.Kind_KIND_FILTERS, 202612041200, map[string]string{"sources.json": "{}"}, 4))
	for i := 0; i < 4; i++ {
		k.db.mu.Lock()
		k.db.takes, k.db.takeErr, k.db.takeErrAfter = 0, errors.New("store failover"), 1 // the pass's own take succeeds, the reader's renewal fails
		k.db.mu.Unlock()
		start := k.clock.Now()
		armed.Store(true)
		_ = k.eng.Tick(t.Context())
		armed.Store(false)
		k.clock.Add(start.Sub(k.clock.Now())) // the jumps of the armed clock must not outlast a hold
		k.db.mu.Lock()
		k.db.takeErr = nil
		k.db.mu.Unlock()
		if len(imp.calls) != 0 {
			t.Fatalf("pass %d: the importer ran on a file the reader never finished", i+1)
		}
	}
	// Four failed reads are no strike: the next pass reads the file at once and does not wait out a hold.
	k.tick()
	if len(imp.calls) != 1 {
		t.Fatalf("the importer ran %d times, want 1: the file was held back for a store error", len(imp.calls))
	}
}
