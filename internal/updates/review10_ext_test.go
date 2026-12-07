package updates_test

import (
	"errors"
	"testing"
	"time"

	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"

	"github.com/Kup1ng/CtrlZ-Panel/internal/updates"
)

// O3b-r1-1 and r1-3: an imported file the importer answers Unchanged applied nothing, so the class row keeps its failure streak, its held
// note and its last good time: update_failed and update_stale must not close because of a file that fed nothing.
func TestUnchangedOfAFileRecordsNoSuccess(t *testing.T) {
	imp := &recImporter{kind: signv1.Kind_KIND_FILTERS, result: updates.Unchanged()}
	k := newKit(t, func(c *updates.Config) { c.Importers = []updates.Importer{imp} })
	old := epoch.Add(-72 * time.Hour)
	st := k.db.class("filters")
	st.Failures, st.LastError, st.AvailableNote, st.LastOKAt = 4, string(updates.CodeUnreachable), "approval-page", &old
	k.db.mu.Lock()
	k.db.status["filters"] = st
	k.db.mu.Unlock()
	k.put(k.archive(signv1.Kind_KIND_FILTERS, 202612041200, map[string]string{"sources.json": "{}"}, 3))
	k.tick()
	if len(imp.calls) != 1 {
		t.Fatalf("the importer was called %d times, want 1", len(imp.calls))
	}
	got := k.db.class("filters")
	if got.Failures != 4 || got.LastError != string(updates.CodeUnreachable) || got.AvailableNote != "approval-page" ||
		got.LastOKAt == nil || !got.LastOKAt.Equal(old) || got.State == "ok" {
		t.Fatalf("Unchanged was recorded as a success: %+v", got)
	}
	if got.ActiveVersion != nil {
		t.Fatalf("Unchanged activated a version: %+v", got.ActiveVersion)
	}
}

// O3b-r1-2: a failed import writes the file's row and the class row together. A store that refuses the class row leaves the file's row
// staged, so the next pass sends the file to the importer again and the failure is counted then; it is never lost behind a failed row
// that the next pass takes for "the same file again".
func TestAFailedImportAndItsClassRowMoveTogether(t *testing.T) {
	imp := &recImporter{kind: signv1.Kind_KIND_FILTERS, result: updates.Failed(updates.CodeBadFile)}
	k := newKit(t, func(c *updates.Config) { c.Importers = []updates.Importer{imp} })
	k.put(k.archive(signv1.Kind_KIND_FILTERS, 202612041200, map[string]string{"sources.json": "{}"}, 3))
	k.db.mu.Lock()
	k.db.failStatusSet = errors.New("store failover")
	k.db.mu.Unlock()
	_ = k.eng.Tick(t.Context())
	if b, _ := k.db.bundle("filters", 202612041200); b.State == "failed" {
		t.Fatalf("the row says failed although the class row was refused: %+v", b)
	}
	if got := k.db.class("filters"); got.Failures != 0 {
		t.Fatalf("the class row was written although the store refused: %+v", got)
	}
	k.db.mu.Lock()
	k.db.failStatusSet = nil
	k.db.mu.Unlock()
	k.tick()
	if b, _ := k.db.bundle("filters", 202612041200); b.State != "failed" || b.ErrorCode != "bad_file" {
		t.Fatalf("the row after the retry: %+v, want failed bad_file", b)
	}
	if got := k.db.class("filters"); got.Failures != 1 || got.LastError != "bad_file" {
		t.Fatalf("the class row did not count the failure: %+v", got)
	}
}
