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
	k.put(k.archive(signv1.Kind_KIND_FILTERS, 202612041200, map[string]string{"sources.json": "{}"}, 4))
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
	k.put(k.archive(signv1.Kind_KIND_FILTERS, 202612041200, map[string]string{"sources.json": "{}"}, 4))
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

// O3b-r1-2 (round 10): a file answered Unchanged leaves the start of the failure streak alone. A class that failed once, then gets a file
// that fed nothing 23 hours later, still reaches the 24-hour arm of update_failed at hour 25; a streak that restarted at the Unchanged file
// would not open the alert for another day.
func TestUnchangedOfAFileKeepsTheStartOfTheFailureStreak(t *testing.T) {
	imp := &recImporter{kind: signv1.Kind_KIND_FILTERS, result: updates.Failed(updates.CodeBadFile)}
	k := newKit(t, func(c *updates.Config) { c.Importers = []updates.Importer{imp} })
	k.put(k.archive(signv1.Kind_KIND_FILTERS, 202612041200, map[string]string{"sources.json": "{}"}, 4))
	k.tick()
	if got := k.db.class("filters"); got.Failures != 1 {
		t.Fatalf("the first file did not count as a failure: %+v", got)
	}
	k.clock.Add(23 * time.Hour)
	imp.result = updates.Unchanged()
	k.put(k.archive(signv1.Kind_KIND_FILTERS, 202612041300, map[string]string{"sources.json": "{}"}, 4))
	k.tick()
	if got := k.db.class("filters"); got.Failures != 1 || got.LastError != string(updates.CodeBadFile) {
		t.Fatalf("Unchanged touched the failure: %+v", got)
	}
	if n := len(k.db.openAlerts("update_failed")); n != 0 {
		t.Fatalf("%d update_failed alerts at hour 23, want none: one failure is not a streak yet", n)
	}
	k.clock.Add(2 * time.Hour)
	k.tick()
	if n := len(k.db.openAlerts("update_failed")); n != 1 {
		t.Fatalf("%d update_failed alerts at hour 25, want 1: the Unchanged file restarted the streak", n)
	}
}

// O3b-r1-2 (round 10): an available release that the staged file covers (its number is at or below the file's version) is cleared by an
// Unchanged answer, and a newer one stays.
func TestUnchangedOfAFileClearsOnlyTheAvailableReleaseItCovers(t *testing.T) {
	for _, c := range []struct{ have, want string }{{"202612041100", ""}, {"202612041200", ""}, {"202612041300", "202612041300"}} {
		imp := &recImporter{kind: signv1.Kind_KIND_FILTERS, result: updates.Unchanged()}
		k := newKit(t, func(cfg *updates.Config) { cfg.Importers = []updates.Importer{imp} })
		st := k.db.class("filters")
		st.AvailableVersion = c.have
		k.db.mu.Lock()
		k.db.status["filters"] = st
		k.db.mu.Unlock()
		k.put(k.archive(signv1.Kind_KIND_FILTERS, 202612041200, map[string]string{"sources.json": "{}"}, 4))
		k.tick()
		if len(imp.calls) != 1 {
			t.Fatalf("%s: the importer was called %d times, want 1", c.have, len(imp.calls))
		}
		if got := k.db.class("filters"); got.AvailableVersion != c.want {
			t.Fatalf("available_version %q after a file of 202612041200, want %q", got.AvailableVersion, c.want)
		}
	}
}
