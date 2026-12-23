package backup

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// TestAWALRunWritesNoFirstLineIntoAnEmptiedRepositoryWhileARestoreIsOpen (C1R-SEC-r3-1): the operator of an in-place `restore full --last` may empty the server
// repository, and the per-minute run takes no host lock. With a restore open and no catalog file in the repository the run must not start a chain there (it
// would have no history and the restore would take it for the server's own); the queue waits, and once the catalog is there (the restore seeds it) the run
// goes on. Outside a restore the first run of a new repository still writes the first line. Mutation: without the check the run archives the segment and
// signs line 1 of a chain with no history.
func TestAWALRunWritesNoFirstLineIntoAnEmptiedRepositoryWhileARestoreIsOpen(t *testing.T) {
	r := newRig(t)
	if err := os.MkdirAll(r.env.Paths.Ops, 0o700); err != nil {
		t.Fatal(err)
	}
	open := filepath.Join(r.env.Paths.Ops, "restore.json")
	if err := os.WriteFile(open, []byte(`{"version":1,"started_at":"2026-12-01T09:00:00Z","step":2}`), 0o600); err != nil {
		t.Fatal(err)
	}
	const seg = "000000010000000000000003"
	r.queue(seg, "segment three")
	if _, err := r.env.WALRun(testCtx()); !errors.Is(err, ErrCatalogMissingInRestore) {
		t.Fatalf("the run in an empty repository during a restore: %v", err)
	}
	if n := len(r.lines()); n != 0 {
		t.Fatalf("a chain was started with %d lines", n)
	}
	if _, err := os.Lstat(filepath.Join(r.env.Paths.WALArchive, seg)); err != nil {
		t.Fatalf("the queued segment did not wait: %v", err)
	}
	// A repository that does not exist at all is the same.
	if err := os.RemoveAll(r.env.Paths.Repo); err != nil {
		t.Fatal(err)
	}
	if _, err := r.env.WALRun(testCtx()); !errors.Is(err, ErrCatalogMissingInRestore) {
		t.Fatalf("the run with no repository directory: %v", err)
	}
	// The restore is not open: the first run of a new repository starts its chain as before.
	if err := os.MkdirAll(filepath.Join(r.env.Paths.Repo, "wal"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(open); err != nil {
		t.Fatal(err)
	}
	rep, err := r.env.WALRun(testCtx())
	if err != nil || rep.Archived != 1 {
		t.Fatalf("outside a restore: %+v %v", rep, err)
	}
	// With a catalog in place a restore does not stop the run (its own drain is such a run).
	if err := os.WriteFile(open, []byte(`{"version":1,"started_at":"2026-12-01T09:00:00Z","step":3}`), 0o600); err != nil {
		t.Fatal(err)
	}
	r.queue("000000010000000000000004", "segment four")
	if rep, err := r.env.WALRun(testCtx()); err != nil || rep.Archived != 1 {
		t.Fatalf("during a restore, with a catalog: %+v %v", rep, err)
	}
}
