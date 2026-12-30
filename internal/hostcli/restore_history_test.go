package hostcli

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/backup"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/catalog"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/restore"
)

// sysRunner answers the one query of a `wal` run, the system identifier, and nothing else.
type sysRunner struct{ captureRunner }

func (s *sysRunner) RunStdin(ctx context.Context, in io.Reader, name string, args ...string) ([]byte, error) {
	if len(args) >= 2 && args[1] == "psql" {
		return []byte("7512345678901234567\n"), nil
	}
	return s.captureRunner.RunStdin(ctx, in, name, args...)
}

// BACKUPFIX-C2-1: on a new server `walarchive/.on` is not there when the real server first starts, so archive_command drops the history
// file of the new timeline. The host that `restore full` builds puts it into the server's repository itself.
//
// Mutation: realHost without ArchiveHistory (KeepHistory fails and no restore gets past step 7).
func TestTheRestoreHostArchivesTheHistoryWithoutOn(t *testing.T) {
	e, _ := restoreEnv(t)
	e.Backup.Run = &sysRunner{}
	p := &e.Backup.Paths
	for _, d := range []string{p.WALArchive, p.Staging} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	ctx := context.Background()
	be, bd := e.backupEnv("restore full")
	be.Lock = &r6Lock{} // the file lock is Linux only, and this test is about the wiring
	keys := filepath.Join(t.TempDir(), "keys")
	if _, err := backup.Keygen(keys, nil); err != nil {
		t.Fatal(err)
	}
	recips, err := os.ReadFile(filepath.Join(keys, "recipients.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := be.Init(ctx, recips, -1); err != nil {
		t.Fatal(err)
	}
	if _, err := be.WALRun(ctx); err != nil { // the chain the restore was made from
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(p.WALArchive, ".on")); err != nil {
		t.Fatal(err)
	}
	h := RestoreDeps{}.realHost(be, bd, nil, io.Discard)
	h.PGData = t.TempDir()
	if err := os.MkdirAll(filepath.Join(h.PGData, "pg_wal"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(h.PGData, "pg_wal", "00000002.history"), []byte("1\t0/5000000\tx\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := h.KeepHistory(ctx, 2); err != nil {
		t.Fatal(err)
	}
	files, err := catalog.ReadFiles(p.Repo)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := be.LocalKeys()
	if err != nil {
		t.Fatal(err)
	}
	chain, err := catalog.Verify(files, signed, nil)
	if err != nil {
		t.Fatal(err)
	}
	last := chain.Lines[len(chain.Lines)-1]
	if last.Kind != catalog.KindWAL || last.Name != "00000002.history.zst.age" || last.Timeline != 2 {
		t.Fatalf("the last line: %+v", last)
	}
	if _, err := os.Stat(filepath.Join(p.Repo, filepath.FromSlash(backup.HistoryObject(2)))); err != nil {
		t.Fatal(err)
	}
}

// A restore killed between the object of the history file and its line is resumed: the up-front verify does not stop it for that one
// object, which step 7 writes again. A stray object of any other timeline still does.
//
// Mutations: restoreFull without Forgive, or forgiving whatever timeline the object is of.
func TestAResumeIsNotStoppedByItsOwnStrayHistory(t *testing.T) {
	e, ops := restoreEnv(t)
	c := newR7Chain(t, e.Backup.Paths.Repo)
	r7Put(t, e.Backup.Paths.Repo, backup.HistoryObject(2), []byte("half an object"))
	for tl, want := range map[int]int{2: ExitOK, 3: ExitFailed} {
		st := restore.State{StartedAt: "2026-12-01T12:00:00Z", StoppedAt: "2026-12-01T12:00:00Z", FinishedAt: "2026-12-01T13:00:00Z", Step: 10, NewTimeline: tl}
		if err := restore.Save(restore.Path(ops), st); err != nil {
			t.Fatal(err)
		}
		res := r7Full(t, e, &r7Host{data: t.TempDir()}, "--resume", "--verify-key", c.vk)
		if res.code != want {
			t.Errorf("new timeline %d: exit %d, want %d: %q", tl, res.code, want, res.err)
		}
		if want == ExitFailed && !strings.Contains(res.err, "an object has no line: "+backup.HistoryObject(2)) {
			t.Errorf("new timeline %d: %q", tl, res.err)
		}
	}
}
