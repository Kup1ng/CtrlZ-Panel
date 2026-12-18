//go:build linux

package hostcli

import (
	"context"
	"io"
	"os"
	"strings"
	"testing"

	"filippo.io/age"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/backup"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/catalog"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/restore"
)

// stubHost is a restore.Host that only counts the start of the services; the embedded nil interface makes any other call a panic, which
// is the point: abort and the refusals touch nothing else.
type stubHost struct {
	restore.Host
	started int
}

func (h *stubHost) StartServices(context.Context) error { h.started++; return nil }

// Before `backup init` there is no repository and no key: the restore stops before it reads an identity or records anything.
func TestRestoreWithoutARepositoryFailsAndRecordsNothing(t *testing.T) {
	e, ops := restoreEnv(t)
	called := false
	d := RestoreDeps{Identities: func(string, io.Reader) ([]age.Identity, error) { called = true; return nil, nil }}
	if code, _, _ := runRestoreCLI(t, e, d, "full", "--confirm", "x"); code != ExitFailed {
		t.Fatalf("exit %d", code)
	}
	if called {
		t.Error("an identity was read before the chain was checked")
	}
	if _, err := os.Stat(restore.Path(ops)); err == nil {
		t.Fatal("a failed restore recorded itself")
	}
}

// abort removes the record and starts the services, once; with no record there is nothing to abort; after the data moved it refuses.
func TestRestoreAbort(t *testing.T) {
	e, ops := restoreEnv(t)
	h := &stubHost{}
	d := RestoreDeps{Host: func(*backup.Env, []catalog.Line, io.Writer) restore.Host { return h }}
	if code, _, _ := runRestoreCLI(t, e, d, "abort"); code != ExitFailed || h.started != 0 {
		t.Fatalf("no restore: exit %d, started %d", code, h.started)
	}
	if err := restore.Save(restore.Path(ops), restore.State{StartedAt: "2026-12-01T10:00:00Z", Step: 1}); err != nil {
		t.Fatal(err)
	}
	if code, _, errs := runRestoreCLI(t, e, d, "abort"); code != ExitOK || h.started != 1 {
		t.Fatalf("abort: exit %d, started %d, %q", code, h.started, errs)
	}
	if _, err := os.Stat(restore.Path(ops)); err == nil {
		t.Fatal("abort left restore.json")
	}
	if err := restore.Save(restore.Path(ops), restore.State{StartedAt: "2026-12-01T10:00:00Z", Step: 4, PreRestore: "/x/data.pre-restore-1"}); err != nil {
		t.Fatal(err)
	}
	if code, _, _ := runRestoreCLI(t, e, d, "abort"); code != ExitFailed || h.started != 1 {
		t.Fatalf("after the move: exit %d, started %d", code, h.started)
	}
	if _, err := os.Stat(restore.Path(ops)); err != nil {
		t.Fatal("a refused abort removed restore.json")
	}
}

// C1-r1-2: an identity read from standard input leaves nothing there for the typed answers of a closing-only restore, so the pair is refused
// before an identity is read, for a new restore and for a resume whose restore.json holds the flag.
func TestAnIdentityOnStdinIsRefusedWithAClosingOnlyRestore(t *testing.T) {
	e, ops := restoreEnv(t)
	read := false
	d := RestoreDeps{Identities: func(string, io.Reader) ([]age.Identity, error) { read = true; return nil, nil }}
	if code, _, errs := runRestoreCLI(t, e, d, "full", "--closing-only", "mistake", "--identity", "-"); code != ExitUsage || !strings.Contains(errs, "--identity FILE") {
		t.Fatalf("a new restore: exit %d, %q", code, errs)
	}
	if err := restore.Save(restore.Path(ops), restore.State{StartedAt: "2026-12-01T10:00:00Z", Step: 2, Flags: []string{"closing-only:mistake"}}); err != nil {
		t.Fatal(err)
	}
	if code, _, _ := runRestoreCLI(t, e, d, "full", "--resume", "--identity", "-"); code != ExitUsage {
		t.Fatalf("a resume: exit %d", code)
	}
	if read {
		t.Error("an identity was read")
	}
	// Without the flag the identity may come from standard input: the run goes on to the repository, which this test has not made.
	if err := restore.Save(restore.Path(ops), restore.State{StartedAt: "2026-12-01T10:00:00Z", Step: 2}); err != nil {
		t.Fatal(err)
	}
	if code, _, _ := runRestoreCLI(t, e, d, "full", "--resume", "--identity", "-"); code == ExitUsage {
		t.Fatalf("a restore without the flag was refused as usage")
	}
}
