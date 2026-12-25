package hostcli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/backup"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/catalog"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/restore"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/restore/facts"
)

// What the operator reads after a failed run. A refusal of the replay names the rule, says that no fact is left out and gives the way
// that is open for this restore. Mutations: the advice to resume for a refusal; offering the data back where PutBackRefusal refuses it.
func TestRestoreStoppedSaysTheWaysOn(t *testing.T) {
	refused := fmt.Errorf("restore: step 8 (facts and key lines): %w", &facts.Refused{State: "23505", Table: "analytics_read_floors", Rule: "analytics_read_floors_scope_uq"})
	moved := restore.State{Step: 7, PreRestore: "/data.pre-restore-20261201T090000Z"}
	replaced := moved
	replaced.Secrets = true
	early := restore.State{Step: 2}
	undone := moved
	undone.PutBack = "/data.discarded-restore-20261201T100000Z"
	for _, tc := range []struct {
		name    string
		st      restore.State
		err     error
		want    []string
		without []string
	}{
		{"a refusal", moved, refused, []string{"--put-data-back", "No fact is ever left out"}, []string{"fix the cause"}},
		{"a refusal where the data cannot go back", replaced, refused, []string{"secret files", replaced.PreRestore, "No fact is ever left out"}, []string{"--put-data-back"}},
		{"another failure after the move", moved, errors.New("boom"), []string{"fix the cause", "--put-data-back"}, []string{"No fact"}},
		{"a failure before the move", early, errors.New("boom"), []string{"fix the cause", "before the data moved"}, []string{"--put-data-back"}},
		{"after the move, where the data cannot go back", replaced, errors.New("boom"), []string{"fix the cause"}, []string{"restore abort"}},
		{"a resume of a restore that is being undone", undone, errors.New("boom"), []string{"being undone", "--put-data-back"}, []string{"--resume"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, ops := restoreEnv(t)
			var errb bytes.Buffer
			e.Stderr = &errb
			if err := restore.Save(restore.Path(ops), tc.st); err != nil {
				t.Fatal(err)
			}
			sayRestoreStopped(e, ops, tc.err)
			got := errb.String()
			for _, w := range tc.want {
				if !strings.Contains(got, w) {
					t.Errorf("missing %q in %q", w, got)
				}
			}
			for _, w := range tc.without {
				if strings.Contains(got, w) {
					t.Errorf("%q must not be said: %q", w, got)
				}
			}
		})
	}
}

// `restore abort --put-data-back` reaches PutDataBack; a plain `abort` of the same restore stays refused and moves nothing. The body of
// the command is called without the host lock, which needs Linux; scripts/compose-restore-e2e.sh runs the command itself.
func TestRestoreAbortPutDataBackCommand(t *testing.T) {
	e, ops := restoreEnv(t)
	data := filepath.Join(t.TempDir(), "data")
	old := data + ".pre-restore-20261201T090000Z"
	for dir, what := range map[string]string{data: "restored", old: "newest"} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "which"), []byte(what), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := restore.Save(restore.Path(ops), restore.State{Step: 7, PreRestore: old}); err != nil {
		t.Fatal(err)
	}
	d := RestoreDeps{Host: func(_ *backup.Env, _ []catalog.Line, out io.Writer) restore.Host {
		return &restore.RealHost{Run: &captureRunner{}, Script: "/x/host-backup.sh", PGData: data, Feed: t.TempDir(), Ops: ops, Out: out}
	}}
	var out, errb bytes.Buffer
	e.Stdout, e.Stderr = &out, &errb
	if code := restoreAbort(context.Background(), e, d, false); code != ExitFailed || !strings.Contains(errb.String(), "--put-data-back") {
		t.Fatalf("a plain abort after the move: %d %q", code, errb.String())
	}
	errb.Reset()
	if code := restoreAbort(context.Background(), e, d, true); code != ExitOK || !strings.Contains(out.String(), "undone") {
		t.Fatalf("put the data back: %d %q %q", code, out.String(), errb.String())
	}
	if b, err := os.ReadFile(filepath.Join(data, "which")); err != nil || string(b) != "newest" {
		t.Errorf("the data directory holds %q %v", b, err)
	}
	if _, err := os.Stat(restore.Path(ops)); err == nil {
		t.Error("the restore is still open")
	}
}

// `restore cleanup` and the nightly run remove the data directory that an undone restore could not, and say so. Mutation: without the
// call of restore.SweepUndone the copy of the database stays on the disk with no command that knows about it.
func TestRestoreCleanupRemovesWhatAnUndoLeft(t *testing.T) {
	for _, now := range []bool{true, false} {
		e, ops := restoreEnv(t)
		data := filepath.Join(t.TempDir(), "data")
		left := data + ".discarded-restore-20261201T095900Z"
		for _, d := range []string{data, left} {
			if err := os.MkdirAll(d, 0o700); err != nil {
				t.Fatal(err)
			}
		}
		d := RestoreDeps{PGData: data, Host: func(_ *backup.Env, _ []catalog.Line, out io.Writer) restore.Host {
			return &restore.RealHost{Run: &captureRunner{}, Script: "/x/host-backup.sh", PGData: data, Feed: t.TempDir(), Ops: ops, Out: out}
		}}
		code, out, errs := runCleanup(e, d, now)
		if code != ExitOK || !strings.Contains(out, filepath.Base(left)) || strings.Contains(out, "there is no old data volume") {
			t.Errorf("now=%v: exit %d, out %q, err %q", now, code, out, errs)
		}
		if _, err := os.Stat(left); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("now=%v: the discarded data is still there (%v)", now, err)
		}
		if _, err := os.Stat(data); err != nil {
			t.Errorf("now=%v: the data directory: %v", now, err)
		}
	}
}
