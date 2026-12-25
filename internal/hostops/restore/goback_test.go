package restore

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// The fake runner answers the verbs; the renames and removals are real ones in a temporary directory. That the services of a real stack stop, and start
// again on the data that was put back, is for scripts/compose-restore-e2e.sh, which GitHub runs.

// openAtStep8 is a restore that step 8 keeps failing in: the old data under its saved name, the restored cluster in the data directory.
func openAtStep8(t *testing.T) (*RealHost, *scriptRunner, Config, State) {
	t.Helper()
	h, r := newHost(t)
	st := State{Step: 7, StartedAt: "2026-12-01T09:00:00Z", StoppedAt: "2026-12-01T09:00:00Z", PreRestore: h.PGData + ".pre-restore-20261201T090000Z"}
	if err := os.MkdirAll(st.PreRestore, 0o700); err != nil {
		t.Fatal(err)
	}
	mark(t, st.PreRestore, "newest")
	mark(t, h.PGData, "restored")
	if err := Save(Path(h.Ops), st); err != nil {
		t.Fatal(err)
	}
	return h, r, Config{Ops: h.Ops, Host: h, Now: h.Now}, st
}

func mark(t *testing.T, dir, what string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, "which"), []byte(what), 0o600); err != nil {
		t.Fatal(err)
	}
}

func which(dir string) string {
	b, err := os.ReadFile(filepath.Join(dir, "which"))
	if err != nil {
		return ""
	}
	return string(b)
}

func siblings(t *testing.T, h *RealHost) []string {
	t.Helper()
	ents, err := os.ReadDir(filepath.Dir(h.PGData))
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range ents {
		if strings.HasPrefix(e.Name(), filepath.Base(h.PGData)) {
			out = append(out, e.Name())
		}
	}
	return out
}

// startSpy looks at the disk at the moment the services are started, which is where a kill or a failed start leaves things.
type startSpy struct {
	*RealHost
	starts int
	atEach func()
	err    error
}

func (s *startSpy) StartServices(ctx context.Context) error {
	s.starts++
	if s.atEach != nil {
		s.atEach()
	}
	if s.err != nil {
		return s.err
	}
	return s.RealHost.StartServices(ctx)
}

// pin leaves a facts file as step 2 pins it.
func pin(t *testing.T, h *RealHost) string {
	t.Helper()
	p := filepath.Join(h.Ops, "facts-0011223344556677.jsonl")
	if err := os.WriteFile(p, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// leaveBaseTar leaves what a step 4 killed during the extraction leaves: the whole database in one plain file.
func leaveBaseTar(t *testing.T, h *RealHost) string {
	t.Helper()
	if err := os.MkdirAll(h.WorkDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(h.WorkDir(), ".base-123.tar")
	if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func gone(p string) bool {
	_, err := os.Lstat(p)
	return errors.Is(err, os.ErrNotExist)
}

func undoRecord(t *testing.T, h *RealHost) State {
	t.Helper()
	kept, _ := filepath.Glob(filepath.Join(h.Ops, "restore.*.aborted.json"))
	if len(kept) != 1 {
		t.Fatalf("records kept: %v", kept)
	}
	st, err := Load(kept[0])
	if err != nil {
		t.Fatal(err)
	}
	return st
}

// The way out of a restore that cannot finish: everything stops, the data of before the restore is the data directory again, what the
// restore built is removed, the restore is closed with its record kept and the services start. Mutations: renaming only one of the two;
// leaving restore.json; removing what was put back in place of what was taken out.
func TestPutDataBackReturnsTheDataOfBeforeTheRestore(t *testing.T) {
	h, r, c, _ := openAtStep8(t)
	if err := c.PutDataBack(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := which(h.PGData); got != "newest" {
		t.Errorf("the data directory holds %q", got)
	}
	if got := siblings(t, h); !slices.Equal(got, []string{filepath.Base(h.PGData)}) {
		t.Errorf("beside the data directory: %v", got)
	}
	if _, err := Load(Path(h.Ops)); err == nil {
		t.Error("the restore is still recorded as open")
	}
	kept, _ := filepath.Glob(filepath.Join(h.Ops, "restore.*.aborted.json"))
	if len(kept) != 1 {
		t.Errorf("records kept: %v", kept)
	}
	// The database is stopped before anything is renamed, and the stack comes up after it.
	want := []string{"svc-stop", "recover-stop", "pg-stop"}
	if len(r.verbs) < 4 || !slices.Equal(r.verbs[:3], want) || !r.did("up") {
		t.Errorf("verbs %v", r.verbs)
	}
	if undoRecord(t, h).UndoneAt == "" {
		t.Error("the record does not say that the services came up")
	}
}

// Services that do not start, or a session that drops while they do, leave no copy of the database and no facts behind: both are gone when
// the start is called. The same command starts them on a second run, and a third finds nothing to do. Mutations: removing either one after
// StartServices; answering "no restore is recorded" once restore.json is renamed; marking the record before the services are up.
func TestPutDataBackWhoseServicesDoNotStart(t *testing.T) {
	for _, how := range []string{"a service is not healthy", "the context ends during the start"} {
		t.Run(how, func(t *testing.T) {
			h, _, c, _ := openAtStep8(t)
			facts := pin(t, h)
			tar := leaveBaseTar(t, h)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			spy := &startSpy{RealHost: h, err: errors.New("one service is not healthy")}
			spy.atEach = func() {
				if got := siblings(t, h); !slices.Equal(got, []string{filepath.Base(h.PGData)}) {
					t.Errorf("beside the data directory when the services start: %v", got)
				}
				if !gone(facts) || !gone(tar) {
					t.Error("the facts or the plain tar of the base are still there when the services start")
				}
				if how == "the context ends during the start" {
					cancel()
					spy.err = ctx.Err()
				}
			}
			c.Host = spy
			err := c.PutDataBack(ctx)
			if err == nil || !strings.Contains(err.Error(), "--put-data-back") {
				t.Fatalf("got %v, want an error that names the command", err)
			}
			if st := undoRecord(t, h); st.UndoneAt != "" {
				t.Fatalf("the record says the services are up: %+v", st)
			}
			spy.atEach, spy.err = nil, nil
			if err := c.PutDataBack(context.Background()); err != nil {
				t.Fatal(err)
			}
			if spy.starts != 2 || which(h.PGData) != "newest" || undoRecord(t, h).UndoneAt == "" {
				t.Errorf("%d starts, data %q, record %+v", spy.starts, which(h.PGData), undoRecord(t, h))
			}
			if err := c.PutDataBack(context.Background()); !errors.Is(err, ErrNoRestore) || spy.starts != 2 {
				t.Errorf("a third run: %v, %d starts", err, spy.starts)
			}
		})
	}
}

// What an undo could not remove goes with `restore cleanup` and the nightly run, and only then: an open restore still needs it, and a file
// or a directory under another name is not this tool's. Mutations: sweeping while a restore is open; removing by the prefix of the data
// directory alone.
func TestSweepUndone(t *testing.T) {
	for _, tc := range []struct {
		name  string
		state *State
		swept bool
	}{
		{"no restore", nil, true},
		{"a later restore that finished", &State{Step: 10, FinishedAt: "2026-12-02T09:00:00Z"}, true},
		{"an open restore", &State{Step: 7}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, _ := newHost(t)
			left := h.PGData + ".discarded-restore-20261201T095900Z"
			other := h.PGData + ".pre-restore-20261201T090000Z"
			file := h.PGData + ".discarded-restore-a-file"
			for _, d := range []string{filepath.Join(left, "base"), other} {
				if err := os.MkdirAll(d, 0o700); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.WriteFile(file, nil, 0o600); err != nil {
				t.Fatal(err)
			}
			facts := pin(t, h)
			tar := leaveBaseTar(t, h)
			if tc.state != nil {
				if err := Save(Path(h.Ops), *tc.state); err != nil {
					t.Fatal(err)
				}
			}
			removed, err := SweepUndone(h.Ops, h)
			if tc.swept {
				if err != nil || !slices.Equal(removed, []string{left}) || !gone(left) || !gone(facts) || !gone(tar) {
					t.Errorf("removed %v, %v; left there %t, facts there %t", removed, err, !gone(left), !gone(facts))
				}
			} else if !errors.Is(err, ErrRestoreOpen) || len(removed) != 0 || gone(left) || gone(facts) || gone(tar) {
				t.Errorf("an open restore: removed %v, %v", removed, err)
			}
			if gone(other) || gone(file) || gone(h.PGData) {
				t.Error("something that is not the discarded data was removed")
			}
		})
	}
}

// Step 8 writes older key lines into the live files before it is recorded as finished. The undo takes out exactly the lines its ledger
// names, before the services start, and keeps the others. A line it may not take out is told and does not keep the panel down. Mutations:
// no removal; removing after the start; removing the ledger although a line stayed; removing the newest line.
func TestPutDataBackTakesOutTheKeyLinesOfStepEight(t *testing.T) {
	for _, tc := range []struct {
		name, ledger string
		want         string
		stays        bool // the ledger is kept, and the operator is told
	}{
		{"the lines it put back", "user_totp 1\nuser_totp 2\n", keyText("user_totp", 3), false},
		{"an entry whose line never went in", "user_totp 1\nuser_totp 2\nadmin_totp 1\n", keyText("user_totp", 3), false},
		{"an entry that names the newest line", "user_totp 3\n", keyText("user_totp", 1, 2, 3), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, _, c, st := openAtStep8(t)
			st.RunID = "0000-run"
			if err := Save(Path(h.Ops), st); err != nil {
				t.Fatal(err)
			}
			h.Secrets = SecretsConfig{Dir: t.TempDir()}
			key := filepath.Join(h.Secrets.Dir, "kek_user_totp")
			// Lines that were put back stand after the newest one, as AddFileLine leaves them.
			text := keyText("user_totp", 3, 1, 2)
			if tc.stays {
				text = keyText("user_totp", 1, 2, 3)
			}
			wf(t, key, text, 0o644)
			wf(t, filepath.Join(h.Secrets.Dir, "kek_admin_totp"), keyText("admin_totp", 2), 0o644)
			ledger := filepath.Join(h.Ops, KeyLedgerPrefix+st.RunID)
			wf(t, ledger, tc.ledger, 0o600)
			var out strings.Builder
			c.Out = &out
			spy := &startSpy{RealHost: h}
			spy.atEach = func() {
				if b, _ := os.ReadFile(key); string(b) != tc.want {
					t.Errorf("the key file at the start of the services:\n%s", strings.ReplaceAll(string(b), " ", "_"))
				}
			}
			c.Host = spy
			if err := c.PutDataBack(context.Background()); err != nil {
				t.Fatal(err)
			}
			if spy.starts != 1 || gone(ledger) == tc.stays {
				t.Errorf("%d starts, ledger there %t", spy.starts, !gone(ledger))
			}
			if told := strings.Contains(out.String(), "by hand"); told != tc.stays {
				t.Errorf("output: %q", out.String())
			}
		})
	}
}

// A run killed between the two renames, or after both, is finished by the next one; in between `--resume` is refused, since the data
// directory is not what the steps left. Mutation: without the look before each rename the second run fails or takes the data out again.
func TestPutDataBackGoesOnAfterAKill(t *testing.T) {
	for _, after := range []string{"the first rename", "both renames"} {
		t.Run(after, func(t *testing.T) {
			h, _, c, st := openAtStep8(t)
			st.PutBack = h.PGData + ".discarded-restore-20261201T095900Z"
			if err := Save(Path(h.Ops), st); err != nil {
				t.Fatal(err)
			}
			if err := os.Rename(h.PGData, st.PutBack); err != nil {
				t.Fatal(err)
			}
			if after == "both renames" {
				if err := os.Rename(st.PreRestore, h.PGData); err != nil {
					t.Fatal(err)
				}
			}
			if err := c.Run(context.Background(), Plan{}, nil); err == nil || !strings.Contains(err.Error(), "--put-data-back") {
				t.Fatalf("a resume of a half undone restore: %v", err)
			}
			if err := c.PutDataBack(context.Background()); err != nil {
				t.Fatal(err)
			}
			if got := which(h.PGData); got != "newest" {
				t.Errorf("the data directory holds %q", got)
			}
			if got := siblings(t, h); len(got) != 1 {
				t.Errorf("beside the data directory: %v", got)
			}
		})
	}
}

// A service started between the two renames makes a data directory, and neither it nor what was taken out is removed by guess.
func TestPutDataBackRefusesAThirdDataDirectory(t *testing.T) {
	h, r, c, st := openAtStep8(t)
	st.PutBack = h.PGData + ".discarded-restore-20261201T095900Z"
	if err := Save(Path(h.Ops), st); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(st.PutBack, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := c.PutDataBack(context.Background()); err == nil {
		t.Fatal("renamed over three directories")
	}
	if which(h.PGData) != "restored" || which(st.PreRestore) != "newest" || r.did("up") {
		t.Errorf("data %q, old %q, verbs %v", which(h.PGData), which(st.PreRestore), r.verbs)
	}
}

// Where the old data is not the whole way back, nothing is stopped, renamed or recorded. Mutation: dropping any case of
// PutBackRefusal, or the look for the old data before the services stop.
func TestPutDataBackRefusesWhereTheOldDataIsNotEnough(t *testing.T) {
	for _, tc := range []struct {
		name string
		with func(*State)
		want string
	}{
		{"finished", func(s *State) { s.FinishedAt = "2026-12-01T09:30:00Z" }, "finished"},
		{"facts replayed", func(s *State) { s.Step = 8 }, "--resume"},
		{"nothing moved yet", func(s *State) { s.Step, s.PreRestore = 2, "" }, "`restore abort`"},
		{"nothing to move", func(s *State) { s.PreRestore = "" }, "moved no data"},
		{"removed by cleanup", func(s *State) { s.PreRestoreRemovedAt = "2026-12-01T09:30:00Z" }, "removed"},
		{"secret files replaced", func(s *State) { s.Secrets = true }, "secret files"},
		{"secret files half replaced", func(s *State) { s.Step, s.Flags = 3, []string{"secrets"} }, "secret files"},
		{"another release", func(s *State) { s.Release = "1.2.0" }, "1.2.0"},
		{"the old data is gone", func(s *State) { s.PreRestore += "9" }, "is not at"},
		{"a name that is not beside the data", func(s *State) { s.PreRestore = filepath.Join(filepath.Dir(s.PreRestore), "other") }, "not beside"},
		{"a discard name that is not beside the data", func(s *State) { s.PutBack = "/" }, "not beside"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, r, c, st := openAtStep8(t)
			tc.with(&st)
			if err := Save(Path(h.Ops), st); err != nil {
				t.Fatal(err)
			}
			err := c.PutDataBack(context.Background())
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want %q", err, tc.want)
			}
			if which(h.PGData) != "restored" || len(r.verbs) != 0 {
				t.Errorf("data %q, verbs %v", which(h.PGData), r.verbs)
			}
			if now, err := Load(Path(h.Ops)); err != nil || now.PutBack != st.PutBack {
				t.Errorf("the record changed: %+v %v", now, err)
			}
		})
	}
}

// Step 3 was killed after it saved the name and before it moved: the data directory is the old data still, and only the services and the
// record are left to do.
func TestPutDataBackBeforeTheMoveHappened(t *testing.T) {
	h, _, c, st := openAtStep8(t)
	st.Step = 2
	if err := os.RemoveAll(st.PreRestore); err != nil {
		t.Fatal(err)
	}
	mark(t, h.PGData, "newest")
	if err := Save(Path(h.Ops), st); err != nil {
		t.Fatal(err)
	}
	if err := c.PutDataBack(context.Background()); err != nil {
		t.Fatal(err)
	}
	if which(h.PGData) != "newest" || len(siblings(t, h)) != 1 {
		t.Errorf("data %q beside %v", which(h.PGData), siblings(t, h))
	}
}

// A plain `abort` after the move names the undo only where the undo would not refuse. Mutations: the clause printed without asking
// PutBackRefusal; printed where no data was moved; offering `--resume` for a restore that is being undone.
func TestAbortNamesTheUndoOnlyWhereItWorks(t *testing.T) {
	moved := "/x/data.pre-restore-20261201T090000Z"
	for _, tc := range []struct {
		name string
		st   State
		undo bool
	}{
		{"the data moved", State{Step: 3, PreRestore: moved}, true},
		{"with --secrets", State{Step: 3, PreRestore: moved, Flags: []string{"secrets"}}, false},
		{"another release", State{Step: 4, PreRestore: moved, Release: "1.2.0"}, false},
		{"the facts are replayed", State{Step: 9, PreRestore: moved}, false},
		{"nothing to move", State{Step: 3}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, r := newHost(t)
			if err := Save(Path(h.Ops), tc.st); err != nil {
				t.Fatal(err)
			}
			err := Config{Ops: h.Ops, Host: h}.Abort(context.Background())
			if err == nil || !strings.Contains(err.Error(), "--resume") {
				t.Fatalf("got %v", err)
			}
			if said := strings.Contains(err.Error(), "--put-data-back"); said != tc.undo {
				t.Errorf("the undo named %t, want %t: %v", said, tc.undo, err)
			}
			if len(r.verbs) != 0 {
				t.Errorf("verbs %v", r.verbs)
			}
		})
	}
	h, _ := newHost(t)
	if err := Save(Path(h.Ops), State{Step: 7, PreRestore: moved, PutBack: h.PGData + ".discarded-restore-x"}); err != nil {
		t.Fatal(err)
	}
	if err := (Config{Ops: h.Ops, Host: h}).Abort(context.Background()); err == nil || strings.Contains(err.Error(), "--resume") {
		t.Errorf("an abort of a half undone restore: %v", err)
	}
}
