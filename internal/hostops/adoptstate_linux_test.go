package hostops

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostlock"
)

// The real lock of the writer: a second write waits for the first one's result and is then refused. Mutation: no flock in locked() lets
// the second write through while the first still works.
func TestAdoptRealLockTurnsTheRunOnce(t *testing.T) {
	s := AdoptStore{Dir: filepath.Join(t.TempDir(), "ops")}
	if err := s.Begin(context.Background(), newAdoptRun("r1"), false); err != nil {
		t.Fatal(err)
	}
	checkTurnsOnce(t, s,
		func(a *AdoptState) { a.Result, a.Code = hostlock.AdoptReverted, "deadline" },
		func(a *AdoptState) { a.Result = hostlock.AdoptAdopted },
		hostlock.AdoptReverted)
}

// Root only: the directory the writer makes and every file it leaves. Mutation: writing with 0644 fails.
func TestAdoptStateIsForRootAlone(t *testing.T) {
	ctx := context.Background()
	s := AdoptStore{Dir: filepath.Join(t.TempDir(), "ops")}
	if err := s.Begin(ctx, newAdoptRun("r1"), false); err != nil {
		t.Fatal(err)
	}
	if err := update(s, func(a *AdoptState) { a.Result, a.FinishedAt = hostlock.AdoptReverted, adoptT2 }); err != nil {
		t.Fatal(err)
	}
	if err := s.Begin(ctx, newAdoptRun("r2"), false); err != nil {
		t.Fatal(err)
	}
	if st, err := os.Stat(s.Dir); err != nil || st.Mode().Perm() != 0o700 {
		t.Fatalf("directory: %v %v", st.Mode(), err)
	}
	entries, err := os.ReadDir(s.Dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		fi, err := e.Info()
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Errorf("%s has mode %v", e.Name(), fi.Mode().Perm())
		}
	}
}

// A link at the name is not followed, even to a file that says "finished". Mutation: os.Stat in place of Lstat reads it as closed.
func TestAdoptLinkAtTheNameCountsAsOpen(t *testing.T) {
	s := AdoptStore{Dir: t.TempDir()}
	target := filepath.Join(t.TempDir(), "done.json")
	if err := os.WriteFile(target, []byte(`{"result":"adopted","finished_at":"`+adoptT2+`"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, s.Path()); err != nil {
		t.Fatal(err)
	}
	checkVerdict(t, s, false, wantVerdict{action: AdoptAskPerson, open: true})
}
