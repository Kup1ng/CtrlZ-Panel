package hostops

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// Chrony reads the NTS leaf only at start and step 4 started it before the hub wrote one, so step 5 restarts it once the leaf is
// there and marks the start, which ends the hub's nts_leaf_written. Mutations caught: no restart; a restart before the leaf; no
// mark, or a mark older than the leaf.
func TestInstallRestartsChronyOnTheHubsLeaf(t *testing.T) {
	p := scratchPaths(t)
	leaf := filepath.Join(p.Chrony, "ctrlz-nts", "nts.crt")
	mark := filepath.Join(p.Opt, "current", "deploy", "chrony", "nts-mark", ".chrony-started")
	run := &shRunner{}
	out := &bytes.Buffer{}
	now := time.Now().Add(time.Hour)
	waits := 0
	env := InstallEnv{Run: run, Compose: &fakeComposer{}, Out: out, Paths: p, Now: func() time.Time { return now }, PollEvery: time.Second}
	env.Sleep = func(time.Duration) {
		waits++
		if len(run.calls) != 0 {
			t.Error("chrony was restarted with no leaf")
		}
		if err := os.MkdirAll(filepath.Dir(leaf), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(leaf, []byte("leaf"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := (&installRun{env: env}).step5(context.Background()); err != nil {
		t.Fatal(err)
	}
	if waits != 1 || len(run.calls) != 1 || !slices.Equal(run.calls[0], []string{"systemctl", "restart", "chrony.service"}) {
		t.Fatalf("%d waits, calls %v", waits, run.calls)
	}
	m, err := os.Stat(mark)
	if err != nil {
		t.Fatal(err)
	}
	l, err := os.Stat(leaf)
	if err != nil || !m.ModTime().After(l.ModTime()) {
		t.Fatalf("the mark is not newer than the leaf: %v", err)
	}
}

// A hub that writes no leaf holds no install back: it ends after the wait, restarts nothing and marks nothing.
func TestInstallWithoutALeafRestartsNothing(t *testing.T) {
	p := scratchPaths(t)
	run := &shRunner{}
	out := &bytes.Buffer{}
	waits := 0
	env := InstallEnv{Run: run, Compose: &fakeComposer{}, Out: out, Paths: p, Now: time.Now, PollEvery: time.Minute,
		Sleep: func(time.Duration) { waits++ }}
	if err := (&installRun{env: env}).step5(context.Background()); err != nil {
		t.Fatal(err)
	}
	if waits != int(ntsLeafWait/time.Minute) || len(run.calls) != 0 || !strings.Contains(out.String(), "no NTS leaf") {
		t.Fatalf("%d waits, calls %v", waits, run.calls)
	}
}
