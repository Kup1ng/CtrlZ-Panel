package restore

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/catalog"
)

// 13.2 X6, the restore half: a kill after each step of the restore and the run again. The host dies with a panic (a deferred clean-up of its
// own runs, so a plain tar is also left by hand, the way a SIGKILL leaves one), and the next start must reach the same end: the restore is
// finished at step 10, one restore line is in the catalog (a run that is repeated never writes a second), the services were started, and no
// plain copy of the base is left beside the data directory.
var nl = []byte{10}

func TestKillAfterEachStepAndRunAgain(t *testing.T) {
	for _, step := range []string{"stop", "drain", "move", "config", "recover", "verify", "facts", "others", "start"} {
		t.Run(step, func(t *testing.T) {
			r := newRunRig(t)
			ctx := context.Background()
			p, err := r.cfg.Start(ctx, r.in, []string{"no-replay"})
			if err != nil {
				t.Fatal(err)
			}
			r.host.killAt = step
			func() {
				defer func() {
					if recover() == nil {
						t.Error("the run was not killed")
					}
				}()
				_ = r.cfg.Run(ctx, p, r.lines)
			}()
			if !r.open(t) {
				t.Fatal("a killed restore is closed")
			}
			// What a SIGKILL leaves that a panic does not: the plain tar of step 4.
			if err := os.MkdirAll(filepath.Dir(r.host.data), 0o750); err != nil {
				t.Fatal(err)
			}
			stale := filepath.Join(filepath.Dir(r.host.data), ".base-killed.tar")
			if err := os.WriteFile(stale, []byte("a whole database"), 0o600); err != nil {
				t.Fatal(err)
			}
			r.host.killAt = ""
			if err := r.cfg.Run(ctx, p, r.lines); err != nil {
				t.Fatalf("the run after the kill: %v", err)
			}
			st, _ := Load(Path(r.cfg.Ops))
			if st.Step != 10 || st.FinishedAt == "" || r.open(t) {
				t.Fatalf("not finished: %+v", st)
			}
			if m, _ := filepath.Glob(filepath.Join(filepath.Dir(r.host.data), ".base-*.tar")); len(m) != 0 {
				t.Fatalf("a plain copy of the base is left: %v", m)
			}
			restores := 0
			names, _ := catalog.ListFiles(r.repo)
			for _, n := range names {
				b, _ := os.ReadFile(filepath.Join(r.repo, n))
				for _, row := range bytes.Split(bytes.TrimSuffix(b, nl), nl) {
					if l, err := catalog.ParseLine(row); err == nil && l.Kind == catalog.KindRestore {
						restores++
					}
				}
			}
			if restores != 1 {
				t.Fatalf("%d restore lines after a kill at %s", restores, step)
			}
			if got := r.host.calls[len(r.host.calls)-1]; got != "start" {
				t.Fatalf("the last call is %s, not the start of the services", got)
			}
		})
	}
}
