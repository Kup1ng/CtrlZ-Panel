package restore

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/catalog"
)

// A hole in what the drain added ends a recovery to the end of the WAL before it, and PostgreSQL says nothing: the run does.
//
// Mutations: recover without holeAfter; holeAfter counting from the first line in place of the last needed one.
func TestRunSaysThatTheDrainedWALHasAHole(t *testing.T) {
	r := newRunRig(t)
	var out bytes.Buffer
	r.cfg.Out = &out
	ctx := context.Background()
	p, err := r.cfg.Start(ctx, r.in, []string{"no-replay"})
	if err != nil {
		t.Fatal(err)
	}
	// Lines N and N+2: segment 3 was there, 5 was drained, and no line names 4.
	far := r.lines[len(r.lines)-1]
	far.N, far.Name = far.N+1, segName(1, 5)+".zst.age"
	now := append(append([]catalog.Line(nil), r.lines...), far)
	r.cfg.Reread = func(context.Context) ([]catalog.Line, error) { return now, nil }
	if err := r.cfg.Run(ctx, p, r.lines); err != nil {
		t.Fatal(err)
	}
	if want := "no line of the catalog names WAL segment " + segName(1, 4) + ", so recovery ends before it; 1 later segment(s)"; !strings.Contains(out.String(), want) {
		t.Fatalf("the hole is not said: %q", out.String())
	}
	if missing, later := holeAfter(r.lines, p); missing != "" || later != 0 {
		t.Fatalf("a whole chain: %q %d", missing, later)
	}
}

// askingHost is a recovery that asks for one segment and then fails, as PostgreSQL does when it needed a file that is gone.
type askingHost struct {
	*fakeHost
	ask string
}

func (h askingHost) Recover(ctx context.Context, _ Recovery, pump func(context.Context) error) (Promotion, error) {
	if err := os.WriteFile(filepath.Join(h.feed, "req", h.ask), nil, 0o600); err != nil {
		return Promotion{}, err
	}
	if err := pump(ctx); err != nil {
		return Promotion{}, err
	}
	return Promotion{}, errors.New("recovery ended before configured recovery target was reached")
}

// The scratch recovery of `restore tenant` and of a rehearsal shares the recovery of a full restore. Its failure must not send the operator
// to `restore full`, which replaces the whole database.
func TestAScratchRecoveryThatLacksAFileDoesNotNameRestoreFull(t *testing.T) {
	r := newRunRig(t)
	ctx := context.Background()
	p, err := Choose(r.in)
	if err != nil {
		t.Fatal(err)
	}
	gone := r.lines[len(r.lines)-1]
	gone.N, gone.Name = gone.N+1, segName(1, 4)+".zst.age"
	p.Point = true // a target, with segment 4 past what step 1 listed
	r.cfg.Host = askingHost{fakeHost: r.host, ask: segName(1, 4)}
	err = r.cfg.RecoverScratch(ctx, p, append(append([]catalog.Line(nil), r.lines...), gone))
	if err == nil || !strings.Contains(err.Error(), segName(1, 4)) || !strings.Contains(err.Error(), "run the same command again") || strings.Contains(err.Error(), "restore full") {
		t.Fatalf("the failure of a scratch recovery: %v", err)
	}
}
