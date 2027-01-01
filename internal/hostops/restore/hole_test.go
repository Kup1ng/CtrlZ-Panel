package restore

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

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
	now := drainedWithAHole(r)
	r.cfg.Reread = func(context.Context) ([]catalog.Line, error) { return now, nil }
	if err := r.cfg.Run(ctx, p, r.lines); err != nil {
		t.Fatal(err)
	}
	if want := "no line of the catalog names WAL segment " + segName(1, 4) + ", so recovery ends before it; 1 later segment(s)"; !strings.Contains(out.String(), want) {
		t.Fatalf("the hole is not said: %q", out.String())
	}
	// A hole before what the recovery needs is none of its business, and the search must not start there.
	if missing, later := holeAfter(now[:len(now)-1], p); missing != "" || later != 0 {
		t.Fatalf("a whole chain after the needed end: %q %d", missing, later)
	}
}

// drainedWithAHole is the catalog after a drain that lost a segment: segment 1 from before the base (2 has aged away), the rig's own
// lines, and segment 5 archived a minute after step 1, with no line for 4.
func drainedWithAHole(r *runRig) []catalog.Line {
	end := r.lines[len(r.lines)-1]
	old, far := end, end
	old.N, old.Name = end.N+1, segName(1, 1)+".zst.age"
	far.N, far.Name, far.Time = end.N+2, segName(1, 5)+".zst.age", stamp(end.At().Add(time.Minute))
	return append(append([]catalog.Line{old}, r.lines...), far)
}

// A recovery to a time and a point restore have an end of their own, so a hole past it is nothing to tell them.
//
// Mutation: either half of the gate `p.Target.IsZero() && !p.Point` removed.
func TestRunSaysNothingOfAHoleToARestoreWithAnEnd(t *testing.T) {
	for _, form := range []string{"to a time", "a point"} {
		t.Run(form, func(t *testing.T) {
			r := newRunRig(t)
			var out bytes.Buffer
			r.cfg.Out = &out
			ctx := context.Background()
			p, err := r.cfg.Start(ctx, r.in, []string{"no-replay"})
			if err != nil {
				t.Fatal(err)
			}
			if form == "to a time" {
				p.Target = p.To
			} else {
				p.Point = true
			}
			r.cfg.Reread = func(context.Context) ([]catalog.Line, error) { return drainedWithAHole(r), nil }
			if err := r.cfg.Run(ctx, p, r.lines); err != nil {
				t.Fatal(err)
			}
			if strings.Contains(out.String(), "no line of the catalog names") {
				t.Fatalf("a hole is told to a recovery with an end: %q", out.String())
			}
		})
	}
}

// A resume proves what step 1 proved: once the data has moved a hole in what the drain added ends the list there instead of refusing the
// restore, before that it is refused with `restore abort` open, and a file that step 1 did prove and that is gone is refused either way.
//
// Mutations: needed without `proven` (every resume is refused); provenEnd answering the newest position or the floor alone (the gone
// segment passes); no fallback to Until for a restore.json without wal_end; a chain that ends before wal_end accepted; Moved ignored or
// read from the step alone; the advice of a new run given to an open restore; a chain cut short told to bring back one file, or a single
// gone file told to replace the whole copy; Choose ignoring the recorded timeline (the last case).
func TestAResumeProvesOnlyWhatStepOneProved(t *testing.T) {
	r := newRunRig(t)
	r.addSegment(t, 4)
	if _, err := r.cfg.Start(context.Background(), r.in, []string{"no-replay"}); err != nil {
		t.Fatal(err)
	}
	st, err := Load(Path(r.cfg.Ops))
	if err != nil || st.WALEnd != segName(1, 4) {
		t.Fatalf("the end step 1 proved is not recorded: %q %v", st.WALEnd, err)
	}
	last := r.lines[len(r.lines)-1]
	far := last
	far.N, far.Name, far.Time = last.N+1, segName(1, 6)+".zst.age", stamp(last.At().Add(time.Hour))
	now := append(append([]catalog.Line(nil), r.lines...), far)
	st.Step = 3 // the data has moved
	old := st
	old.WALEnd = ""
	for name, s := range map[string]State{"recorded": st, "an older restore.json": old} {
		p, err := Choose(Inputs{Lines: now, Exists: all, Resume: s.Recorded()})
		if err != nil || len(p.Needed) != 2 || p.Needed[1] != segName(1, 4) {
			t.Fatalf("%s: a hole in the drained WAL: %v %v", name, p.Needed, err)
		}
		gone := func(l catalog.Line) bool { return l.Name != segName(1, 4)+".zst.age" }
		// Its line is still there, so the one file copied back serves.
		if _, err := Choose(Inputs{Lines: now, Exists: gone, Resume: s.Recorded()}); !errors.Is(err, ErrMissingWAL) || !strings.Contains(err.Error(), "bring the file back") {
			t.Fatalf("%s: a proven segment is gone: %v", name, err)
		}
	}
	early := st
	early.Step = 2
	_, err = Choose(Inputs{Lines: now, Exists: all, Resume: early.Recorded()})
	if !errors.Is(err, ErrMissingWAL) || !strings.Contains(err.Error(), "no data has moved yet: `restore abort`") {
		t.Fatalf("a hole before the data moved: %v", err)
	}
	early.PreRestore = "docker.pre-restore" // the move has begun
	if _, err := Choose(Inputs{Lines: now, Exists: all, Resume: early.Recorded()}); err != nil {
		t.Fatalf("a hole once the move has begun: %v", err)
	}
	// A chain that ends before what step 1 proved: an older copy at the recorded path.
	var shorter []catalog.Line
	for _, l := range r.lines {
		if l.Name != segName(1, 4)+".zst.age" {
			shorter = append(shorter, l)
		}
	}
	for _, step := range []int{1, 3} {
		s := st
		s.Step = step
		_, err := Choose(Inputs{Lines: shorter, Exists: all, Resume: s.Recorded()})
		if !errors.Is(err, ErrMissingWAL) || !strings.Contains(err.Error(), segName(1, 4)) || strings.Contains(err.Error(), "--repo COPY") {
			t.Fatalf("a chain that ends before the proven end, step %d: %v", step, err)
		}
		// Its line is gone too, and a file with no line stops the next resume: once abort is shut, only a whole copy serves.
		want := "put a whole newer copy of the backups (catalog files and objects"
		if step == 1 {
			want = "`restore abort`"
		}
		if !strings.Contains(err.Error(), want) || strings.Contains(err.Error(), "bring the file back") {
			t.Fatalf("the way on from a chain that ends before the proven end, step %d: %v", step, err)
		}
	}
	// Step 10 appended the restore line and then failed.
	done := far
	done.N, done.Kind, done.Name = far.N+1, catalog.KindRestore, ""
	done.Restore = &catalog.RestoreInfo{Timeline: 2, Parent: 1, ForkLSN: "0/7000000", StoppedAt: stamp(far.At()), PromotedAt: stamp(far.At().Add(time.Minute))}
	p, err := Choose(Inputs{Lines: append(now, done), Exists: all, Resume: st.Recorded()})
	if err != nil || p.Timeline != 1 {
		t.Fatalf("a resume after the restore line: timeline %d, %v", p.Timeline, err)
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
