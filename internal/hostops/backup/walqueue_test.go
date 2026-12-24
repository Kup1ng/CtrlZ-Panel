package backup

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/catalog"
)

// BACKUPFIX-S2-1: the queue belongs to the postgres container, where a sparse file of any size costs nothing. A file larger than a segment
// is left and named, never read to its end, and it does not hold back the files behind it or count as waiting.
//
// Mutations: no size check (the file is archived), the run ending with an error (the good segment behind it stays queued), the file counted
// as waiting (the drain of a restore never ends), `>=` for `>` (a whole segment is refused).
func TestAnOversizedQueueFileDoesNotStopTheQueue(t *testing.T) {
	r := newRig(t)
	const planted = "000000010000000000000000" // sorts before every real segment
	r.queue(planted, "")
	if err := os.Truncate(filepath.Join(r.env.Paths.WALArchive, planted), maxQueued+1); err != nil {
		t.Fatal(err)
	}
	r.queue(seg3, "a segment behind it")
	r.queue(seg4, "")
	if err := os.Truncate(filepath.Join(r.env.Paths.WALArchive, seg4), maxQueued); err != nil {
		t.Fatal(err)
	}
	rep, err := r.env.WALRun(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Oversize) != 1 || rep.Oversize[0] != planted || rep.Archived != 2 || rep.Waiting != 0 || len(rep.Conflicts) != 0 {
		t.Fatalf("report: %+v", rep)
	}
	if _, err := os.Stat(filepath.Join(r.env.Paths.WALArchive, planted)); err != nil {
		t.Fatal("the file was removed; it is left for a person to look at")
	}
	if v := r.verify(); !v.OK() || v.Objects != 2 {
		t.Fatalf("verify: %+v", v)
	}
}

// openGap makes `.gap` the way archive.sh does, at the time of the rig's clock.
func openGap(t *testing.T, r *rig) {
	t.Helper()
	p := filepath.Join(r.env.Paths.WALArchive, ".gap")
	if err := os.WriteFile(p, nil, 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(p, r.now, r.now); err != nil {
		t.Fatal(err)
	}
}

func walRun(t *testing.T, r *rig) WALReport {
	t.Helper()
	rep, err := r.env.WALRun(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return rep
}

func baseRun(t *testing.T, r *rig) {
	t.Helper()
	if _, err := r.env.BaseRun(context.Background()); err != nil {
		t.Fatal(err)
	}
}

// BACKUPFIX-S2-3: one `.gap` that cannot be cleared is owed one base. The gap line written after that base stays (segments are still being
// dropped, so the window must stay closed), but it asks for no further base, however long the file stays.
//
// Mutations: NeedBase on every run while `.gap` is there, the request made only by the run that wrote the line (a base that failed is then
// never asked for again), no gap line after the base (a window that claims the dropped segments).
func TestAGapThatStaysIsOwedOneBase(t *testing.T) {
	r := newRig(t)
	walRun(t, r)
	baseRun(t, r)
	r.queue(seg3, "first")
	walRun(t, r)
	r.queue(seg3, "other") // a conflict: the queue never empties and `.gap` stays
	r.now = r.now.Add(2 * time.Hour)
	openGap(t, r)
	if rep := walRun(t, r); !rep.GapWritten || !rep.NeedBase || len(rep.Conflicts) != 1 {
		t.Fatalf("the run that finds `.gap`: %+v", rep)
	}
	// Not taken: asked again, though this run writes no line.
	r.now = r.now.Add(time.Minute)
	if rep := walRun(t, r); rep.GapWritten || !rep.NeedBase {
		t.Fatalf("a base that was not taken: %+v", rep)
	}
	baseRun(t, r)
	gaps := len(r.lineKinds(catalog.KindGap))
	for i := 0; i < 3; i++ {
		r.now = r.now.Add(2 * time.Hour)
		if rep := walRun(t, r); rep.NeedBase {
			t.Fatalf("run %d asks for another base while `.gap` is still there: %+v", i, rep)
		}
	}
	if got := len(r.lineKinds(catalog.KindGap)); got != gaps+1 {
		t.Fatalf("gap lines %d -> %d: the window after the base is not closed once", gaps, got)
	}
}

// The postgres container can make `.gap` again as often as it likes. Each one closes the window; a base is asked for at most once per
// baseSpacing, counted from the last attempt, and the request is kept until then.
//
// Mutations: no spacing, a stamp written only by a base that succeeded, a request dropped instead of put off.
func TestBasesAskedForAreSpaced(t *testing.T) {
	r := newRig(t)
	walRun(t, r)
	baseRun(t, r)
	for i := 0; i < 3; i++ {
		r.now = r.now.Add(time.Minute)
		openGap(t, r)
		// The first closes the window; the ones after it find it closed.
		if rep := walRun(t, r); rep.GapWritten != (i == 0) || rep.NeedBase {
			t.Fatalf("marker %d, minutes after a base: %+v", i, rep)
		}
	}
	r.now = r.now.Add(baseSpacing)
	if rep := walRun(t, r); !rep.NeedBase || rep.GapWritten {
		t.Fatalf("the request that was put off: %+v", rep)
	}
	// An attempt that fails counts as well: a base that cannot succeed is not a failed run every minute.
	r.pg.down = true
	if _, err := r.env.BaseRun(context.Background()); err == nil {
		t.Fatal("a base ran with the database down")
	}
	r.pg.down = false
	r.now = r.now.Add(time.Minute)
	if rep := walRun(t, r); rep.NeedBase {
		t.Fatalf("a minute after a failed base: %+v", rep)
	}
	r.now = r.now.Add(baseSpacing)
	if rep := walRun(t, r); !rep.NeedBase {
		t.Fatalf("an hour after a failed base: %+v", rep)
	}
}

// onQueryPG runs a test's step when the database is asked, which a `wal` run does inside its catalog transaction, after it encrypted
// the segment and before it publishes the object and appends the line.
type onQueryPG struct {
	PG
	before func()
}

func (p onQueryPG) Query(ctx context.Context, sql string) ([][]string, error) {
	p.before()
	return p.PG.Query(ctx, sql)
}

// BACKUPFIX-S4-2: a WAL line that cannot be written takes its object with it, as the other four kinds of object do. A full disk leaves no
// room to replace the object later, and one with no line stops verify before retention, the step that frees space.
//
// The append fails here before anything is written: the clock jumps to a year that no line can name. The other side, a line that reached
// the disk and keeps its object, is TestAnObjectWhoseLineSyncFailedStaysNamed.
//
// Mutation: archiveOne appending with a plain tx.Append.
func TestAWALObjectWhoseLineCannotBeWrittenIsRemoved(t *testing.T) {
	r := newRig(t)
	walRun(t, r) // makes `.on` and its gap line, so the next run appends nothing but the segment's line
	r.queue(seg3, "a segment")
	was, before := r.now, len(r.lines())
	db := r.env.PG
	r.env.PG = onQueryPG{PG: db, before: func() { r.now = time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC) }}
	if _, err := r.env.WALRun(context.Background()); err == nil {
		t.Fatal("a segment without a line is a success")
	}
	r.env.PG, r.now = db, was
	if n := len(r.lines()); n != before {
		t.Fatalf("a line was written: %d lines, %d before", n, before)
	}
	object := filepath.Join(r.env.Paths.Repo, "wal", seg3[:8], seg3+".zst.age")
	if _, err := os.Lstat(object); !os.IsNotExist(err) {
		t.Fatalf("an object without a line is still there: %v", err)
	}
	// The segment stayed queued, and the next run archives it.
	if rep := walRun(t, r); rep.Archived != 1 {
		t.Fatalf("the next run: %+v", rep)
	}
	if v := r.verify(); !v.OK() || v.Objects != 1 {
		t.Fatalf("verify: %+v", v)
	}
}
