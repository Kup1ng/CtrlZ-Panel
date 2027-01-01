package backup

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/catalog"
	"github.com/Kup1ng/CtrlZ-Panel/internal/opsrec"
)

// T407-backup-S4: a base goes only when two newer ones are there, whatever the clock says, and the WAL from the older of those two stays.
// Mutations: the two newest bases judged by age alone; a base whose object is gone counted as one of the newer two; the floor applied
// for the off-site pull, which would then require of an older server a base that its release had deleted.
func TestRetentionKeepsTheTwoNewestBasesUnderAClockThatIsAhead(t *testing.T) {
	old := baseAt(ago(day(3)), 1, "0/3000028", "0/3000100")
	second := baseAt(ago(day(2)), 1, "0/5000028", "0/5000100")
	newest := baseAt(ago(day(1)), 1, "0/7000028", "0/7000100")
	before := walAt(old.At().Add(time.Minute), 1, 0x04)
	between := walAt(second.At().Add(time.Minute), 1, 0x06)
	after := walAt(newest.At().Add(time.Minute), 1, 0x08)
	lines := []catalog.Line{old, before, second, between, newest, after}
	ahead := planNow.Add(day(400))
	got := deleted(Plan(lines, ahead, func(catalog.Line) bool { return true }))
	for _, kept := range []catalog.Line{second, between, newest, after} {
		if strings.Contains(got, kept.Name) {
			t.Errorf("%s is deleted", kept.Name)
		}
	}
	for _, gone := range []catalog.Line{old, before} {
		if !strings.Contains(got, gone.Name) {
			t.Errorf("%s is kept", gone.Name)
		}
	}
	// The pull, which sees no object, asks only for what every release keeps.
	if got := deleted(Plan(lines, ahead, nil)); !strings.Contains(got, second.Name) || strings.Contains(got, newest.Name) {
		t.Errorf("for the pull: %s", got)
	}
	// With the newest base's object lost, the two that are there are the other two, and the WAL from the older of them.
	got = deleted(Plan(lines, ahead, func(l catalog.Line) bool { return l.Name != newest.Name }))
	if strings.Contains(got, old.Name) || strings.Contains(got, before.Name) || strings.Contains(got, second.Name) {
		t.Errorf("with the newest base lost: %s", got)
	}
}

// Retention holds back while the clock and the catalog disagree, keeps that for the status row, and the row raises an alert the owner
// sees; once they agree again it runs and the alert's condition is gone. Nothing here is old enough to go when ages are judged as of two
// days after the newest base. Mutations: either rule of retentionClock dropped; the flag not kept; the condition not judging it.
func TestRetentionHoldsAndSaysSoWhileTheClockCannotBeTrusted(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	r.now = time.Date(2026, 9, 1, 10, 0, 0, 0, time.UTC)
	r.queue(seg3, "old segment")
	for _, at := range []time.Time{r.now, r.now.Add(24 * time.Hour), r.now.Add(48 * time.Hour)} {
		r.now = at
		if _, err := r.env.BaseRun(ctx); err != nil {
			t.Fatal(err)
		}
		if _, err := r.env.WALRun(ctx); err != nil {
			t.Fatal(err)
		}
	}
	last := r.now
	object := filepath.Join(r.env.Paths.Repo, "wal", "00000001", seg3+".zst.age")
	for name, c := range map[string]struct {
		now  time.Time
		says string
	}{
		"a clock that is ahead":  {last.Add(90 * 24 * time.Hour), "after the newest base of"},
		"a clock that is behind": {last.Add(-time.Hour), "the last catalog line is of"},
	} {
		r.now = c.now
		rep, err := r.env.Retention(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if rep.Objects != 0 || rep.Files != 0 || !strings.Contains(rep.Held, c.says) {
			t.Fatalf("%s: %+v", name, rep)
		}
		if _, err := os.Lstat(object); err != nil {
			t.Fatalf("%s: the segment is gone: %v", name, err)
		}
		st, err := r.env.BuildStatus(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		if !st.RetentionHeld || !slices.Contains(opsrec.Conditions(opsrec.Facts{Now: c.now, StatusAt: c.now, Status: &st}), opsrec.AlertVerifyFailed) {
			t.Fatalf("%s: the status row does not raise it: %+v", name, st)
		}
	}
	r.now = last.Add(20 * time.Hour)
	rep, err := r.env.Retention(ctx)
	if err != nil || rep.Held != "" {
		t.Fatalf("with a clock that agrees: %+v %v", rep, err)
	}
	if st, err := r.env.BuildStatus(ctx, nil); err != nil || st.RetentionHeld {
		t.Fatalf("the flag stayed: %+v %v", st, err)
	}
}

// A disk that base backups filled is still freed while the newest base is old: ages are judged as of two days after it, so what had aged
// by then goes and the next base has room. Mutation: nothing deleted while the newest base is more than 48 hours old, which held the disk
// full for good, since only a base that could not be written ended the hold.
func TestRetentionStillFreesWhatHasAgedWhenTheNewestBaseIsOld(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	today := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	var names []string
	for _, ago := range []int{30, 29, 16, 15, 3} {
		r.now = today.Add(-day(ago))
		rep, err := r.env.BaseRun(ctx)
		if err != nil {
			t.Fatal(err)
		}
		names = append(names, rep.Object)
	}
	r.now = today
	rep, err := r.env.Retention(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Objects == 0 || !strings.Contains(rep.Held, "judged as of") {
		t.Fatalf("report: %+v", rep)
	}
	for i, n := range names {
		_, err := os.Lstat(filepath.Join(r.env.Paths.Repo, "base", n))
		if gone := os.IsNotExist(err); gone != (i < 2) {
			t.Errorf("base %d (%s): gone %v", i, n, gone)
		}
	}
}

// One spell of a clock that ran ahead must not switch retention off until the wrong date has passed: the lines signed then stay in the
// chain, and the next run of the right clock ends the hold. Mutations: the newest date of all lines judged instead of the line written
// last; a base dated ahead taken as the newest one.
func TestRetentionRunsAgainOnceTheClockIsSetRight(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	today := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	run := func(at time.Time, seg string) {
		t.Helper()
		r.now = at
		r.queue(seg, "segment "+seg+at.Format(time.RFC3339))
		if _, err := r.env.WALRun(ctx); err != nil {
			t.Fatal(err)
		}
	}
	for _, ago := range []int{20, 18, 1} {
		r.now = today.Add(-day(ago))
		if _, err := r.env.BaseRun(ctx); err != nil {
			t.Fatal(err)
		}
	}
	run(today.Add(-time.Hour), seg3)
	// The server booted 60 days ahead: the missed base and a few segments.
	r.now = today.Add(day(60))
	if _, err := r.env.BaseRun(ctx); err != nil {
		t.Fatal(err)
	}
	run(today.Add(day(60)+time.Minute), seg4)
	run(today, "000000010000000000000005")
	rep, err := r.env.Retention(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Held != "" || rep.Objects == 0 {
		t.Fatalf("report: %+v", rep)
	}
	st, err := r.env.BuildStatus(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if st.RetentionHeld {
		t.Fatal("retention is still held")
	}
}

// A segment that a clock running behind dated before the window stays: it was written after the window's base and the window needs it.
// Mutation: WAL kept by its date alone, which made a hole in the middle of the window.
func TestRetentionKeepsAWALLineAClockBehindDatedOld(t *testing.T) {
	b := baseAt(ago(day(15)), 1, "0/3000028", "0/3000100")
	w3 := walAt(ago(day(15)-time.Minute), 1, 3)
	w4 := walAt(ago(day(4000)), 1, 4)
	w5 := walAt(ago(day(1)), 1, 5)
	b2 := baseAt(ago(day(1)-time.Minute), 1, "0/6000028", "0/6000100")
	lines := []catalog.Line{b, w3, w4, w5, b2}
	if got := deleted(Plan(lines, planNow, func(catalog.Line) bool { return true })); got != "" {
		t.Fatalf("deleted: %s", got)
	}
}

// A base made while the clock ran ahead (the timer that missed its run starts it at boot) must neither stand for the newest window nor
// hide that the WAL stopped. Mutations: the window that ends last taken as the newest; the status row's WindowTo dated ahead trusted.
func TestABaseDatedAheadDoesNotHideTheRealWindow(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	start := time.Date(2026, 9, 1, 10, 0, 0, 0, time.UTC)
	wal := func(at time.Time, seg string) {
		t.Helper()
		r.now = at
		r.queue(seg, "segment "+seg)
		if _, err := r.env.WALRun(ctx); err != nil {
			t.Fatal(err)
		}
	}
	base := func(at time.Time) {
		t.Helper()
		r.now = at
		if _, err := r.env.BaseRun(ctx); err != nil {
			t.Fatal(err)
		}
	}
	wal(start.Add(-time.Minute), seg3)
	base(start)
	wal(start.Add(5*time.Minute), seg4)
	base(start.Add(day(60)))
	wal(start.Add(day(60)+time.Minute), "000000010000000000000005")
	wal(start.Add(time.Hour), "000000010000000000000006")
	st, err := r.env.BuildStatus(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if st.WindowFrom != tm(start) || st.WindowTo != tm(start.Add(5*time.Minute)) {
		t.Fatalf("the window: %s to %s", st.WindowFrom, st.WindowTo)
	}
	later := start.Add(time.Hour + 48*time.Hour)
	if !slices.Contains(opsrec.Conditions(opsrec.Facts{Now: later, StatusAt: later, Status: &st}), opsrec.AlertWALLate) {
		t.Fatal("the WAL that stopped raises nothing")
	}
}

// Where the data of two days is not enough for the next base, the frozen ages would keep the disk full for good: ages then go on, only as
// far as the base needs, and not at all when no day up to now would make the room. Mutations: nothing past two days after the newest base
// (the disk stays full); ages judged by the clock whenever the disk is full, although a base still would not fit.
func TestRetentionAgesOnWhileTheNextBaseDoesNotFit(t *testing.T) {
	for name, c := range map[string]struct {
		free func(base uint64) uint64
		gone int // of the five bases, how many of the oldest
	}{
		"room for the next base":       {func(base uint64) uint64 { return MinFreeBytes + 4*base }, 1},
		"no room, and ageing makes it": {func(uint64) uint64 { return MinFreeBytes }, 2},
		"no room that ageing can make": {func(uint64) uint64 { return 0 }, 1},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t)
			ctx := context.Background()
			today := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
			var names []string
			for _, ago := range []int{30, 29, 16, 15, 14} {
				r.now = today.Add(-day(ago))
				rep, err := r.env.BaseRun(ctx)
				if err != nil {
					t.Fatal(err)
				}
				names = append(names, rep.Object)
			}
			st, err := os.Stat(filepath.Join(r.env.Paths.Repo, "base", names[4]))
			if err != nil {
				t.Fatal(err)
			}
			free := c.free(uint64(st.Size()))
			r.env.Disk = func(string) (uint64, uint64, error) { return free, free * 10, nil }
			r.now = today
			if _, err := r.env.Retention(ctx); err != nil {
				t.Fatal(err)
			}
			for i, n := range names {
				_, err := os.Lstat(filepath.Join(r.env.Paths.Repo, "base", n))
				if gone := os.IsNotExist(err); gone != (i < c.gone) {
					t.Errorf("base %d (%s): gone %v", i, n, gone)
				}
			}
		})
	}
}
