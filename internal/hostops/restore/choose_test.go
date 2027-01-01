package restore

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/catalog"
)

var t0 = time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

func ts(d time.Duration) string { return t0.Add(d).Format(catalog.TimeLayout) }

func baseLine(n int64, end time.Duration, tl int, startLSN, endLSN string) catalog.Line {
	return catalog.Line{N: n, Kind: catalog.KindBase, Name: fmt.Sprintf("base-%d.zst.age", n), Timeline: tl, StartLSN: startLSN, EndLSN: endLSN,
		EndTime: ts(end), StartTime: ts(end - time.Second), Time: ts(end)}
}

func walLine(n int64, tl int, seg uint64, at time.Duration) catalog.Line {
	return catalog.Line{N: n, Kind: catalog.KindWAL, Name: segName(tl, seg) + ".zst.age", Timeline: tl, Time: ts(at)}
}

func all(catalog.Line) bool { return true }

// 9.6 step 1 on one timeline: the newest base before the target, and every segment from the base's own to the one that holds the target.
func TestChooseOneTimeline(t *testing.T) {
	lines := []catalog.Line{baseLine(1, 0, 1, "0/3000028", "0/3000100")}
	for i := 0; i < 6; i++ {
		lines = append(lines, walLine(int64(2+i), 1, uint64(3+i), time.Duration(i+1)*time.Minute))
	}
	p, err := Choose(Inputs{Lines: lines, To: t0.Add(150 * time.Second), Exists: all})
	if err != nil {
		t.Fatal(err)
	}
	// Segment 3 is the base's; the target (2m30s) lies in the segment archived at 3m, which is segment 5.
	want := []string{segName(1, 3), segName(1, 4), segName(1, 5)}
	if fmt.Sprint(p.Needed) != fmt.Sprint(want) || p.Base.N != 1 || p.Timeline != 1 {
		t.Fatalf("plan: %+v", p)
	}
	// To the end of the WAL.
	if p, err = Choose(Inputs{Lines: lines, Exists: all}); err != nil || len(p.Needed) != 6 {
		t.Fatalf("to the end: %v %v", p.Needed, err)
	}
}

func TestChooseRefusals(t *testing.T) {
	mk := func(skip uint64) []catalog.Line {
		l := []catalog.Line{baseLine(1, 0, 1, "0/3000028", "0/3000100")}
		for i := uint64(3); i < 9; i++ {
			if i != skip {
				l = append(l, walLine(int64(10+i), 1, i, time.Duration(i)*time.Minute))
			}
		}
		return l
	}
	cases := map[string]struct {
		in   Inputs
		want error
	}{
		"a hole in the WAL":             {Inputs{Lines: mk(5), To: t0.Add(7 * time.Minute), Exists: all}, ErrMissingWAL},
		"a hole before the target only": {Inputs{Lines: mk(8), To: t0.Add(4 * time.Minute), Exists: all}, nil},
		"after the newest WAL":          {Inputs{Lines: mk(0), To: t0.Add(2 * time.Hour), Exists: all}, ErrAfterNewest},
		"before the base ended":         {Inputs{Lines: mk(0), To: t0.Add(-time.Hour), Exists: all}, ErrNoBase},
		"a base that aged out":          {Inputs{Lines: mk(0), Exists: func(catalog.Line) bool { return false }}, ErrNoBase},
		"no WAL at all":                 {Inputs{Lines: mk(0)[:1], Exists: all}, ErrMissingWAL},
		"an empty catalog":              {Inputs{Exists: all}, ErrNoTimeline},
	}
	for name, c := range cases {
		_, err := Choose(c.in)
		if c.want == nil && err != nil || c.want != nil && !errors.Is(err, c.want) {
			t.Errorf("%s: %v", name, err)
		}
		// The refusal of a target that the running server may simply not have archived yet says so (T407-backup-C5).
		if c.want == ErrAfterNewest && err != nil && !strings.Contains(err.Error(), "wait two minutes and try again") {
			t.Errorf("%s: the refusal gives no way on: %v", name, err)
		}
	}
}

// After an earlier restore: the default is its timeline, the path runs through the parent up to the fork, and a target between the
// stop and the promotion falls on no timeline.
func TestChooseAfterARestore(t *testing.T) {
	lines := []catalog.Line{baseLine(1, 0, 1, "0/3000028", "0/3000100")}
	for i := uint64(3); i <= 6; i++ {
		lines = append(lines, walLine(int64(10+i), 1, i, time.Duration(i)*time.Minute))
	}
	// The restore forked timeline 2 from timeline 1 at the start of segment 6, stopped at 20m, promoted at 25m.
	lines = append(lines, catalog.Line{N: 30, Kind: catalog.KindRestore, Time: ts(26 * time.Minute), Restore: &catalog.RestoreInfo{
		Timeline: 2, Parent: 1, ForkLSN: "0/6000000", StoppedAt: ts(20 * time.Minute), PromotedAt: ts(25 * time.Minute)}})
	lines = append(lines, walLine(31, 2, 6, 27*time.Minute), walLine(32, 2, 7, 28*time.Minute))
	p, err := Choose(Inputs{Lines: lines, Exists: all})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{segName(1, 3), segName(1, 4), segName(1, 5), segName(1, 6), segName(2, 6), segName(2, 7)}
	if p.Timeline != 2 || fmt.Sprint(p.Needed) != fmt.Sprint(want) {
		t.Fatalf("plan: timeline %d needed %v", p.Timeline, p.Needed)
	}
	if _, err := Choose(Inputs{Lines: lines, To: t0.Add(22 * time.Minute), Exists: all}); !errors.Is(err, ErrRestoreGap) {
		t.Fatalf("a target in the gap: %v", err)
	}
	// A target before the stop is on timeline 1 and needs no WAL of timeline 2.
	p, err = Choose(Inputs{Lines: lines, To: t0.Add(4*time.Minute + 30*time.Second), Exists: all})
	if err != nil || p.Timeline != 1 {
		t.Fatalf("a target before the restore: %+v %v", p, err)
	}
}

func TestLSNHelpers(t *testing.T) {
	if v := lsnValue("1/2A000000"); v != 1<<32|0x2A000000 {
		t.Fatal(v)
	}
	if idx, ok := segOf("0/3000028"); !ok || idx != 3 {
		t.Fatal(idx, ok)
	}
	if segIndex("0000000000000103") != 0x103 || segName(1, 0x103) != "000000010000000100000003" {
		t.Fatal("segment arithmetic")
	}
}
