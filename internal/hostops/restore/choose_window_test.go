package restore

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/catalog"
)

const day = 24 * time.Hour

// fridayLines is a repository after retention: the base of segments 3 and 4 kept the WAL of its own backup alone, and a later base
// (segment 40) is followed by 41 and 42. The lines of 5 to 39 are all there; gone says their objects are not.
func fridayLines() ([]catalog.Line, func(catalog.Line) bool) {
	lines := []catalog.Line{
		walLine(1, 1, 3, -time.Minute),
		walLine(2, 1, 4, 30*time.Second),
		baseLine(3, 0, 1, "0/3000028", "0/4000100"),
	}
	n := int64(4)
	gone := map[int64]bool{}
	for seg := uint64(5); seg < 40; seg++ {
		lines = append(lines, walLine(n, 1, seg, time.Duration(seg)*time.Hour))
		gone[n] = true
		n++
	}
	lines = append(lines, walLine(n, 1, 40, 20*day-time.Minute), baseLine(n+1, 20*day, 1, "0/28000028", "0/28000100"),
		walLine(n+2, 1, 41, 20*day+time.Minute), walLine(n+3, 1, 42, 20*day+2*time.Minute))
	return lines, func(l catalog.Line) bool { return !gone[l.N] }
}

// T407-backup-C1: a base whose later WAL retention removed is restored as the point of its own end, named exactly, with its own WAL alone;
// any other time of it is refused in step 1 with the points there are and the off-site copy. Mutations: Choose looks at the lines and not at
// the objects (the plan of the first target passes and the restore dies at the feeder); the point is taken for a time near it.
func TestChooseOffersABaseWhoseLaterWALIsGoneAsAPoint(t *testing.T) {
	lines, exists := fridayLines()
	p, err := Choose(Inputs{Lines: lines, To: t0, Exists: exists})
	if err != nil {
		t.Fatal(err)
	}
	if !p.Point || p.Base.N != 3 || fmt.Sprint(p.Needed) != fmt.Sprint([]string{segName(1, 3), segName(1, 4)}) || !p.To.Equal(t0) || !p.Target.Equal(t0) {
		t.Fatalf("the point plan: %+v", p)
	}
	for _, to := range []time.Duration{time.Second, 2 * day, 10 * day} {
		p, err := Choose(Inputs{Lines: lines, To: t0.Add(to), Exists: exists})
		if !errors.Is(err, ErrMissingWAL) || p.Point {
			t.Fatalf("%s after the point: %+v %v", to, p, err)
		}
		for _, say := range []string{"--to " + ts(0), "off-site copy", "--repo"} {
			if !strings.Contains(err.Error(), say) {
				t.Errorf("the refusal lacks %q: %v", say, err)
			}
		}
	}
	// The later base restores as before.
	if p, err := Choose(Inputs{Lines: lines, To: t0.Add(20*day + 90*time.Second), Exists: exists}); err != nil || p.Point || p.Base.Name == lines[2].Name {
		t.Fatalf("the later base: %+v %v", p, err)
	}
}

// The segment that ends a base backup holds nothing after it, so a timed recovery needs the next one. Mutation: the plan stops at the
// segment whose line is dated at or after the target, and PostgreSQL ends before it reaches the target.
func TestChooseATimeAfterABaseNeedsASegmentAfterTheBasesOwn(t *testing.T) {
	lines := []catalog.Line{baseLine(1, 0, 1, "0/3000028", "0/3000100"), walLine(2, 1, 3, time.Minute)}
	if _, err := Choose(Inputs{Lines: lines, To: t0.Add(30 * time.Second), Exists: all}); !errors.Is(err, ErrAfterNewest) {
		t.Fatalf("with the base's own segment alone: %v", err)
	}
	lines = append(lines, walLine(3, 1, 4, 2*time.Minute))
	p, err := Choose(Inputs{Lines: lines, To: t0.Add(30 * time.Second), Exists: all})
	if err != nil || p.Point || len(p.Needed) != 2 {
		t.Fatalf("with the next one: %+v %v", p, err)
	}
	// A resume of a restore that was confirmed as a point stays one, whatever the drain archived since. Mutation: restore.json not holding it.
	p, err = Choose(Inputs{Lines: lines, To: t0, Exists: all, Point: true})
	if err != nil || !p.Point || len(p.Needed) != 1 {
		t.Fatalf("a recorded point: %+v %v", p, err)
	}
}

// Mutations: a point restore that writes recovery_target_time (PostgreSQL ends before it and the restore fails); a time restore that writes
// recovery_target = 'immediate' (everything after the base is dropped silently).
func TestAutoConfOfAPointRestoreStopsAtConsistency(t *testing.T) {
	point := Recovery{Target: t0, Timeline: 1, Immediate: true}.AutoConf()
	if !strings.Contains(point, "recovery_target = 'immediate'\n") || strings.Contains(point, "recovery_target_time = ") || !strings.Contains(point, "recovery_target_action = 'promote'") {
		t.Errorf("point: %q", point)
	}
	timed := Recovery{Target: t0, Timeline: 1}.AutoConf()
	if strings.Contains(timed, "immediate") || !strings.Contains(timed, "recovery_target_time = '2026-12-01 10:00:00+00'") {
		t.Errorf("timed: %q", timed)
	}
}

func spanText(ss []Span) string {
	var out []string
	for _, s := range ss {
		if s.Point {
			out = append(out, fmt.Sprintf("%d:@%s", s.Timeline, s.From.Sub(t0)))
		} else {
			out = append(out, fmt.Sprintf("%d:%s..%s", s.Timeline, s.From.Sub(t0), s.To.Sub(t0)))
		}
	}
	return strings.Join(out, " ")
}

// T407-backup-C4: a span ends at the first segment whose object is gone, the next base opens the next one, and a base with its own WAL
// alone is a point. Mutation: a WAL line extending a span without its object, which made one window from the old base to the newest line.
func TestSpansStopAtTheFirstMissingSegment(t *testing.T) {
	lines, exists := fridayLines()
	want := fmt.Sprintf("1:@0s 1:%s..%s", 20*day, 20*day+2*time.Minute)
	if got := spanText(Spans(lines, exists)); got != want {
		t.Errorf("spans %s, want %s", got, want)
	}
	// With every object there it is one span, from the first base to the newest line.
	if got, want := spanText(Spans(lines, all)), fmt.Sprintf("1:0s..%s", 20*day+2*time.Minute); got != want {
		t.Errorf("whole: %s, want %s", got, want)
	}
}

// After an earlier restore the spans follow the timeline each target is restored on, and no span holds a second between the stop and the
// promotion, which step 1 refuses. Mutation: the spans of the parent timeline running on past the stop.
func TestSpansAfterARestoreLeaveTheGapOut(t *testing.T) {
	lines := []catalog.Line{baseLine(1, 0, 1, "0/3000028", "0/3000100")}
	for i := uint64(3); i <= 6; i++ {
		lines = append(lines, walLine(int64(10+i), 1, i, time.Duration(i)*5*time.Minute))
	}
	lines = append(lines,
		catalog.Line{N: 29, Kind: catalog.KindWAL, Name: "00000002.history.zst.age", Timeline: 2, Time: ts(33 * time.Minute)},
		catalog.Line{N: 30, Kind: catalog.KindRestore, Time: ts(36 * time.Minute), Restore: &catalog.RestoreInfo{
			Timeline: 2, Parent: 1, ForkLSN: "0/6000000", StoppedAt: ts(31 * time.Minute), PromotedAt: ts(35 * time.Minute)}},
		walLine(31, 2, 6, 37*time.Minute), walLine(32, 2, 7, 38*time.Minute))
	ss := Spans(lines, all)
	if len(ss) != 2 || ss[0].Timeline != 1 || ss[1].Timeline != 2 || !ss[0].To.Equal(t0.Add(30*time.Minute)) || !ss[1].From.Equal(t0.Add(35*time.Minute)) || !ss[1].To.Equal(t0.Add(38*time.Minute)) {
		t.Fatalf("spans: %s", spanText(ss))
	}
	for _, s := range ss {
		for _, at := range []time.Time{s.From, s.To} {
			if _, err := Choose(Inputs{Lines: lines, To: at, Exists: all}); err != nil {
				t.Errorf("%s on timeline %d: %v", at.Sub(t0), s.Timeline, err)
			}
		}
	}
}

// With no time named, a hole between a good base and a later one that a clock ahead had dated is passed by starting from the later one:
// nothing else replays the WAL written after it. Mutations: the ahead base never tried for the end of the WAL (refused, though the WAL after
// it is whole); the answer a point of it (all that follows is dropped); an ahead base with its own hole taken all the same.
func TestTheEndOfTheWALStartsFromALaterBaseDatedAheadWhenTheEarlierOneHasAHole(t *testing.T) {
	lines := numbered(
		baseLine(0, 0, 1, "0/3000028", "0/3000100"),
		walLine(0, 1, 3, time.Minute),
		walLine(0, 1, 4, 2*time.Minute),
		walLine(0, 1, 5, 30*day),
		baseLine(0, 30*day+time.Minute, 1, "0/6000028", "0/6000100"),
		walLine(0, 1, 6, 30*day+2*time.Minute),
		walLine(0, 1, 7, time.Hour),
		walLine(0, 1, 8, 2*time.Hour),
	)
	if got := DatedAhead(lines); !got[5] || got[1] {
		t.Fatalf("dated ahead: %v", got)
	}
	p, err := Choose(Inputs{Lines: lines, Exists: func(l catalog.Line) bool { return l.N != 3 }})
	if err != nil || p.Point || p.Base.N != 5 || fmt.Sprint(p.Needed) != fmt.Sprint([]string{segName(1, 6), segName(1, 7), segName(1, 8)}) || !p.To.Equal(t0.Add(2*time.Hour)) {
		t.Fatalf("a hole before the ahead base: %+v %v", p, err)
	}
	p, err = Choose(Inputs{Lines: lines, Exists: func(l catalog.Line) bool { return l.N != 3 && l.N != 8 }})
	if !errors.Is(err, ErrMissingWAL) || p.Point {
		t.Fatalf("a hole on both sides of the ahead base: %+v %v", p, err)
	}
}
