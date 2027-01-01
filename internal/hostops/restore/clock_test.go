package restore

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/catalog"
)

// numbered gives the lines the numbers of their places, as in a chain.
func numbered(lines ...catalog.Line) []catalog.Line {
	for i := range lines {
		lines[i].N = int64(i + 1)
	}
	return lines
}

// A clock that ran 60 days ahead for an hour and was set back (T407-backup-S4's case): a recovery from the base before it to a time after
// the correction would stop at the first change of the wrong hour and promote there without an error. Step 1 refuses it and names what
// works, the windows end before the wrong hour, a base taken since opens them again, and the end of the WAL restores all. Mutations: no
// spell in step 1 (the first refusal passes and everything since 10:05 is lost); no spell cut from the windows; a spell that also refuses
// the times before it.
func TestATimeAfterAClockThatRanAheadIsRefused(t *testing.T) {
	const ahead = 60 * day
	lines := numbered(
		baseLine(0, 0, 1, "0/3000028", "0/3000100"),
		walLine(0, 1, 3, time.Minute),
		walLine(0, 1, 4, 5*time.Minute),
		walLine(0, 1, 5, ahead+10*time.Minute),
		walLine(0, 1, 6, ahead+60*time.Minute),
		walLine(0, 1, 7, 70*time.Minute),
		walLine(0, 1, 8, 80*time.Minute),
	)
	for _, to := range []time.Duration{5*time.Minute + time.Second, 30 * time.Minute, 75 * time.Minute} {
		_, err := Choose(Inputs{Lines: lines, To: t0.Add(to), Exists: all})
		if !errors.Is(err, ErrClockSpell) {
			t.Fatalf("%s: %v", to, err)
		}
		for _, say := range []string{"leave out --to", "up to " + ts(5*time.Minute)} {
			if !strings.Contains(err.Error(), say) {
				t.Errorf("the refusal lacks %q: %v", say, err)
			}
		}
	}
	if p, err := Choose(Inputs{Lines: lines, To: t0.Add(4 * time.Minute), Exists: all}); err != nil || len(p.Needed) != 2 {
		t.Fatalf("before the wrong hour: %+v %v", p, err)
	}
	if p, err := Choose(Inputs{Lines: lines, Exists: all}); err != nil || len(p.Needed) != 6 {
		t.Fatalf("to the end of the WAL: %+v %v", p, err)
	}
	if got, want := spanText(Spans(lines, all)), "1:0s..5m0s"; got != want {
		t.Errorf("spans %s, want %s", got, want)
	}
	// A base taken since the clock is right answers its own times, and the refusal of an earlier one names it.
	lines = numbered(append(lines,
		baseLine(0, 90*time.Minute, 1, "0/9000028", "0/9000100"), walLine(0, 1, 9, 91*time.Minute), walLine(0, 1, 10, 100*time.Minute))...)
	if _, err := Choose(Inputs{Lines: lines, To: t0.Add(75 * time.Minute), Exists: all}); !errors.Is(err, ErrClockSpell) || !strings.Contains(err.Error(), "from "+ts(90*time.Minute)+" on") {
		t.Fatalf("with a later base: %v", err)
	}
	if p, err := Choose(Inputs{Lines: lines, To: t0.Add(95 * time.Minute), Exists: all}); err != nil || p.Base.EndTime != ts(90*time.Minute) {
		t.Fatalf("after the later base: %+v %v", p, err)
	}
	if got, want := spanText(Spans(lines, all)), "1:0s..5m0s 1:1h30m0s..1h40m0s"; got != want {
		t.Errorf("spans %s, want %s", got, want)
	}
}

// A clock that was 5 minutes ahead and was set back blocks only the times it wrote twice: the window goes on after them. Mutation: a
// spell that runs to the end of the WAL.
func TestAShortSpellCutsOnlyItsOwnTimes(t *testing.T) {
	lines := numbered(
		baseLine(0, 0, 1, "0/3000028", "0/3000100"),
		walLine(0, 1, 3, time.Minute),
		walLine(0, 1, 4, 2*time.Minute),
		walLine(0, 1, 5, 8*time.Minute), // the clock jumped 5 minutes ahead at 3m
		walLine(0, 1, 6, 9*time.Minute),
		walLine(0, 1, 7, 5*time.Minute), // and was set back
		walLine(0, 1, 8, 10*time.Minute),
	)
	if got, want := spanText(Spans(lines, all)), "1:0s..2m0s 1:9m0s..10m0s"; got != want {
		t.Errorf("spans %s, want %s", got, want)
	}
	if _, err := Choose(Inputs{Lines: lines, To: t0.Add(6 * time.Minute), Exists: all}); !errors.Is(err, ErrClockSpell) {
		t.Fatalf("inside the spell: %v", err)
	}
	if _, err := Choose(Inputs{Lines: lines, To: t0.Add(9*time.Minute + 30*time.Second), Exists: all}); err != nil {
		t.Fatalf("after it: %v", err)
	}
}

// A clock that ran behind for a while (a server that boots with a dead clock battery) hides nothing from a recovery that stops before it:
// the times before stay restorable. A step back smaller than a minute is not a spell. Mutations: a fall below the base's end counted; no
// slack.
func TestAClockThatRanBehindRefusesNothingBeforeIt(t *testing.T) {
	lines := numbered(
		baseLine(0, 0, 1, "0/3000028", "0/3000100"),
		walLine(0, 1, 3, time.Minute),
		walLine(0, 1, 4, 10*time.Minute),
		walLine(0, 1, 5, -90*day),
		walLine(0, 1, 6, 20*time.Minute),
		walLine(0, 1, 7, 19*time.Minute+30*time.Second),
		walLine(0, 1, 8, 30*time.Minute),
	)
	if DatedAhead(lines)[1] {
		t.Fatal("the base before a clock that ran behind is taken for one dated ahead")
	}
	for _, to := range []time.Duration{5 * time.Minute, 15 * time.Minute, 19*time.Minute + 45*time.Second, 25 * time.Minute} {
		if _, err := Choose(Inputs{Lines: lines, To: t0.Add(to), Exists: all}); err != nil {
			t.Errorf("%s: %v", to, err)
		}
	}
}

// A base made while the clock ran ahead has an end dated ahead, and after that date has passed it looks newer than the bases taken since
// (T407-backup-S3 of the next review: the Persistent base timer runs at boot). It is never used for a time, only as the point of its own
// end; the end of the WAL starts from a base that is not dated ahead. Mutations: Choose picking a base by its date alone (the recovery to
// 2 days and 15 minutes stops inside the wrong hour and loses everything after it); a timed window from that base.
func TestABaseDatedAheadRestoresOnlyItsOwnPoint(t *testing.T) {
	const ahead = 2 * day
	lines := numbered(
		baseLine(0, 0, 1, "0/3000028", "0/3000100"),
		walLine(0, 1, 3, time.Minute),
		walLine(0, 1, 4, ahead+time.Minute),
		baseLine(0, ahead+2*time.Minute, 1, "0/4000028", "0/4000100"),
		walLine(0, 1, 5, ahead+30*time.Minute),
		walLine(0, 1, 6, 40*time.Minute),
		baseLine(0, day, 1, "0/7000028", "0/7000100"),
		walLine(0, 1, 7, day+time.Minute),
		walLine(0, 1, 8, 3*day),
	)
	if got := DatedAhead(lines); !got[4] || got[1] || got[7] {
		t.Fatalf("dated ahead: %v", got)
	}
	p, err := Choose(Inputs{Lines: lines, To: t0.Add(ahead + 15*time.Minute), Exists: all})
	if err != nil || p.Base.N != 7 {
		t.Fatalf("a time after the wrong date has passed: %+v %v", p, err)
	}
	if p, err = Choose(Inputs{Lines: lines, Exists: all}); err != nil || p.Base.N != 7 {
		t.Fatalf("the end of the WAL: %+v %v", p, err)
	}
	// Without the later base, the ahead base's own end is a point, and only that.
	early := lines[:6]
	p, err = Choose(Inputs{Lines: early, To: t0.Add(ahead + 2*time.Minute), Exists: all})
	if err != nil || !p.Point || p.Base.N != 4 {
		t.Fatalf("the point of the ahead base: %+v %v", p, err)
	}
	if p, err = Choose(Inputs{Lines: early, To: t0.Add(ahead + 2*time.Minute), Exists: all, Point: true}); err != nil || !p.Point {
		t.Fatalf("a recorded point of it: %+v %v", p, err)
	}
	if p, err = Choose(Inputs{Lines: early, Exists: all}); err != nil || p.Base.N != 1 {
		t.Fatalf("the end of the WAL from the older base: %+v %v", p, err)
	}
	for _, s := range Spans(early, all) {
		if !s.Point && s.To.After(t0.Add(time.Minute)) {
			t.Errorf("a timed window past the wrong hour: %s", spanText(Spans(early, all)))
		}
	}
}

// The restore says when what came back ends well before what was asked. Mutations: the warning for a gap a running server can leave; none
// at all.
func TestShortOfTarget(t *testing.T) {
	if got := ShortOfTarget(ts(time.Hour), ts(45*time.Minute)); got != "" {
		t.Errorf("15 minutes short: %q", got)
	}
	if got := ShortOfTarget(ts(10*time.Hour), ts(2*time.Hour)); !strings.Contains(got, "480 minutes") || !strings.Contains(got, ts(2*time.Hour)) {
		t.Errorf("8 hours short: %q", got)
	}
	if ShortOfTarget("", ts(0)) != "" || ShortOfTarget(ts(0), "") != "" {
		t.Error("a warning with nothing to compare")
	}
}

// skewed is a repository whose clock was off ahead from 2 hours after the base until it was set right 73 hours after it, with a segment an
// hour, and two more segments after the dates of the wrong clock have passed. A base was taken an hour into the wrong stretch.
func skewed(off time.Duration) []catalog.Line {
	lines := []catalog.Line{
		baseLine(0, 0, 1, "0/3000028", "0/3000100"),
		walLine(0, 1, 3, time.Minute),
		walLine(0, 1, 4, time.Hour),
	}
	seg := uint64(5)
	add := func(at time.Duration) {
		lines = append(lines, walLine(0, 1, seg, at))
		seg++
	}
	for h := 2; h <= 72; h++ {
		add(time.Duration(h)*time.Hour + off)
		if h == 3 {
			lines = append(lines, baseLine(0, 3*time.Hour+off, 1, "0/6000028", "0/6000100"))
		}
	}
	add(73 * time.Hour) // the clock is right again
	add(74 * time.Hour)
	add(200 * time.Hour)
	add(201 * time.Hour)
	return numbered(lines...)
}

// A clock that stayed wrong for longer than it was ahead: no commit carries a date between the last one before the jump and the first one
// after it, and a recovery to such a time stops at the jump. Those times are refused and in no window, and a base taken inside the wrong
// stretch gives back the point of its end alone, though nothing dates it ahead. Mutations: the stretch begun at the first date written
// twice (a recovery to 12 hours is accepted and loses up to 11); the jump not looked for before the base's own WAL (a timed window from
// the inner base); the point of the inner base not offered by name.
func TestAClockWrongForLongerThanItsOffsetCutsFromTheJump(t *testing.T) {
	for _, off := range []time.Duration{24 * time.Hour, 3*time.Hour + 30*time.Minute} {
		t.Run(off.String(), func(t *testing.T) {
			lines := skewed(off)
			inner, hi := 3*time.Hour+off, 72*time.Hour+off
			for _, to := range []time.Duration{time.Hour + time.Second, 2 * time.Hour, 12 * time.Hour, 30 * time.Hour, inner + time.Hour, 72 * time.Hour} {
				_, err := Choose(Inputs{Lines: lines, To: t0.Add(to), Exists: all})
				if !errors.Is(err, ErrClockSpell) || !strings.Contains(err.Error(), "up to "+ts(time.Hour)) {
					t.Errorf("%s: %v", to, err)
				}
			}
			p, err := Choose(Inputs{Lines: lines, To: t0.Add(time.Hour), Exists: all})
			if err != nil || p.Point || !p.SetBackTo.Equal(t0.Add(73*time.Hour)) {
				t.Fatalf("up to the jump: %+v %v", p, err)
			}
			if p, err = Choose(Inputs{Lines: lines, To: t0.Add(inner), Exists: all}); err != nil || !p.Point || p.Base.EndTime != ts(inner) {
				t.Fatalf("the end of the base taken inside the stretch: %+v %v", p, err)
			}
			if p, err = Choose(Inputs{Lines: lines, To: t0.Add(200*time.Hour + time.Minute), Exists: all}); err != nil || p.Point {
				t.Fatalf("after the wrong dates have passed: %+v %v", p, err)
			}
			want := "1:0s..1h0m0s 1:@" + inner.String() + " 1:" + hi.String() + "..201h0m0s"
			if got := spanText(Spans(lines, all)); got != want {
				t.Errorf("spans %s, want %s", got, want)
			}
		})
	}
}

// A restore that goes on keeps the base it was confirmed with, whatever the lines written since show: the drain of step 3 writes with the
// right clock after the data was chosen, and a refusal then would leave only the undo. Mutations: a resume choosing again (refused, or
// another base); the spell applied to a resume; a recorded base that is not there answered with another one.
func TestAResumeKeepsItsBaseWhenLaterLinesShowAWrongClock(t *testing.T) {
	lines := numbered(
		baseLine(0, 0, 1, "0/3000028", "0/3000100"),
		walLine(0, 1, 3, time.Minute),
		walLine(0, 1, 4, time.Hour),
		walLine(0, 1, 5, 2*time.Hour-time.Minute),
		baseLine(0, 2*time.Hour, 1, "0/5000028", "0/5000100"),
		walLine(0, 1, 6, 3*time.Hour),
		walLine(0, 1, 7, 4*time.Hour),
	)
	to := t0.Add(3 * time.Hour)
	first, err := Choose(Inputs{Lines: lines, To: to, Exists: all})
	if err != nil || first.Base.N != 5 {
		t.Fatalf("at the start: %+v %v", first, err)
	}
	grown := numbered(append(lines, walLine(0, 1, 8, 90*time.Minute), walLine(0, 1, 9, 100*time.Minute))...)
	if p, err := Choose(Inputs{Lines: grown, To: to, Exists: all}); !errors.Is(err, ErrClockSpell) {
		t.Fatalf("a fresh run over the grown chain: %+v %v", p, err)
	}
	rec := &Recorded{Line: first.Base.N, Name: first.Base.Name}
	gone := func(l catalog.Line) bool { return l.N != 5 } // its object is extracted already; only its WAL is read
	p, err := Choose(Inputs{Lines: grown, To: to, Exists: gone, Resume: rec})
	if err != nil || p.Base.N != 5 || p.Point || len(p.Needed) == 0 {
		t.Fatalf("the resume: %+v %v", p, err)
	}
	if _, err := Choose(Inputs{Lines: grown, To: to, Exists: all, Resume: &Recorded{Line: 5, Name: "another"}}); !errors.Is(err, ErrNoBase) {
		t.Fatalf("a recorded base that is not in the chain: %v", err)
	}
}

// With no time named, a hole after the newest good base is a lost WAL object and is refused: never answered with the point of an older
// base that a clock ahead had dated (T407-backup-C1). Mutation: that point taken, and planned with a nil error.
func TestAHoleIsNotAnsweredWithABaseDatedAhead(t *testing.T) {
	lines := numbered(
		baseLine(0, 0, 1, "0/3000028", "0/3000100"),
		walLine(0, 1, 3, time.Minute),
		walLine(0, 1, 4, 30*day),
		baseLine(0, 30*day+time.Minute, 1, "0/4000028", "0/4000100"),
		walLine(0, 1, 5, time.Hour),
		baseLine(0, 2*time.Hour, 1, "0/6000028", "0/6000100"),
		walLine(0, 1, 6, 2*time.Hour+time.Minute),
		walLine(0, 1, 7, 3*time.Hour),
		walLine(0, 1, 8, 4*time.Hour),
	)
	if !DatedAhead(lines)[4] {
		t.Fatalf("the base of the wrong clock is not dated ahead: %v", DatedAhead(lines))
	}
	p, err := Choose(Inputs{Lines: lines, Exists: func(l catalog.Line) bool { return l.N != 8 }})
	if !errors.Is(err, ErrMissingWAL) || p.Point {
		t.Fatalf("a hole with a base dated ahead beside it: %+v %v", p, err)
	}
}

// The note that the clock was set back is for the newest step back after the line asked about, and not for the few seconds by which the
// order of two archived segments or a time step of a healthy server differ. Mutations: any step back told (a note on every server); the
// line asked about ignored (a note after every later base); the oldest step told.
func TestClockSetBackTellsTheNewestStepAfterTheLine(t *testing.T) {
	lines := numbered(
		walLine(0, 1, 3, 5*time.Hour),
		walLine(0, 1, 4, 3*time.Hour), // set back once
		walLine(0, 1, 5, 9*time.Hour),
		walLine(0, 1, 6, 7*time.Hour), // and again
		walLine(0, 1, 7, 7*time.Hour-9*time.Minute),
	)
	from, to, ok := ClockSetBack(lines, 0)
	if !ok || !from.Equal(t0.Add(9*time.Hour)) || !to.Equal(t0.Add(7*time.Hour)) {
		t.Errorf("the newest step: %s %s %t", from, to, ok)
	}
	if _, _, ok := ClockSetBack(lines, lines[3].N); ok {
		t.Error("a step of nine minutes was told")
	}
}
