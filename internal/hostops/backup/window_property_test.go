package backup

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/catalog"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/restore"
)

// history is a repository that grows day by day: segments, a base a day, restores that fork timelines, lost objects, spells of a clock
// that ran ahead and, when gaps is set, segments the queue dropped. Its objects are real files, so VerifyObjects judges what Windows
// reported.
type history struct {
	t     *testing.T
	rng   *rand.Rand
	repo  string
	there map[string]bool // the objects on the disk, kept here so that the existence of a line is not a stat every time
	lines []catalog.Line
	now   time.Time
	tl    int
	maxTL int
	seg   uint64 // the segment being written on tl
	gaps  bool
	// now is the true time; a clock that runs ahead by skew dates what is written. truth holds when each line was really written, and
	// each spell of skew is the range of dates and true times that it makes ambiguous.
	skew   time.Duration
	left   int // parts of a day the clock stays ahead
	truth  []time.Time
	spells []spellTime
}

// start and corrected are true times, dated and end the first and last date the wrong clock wrote, off how far ahead it ran.
type spellTime struct {
	start, dated, end, corrected time.Time
	off                          time.Duration
}

// shortSpell is the offset under which the order of the dates cannot tell a jump of the clock from the steps of the archive (restore
// treats a step back of under twenty minutes by the dates written twice alone); a recovery then loses at most about the offset.
const shortSpell = 20 * time.Minute

func (h *history) lsn(seg uint64, off uint32) string {
	v := seg<<24 | uint64(off)
	return fmt.Sprintf("%X/%X", v>>32, uint32(v))
}

func (h *history) add(l catalog.Line) {
	l.N = int64(len(h.lines) + 1)
	if l.Time == "" {
		l.Time = h.now.Add(h.skew).Format(catalog.TimeLayout)
	}
	if n := len(h.spells); h.skew != 0 && h.now.Add(h.skew).After(h.spells[n-1].end) {
		h.spells[n-1].end = h.now.Add(h.skew)
	}
	h.truth = append(h.truth, h.now)
	if l.Kind.HasObject() {
		body := []byte(fmt.Sprintf("object of line %d", l.N))
		sum := sha256.Sum256(body)
		l.Size, l.SHA256 = int64(len(body)), hex.EncodeToString(sum[:])
		p := filepath.Join(h.repo, filepath.FromSlash(catalog.ObjectPath(l)))
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			h.t.Fatal(err)
		}
		if err := os.WriteFile(p, body, 0o640); err != nil {
			h.t.Fatal(err)
		}
		h.there[catalog.ObjectPath(l)] = true
	}
	h.lines = append(h.lines, l)
}

func (h *history) pass(lo, hi int) {
	h.now = h.now.Add(time.Duration(lo+h.rng.IntN(hi-lo+1)) * time.Second)
}

// wal archives the segment being written.
func (h *history) wal() {
	h.add(catalog.Line{Kind: catalog.KindWAL, Timeline: h.tl, Name: fmt.Sprintf("%08X%08X%08X.zst.age", h.tl, h.seg>>8, h.seg&0xFF)})
	h.seg++
}

// base takes a base backup over one to three segments; its last segment is archived before or after its line.
func (h *history) base() {
	start, first := h.now, h.seg
	more := h.rng.IntN(3)
	for range more {
		h.pass(1, 30)
		h.wal()
	}
	late := h.rng.IntN(2) == 0
	h.pass(1, 30)
	if !late {
		h.wal()
	}
	h.add(catalog.Line{Kind: catalog.KindBase, Name: setName(catalog.KindBase, start, len(h.lines)+1), Timeline: h.tl,
		StartLSN: h.lsn(first, 0x28), EndLSN: h.lsn(first+uint64(more), 0x100), StartTime: start.Add(h.skew).Format(catalog.TimeLayout), EndTime: h.now.Add(h.skew).Format(catalog.TimeLayout)})
	if late {
		h.pass(1, 60)
		h.wal()
	}
}

// restore forks a new timeline at the end of the WAL or a little before it.
func (h *history) restore() {
	stopped := h.now
	fork := h.seg - uint64(h.rng.IntN(3))
	parent := h.tl
	h.maxTL++
	h.pass(60, 600)
	promoted := h.now
	h.tl, h.seg = h.maxTL, fork
	h.add(catalog.Line{Kind: catalog.KindWAL, Timeline: h.tl, Name: fmt.Sprintf("%08X.history.zst.age", h.tl)})
	h.add(catalog.Line{Kind: catalog.KindRestore, Restore: &catalog.RestoreInfo{Timeline: h.tl, Parent: parent, ForkLSN: h.lsn(fork, 0x100),
		StoppedAt: stopped.Format(catalog.TimeLayout), PromotedAt: promoted.Format(catalog.TimeLayout)}})
	h.pass(30, 300)
	h.wal()
}

func (h *history) exists(l catalog.Line) bool { return h.there[catalog.ObjectPath(l)] }

func (h *history) remove(l catalog.Line) {
	if !h.exists(l) {
		return
	}
	delete(h.there, catalog.ObjectPath(l))
	if err := os.Remove(filepath.Join(h.repo, filepath.FromSlash(catalog.ObjectPath(l)))); err != nil && !os.IsNotExist(err) {
		h.t.Fatal(err)
	}
}

// day is one day of the server and the nightly retention after it.
func (h *history) day() {
	for part := range 4 {
		h.pass(5*3600, 6*3600)
		switch {
		case h.skew != 0:
			if h.left--; h.left <= 0 {
				h.skew, h.spells[len(h.spells)-1].corrected = 0, h.now
			}
		case h.rng.IntN(50) == 0:
			// Ahead for one to three parts of a day: by ten minutes or so, or by 13 hours to three days. This history archives a segment
			// only every few hours, so an offset in between would be told apart on a running server and not here.
			h.skew, h.left = time.Duration(600+h.rng.IntN(480))*time.Second, 1+h.rng.IntN(3)
			if h.rng.IntN(3) != 0 {
				h.skew = 13*time.Hour + time.Duration(h.rng.IntN(59*3600))*time.Second
			}
			h.spells = append(h.spells, spellTime{start: h.now, dated: h.now.Add(h.skew), end: h.now.Add(h.skew), off: h.skew})
		}
		for range 1 + h.rng.IntN(2) {
			h.wal()
			h.pass(20, 90)
		}
		switch {
		case h.gaps && h.rng.IntN(60) == 0:
			h.seg++ // the queue dropped a segment
			h.add(catalog.Line{Kind: catalog.KindGap, Reason: "queue"})
		case h.skew == 0 && h.rng.IntN(90) == 0:
			h.restore()
		case h.rng.IntN(120) == 0:
			h.remove(h.lines[h.rng.IntN(len(h.lines))]) // an object lost outside retention
		}
		if part == 1 && h.rng.IntN(20) != 0 {
			h.base()
		}
	}
	if asOf, _ := retentionClock(h.lines, h.now.Add(h.skew), h.exists); !asOf.IsZero() {
		for _, l := range Plan(h.lines, asOf, h.exists).Delete {
			h.remove(l)
		}
	}
}

// lost says that a recovery along a plan would stop before something that was committed before the time asked. Each segment holds a
// commit stamped with the date of its line and really made when the line was written, and recovery stops at the first stamp past the
// target. For a short spell alone, a time inside its dates or its true time is left out: which clock it names, no one can say, and what
// is lost is no more than the offset. A longer one has no such allowance: the times it jumped over and the times it wrote twice must be
// refused.
func (h *history) lost(p restore.Plan, to time.Time) bool {
	if p.Point || to.After(h.now) {
		return false
	}
	within := func(from, upto time.Time) bool {
		return !to.Before(from.Add(-time.Minute)) && (upto.IsZero() || !to.After(upto.Add(time.Minute)))
	}
	for _, s := range h.spells {
		if s.off < shortSpell && (within(s.start, s.corrected) || within(s.dated, s.end)) {
			return false
		}
	}
	// The plan names the segments up to the one dated at or after the target; an earlier one dated past it is where recovery stops.
	byName := map[string]catalog.Line{}
	for _, l := range h.lines {
		if l.Kind == catalog.KindWAL {
			name := catalog.PlainWALName(l.Name)
			if _, have := byName[name]; !have {
				byName[name] = l
			}
		}
	}
	for _, name := range p.Needed {
		if l := byName[name]; l.At().After(to) {
			return h.truth[l.N-1].Before(to.Add(-2 * time.Minute))
		}
	}
	return false
}

// judge asks step 1 for sampled seconds of every window, and for sampled seconds outside them.
func (h *history) judge(seed int, start time.Time) (points, timelines, refused int) {
	ws := Windows(h.lines, h.exists)
	seen := map[int]bool{}
	step := func(to time.Time) (restore.Plan, error) {
		p, err := restore.Choose(restore.Inputs{Lines: h.lines, To: to, Exists: h.exists})
		if err == nil {
			err = restore.VerifyObjects(h.repo, h.lines, p)
		}
		return p, err
	}
	for _, w := range ws {
		seen[w.Timeline] = true
		span := int64(w.To.Sub(w.From) / time.Second)
		samples := []time.Time{w.From, w.To}
		if span > 1 {
			samples = append(samples, w.From.Add(time.Second), w.To.Add(-time.Second))
			for range 2 {
				samples = append(samples, w.From.Add(time.Duration(h.rng.Int64N(span))*time.Second))
			}
		}
		if w.Point {
			points++
		}
		for _, to := range samples {
			p, err := step(to)
			if err != nil || p.Timeline != w.Timeline {
				h.t.Fatalf("seed %d: window %+v: %s is refused (timeline %d): %v", seed, w, to.Format(catalog.TimeLayout), p.Timeline, err)
			}
			if h.lost(p, to) {
				h.t.Fatalf("seed %d: window %+v: a recovery to %s from the base of %s loses what was written before it", seed, w, to.Format(catalog.TimeLayout), p.Base.EndTime)
			}
		}
	}
	// Right after each correction, which is where a recovery to a time goes wrong: refused, or nothing lost.
	for _, s := range h.spells {
		if s.corrected.IsZero() {
			continue
		}
		// And in what the clock jumped over, which no commit is dated in.
		asked := []time.Time{s.start.Add(time.Hour), s.start.Add(s.off / 2), s.dated.Add(-time.Minute)}
		for _, after := range []time.Duration{90 * time.Second, 20 * time.Minute, 4 * time.Hour, s.end.Sub(s.corrected) + time.Hour} {
			asked = append(asked, s.corrected.Add(after))
		}
		for _, to := range asked {
			to = to.Truncate(time.Second)
			if to.After(h.now) {
				continue
			}
			p, err := step(to)
			if errors.Is(err, restore.ErrClockSpell) {
				refused++
			}
			if err == nil && h.lost(p, to) {
				h.t.Fatalf("seed %d: a recovery to %s from the base of %s loses what was written before it", seed, to.Format(catalog.TimeLayout), p.Base.EndTime)
			}
		}
	}
	// With no gap line, what is outside every window is refused: the windows are not shorter than the truth either.
	if !h.gaps {
		total := int64(h.now.Sub(start) / time.Second)
		for range 60 {
			to := start.Add(time.Duration(h.rng.Int64N(total)) * time.Second)
			inside := false
			for _, w := range ws {
				inside = inside || !to.Before(w.From) && !to.After(w.To)
			}
			if inside {
				continue
			}
			if p, err := step(to); err == nil {
				h.t.Fatalf("seed %d: %s is in no window and step 1 takes it (base %s, point %v); windows %+v", seed, to.Format(catalog.TimeLayout), p.Base.EndTime, p.Point, ws)
			}
		}
	}
	return points, len(seen), refused
}

// T407-backup-C1 and C4 as one property: whatever retention, restores, lost objects, dropped segments and a clock that ran ahead leave
// behind, every second that Windows reports passes step 1 and the object check, and no recovery step 1 accepts stops short of the time
// asked. Mutations: a WAL line extending a window without its object; a window over the restore's stop and promotion; a timed window that
// begins with no segment after the base's own; a point whose own segments are gone; Choose not offering the point of a base whose later
// WAL retention removed; no spell of a wrong clock in step 1; a base dated ahead used for a time.
func TestEverySecondOfAWindowCanBeRestored(t *testing.T) {
	var points, forked, refused int
	for seed := range 16 {
		start := time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)
		h := &history{t: t, rng: rand.New(rand.NewPCG(uint64(seed), 7)), repo: t.TempDir(), there: map[string]bool{}, now: start, tl: 1, maxTL: 1, seg: 3, gaps: seed%4 == 3}
		h.wal()
		h.pass(60, 120)
		h.base()
		days := 30 + h.rng.IntN(20)
		for d := range days {
			h.day()
			if d == 17 || d == days-1 {
				p, n, r := h.judge(seed, start)
				points, refused = points+p, refused+r
				if n > 1 {
					forked++
				}
			}
		}
	}
	// The property is worth nothing over histories that never reach the hard cases.
	if points == 0 || forked == 0 || refused == 0 {
		t.Fatalf("the histories held %d points, %d checks over more than one timeline and %d times refused for a wrong clock", points, forked, refused)
	}
}
