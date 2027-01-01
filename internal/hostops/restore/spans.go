package restore

import (
	"sort"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/catalog"
)

// Span is a stretch of time a restore can be given as --to (`ctrlz backup status`, the Backup page, the rehearsal): every second from
// From to To on Timeline, or, for a Point, the one second whose state is the end of a base.
type Span struct {
	Timeline int
	From, To time.Time
	Point    bool
}

// endOfTime is later than any target a restore can be given.
func endOfTime() time.Time { return time.Date(9999, 1, 1, 0, 0, 0, 0, time.UTC) }

// Spans is what step 1 would accept, worked out from the same index and the same rules, ordered by timeline and time. A WAL segment
// carries a span on only when its object exists and its position follows the one before, so a base whose later WAL retention removed
// is a single point and the hole after it is in no span (T407-backup-C4). A gap line ends the span of the bases before it, too.
func Spans(lines []catalog.Line, exists func(catalog.Line) bool) []Span {
	restores := restoreLines(lines)
	s := spanner{lines: lines, exists: exists, restores: restores, wal: indexWAL(lines, exists), dated: DatedAhead(lines), run: map[int]map[uint64]uint64{}}
	// The timeline a restore picks changes at each promotion (chooseTimeline), so time is judged in the stretches between them.
	starts := []time.Time{time.Unix(0, 0).UTC()}
	for _, r := range restores {
		starts = append(starts, parseT(r.Restore.PromotedAt))
	}
	sort.Slice(starts, func(i, j int) bool { return starts[i].Before(starts[j]) })
	var out []Span
	for i, lo := range starts {
		hi := endOfTime()
		if i+1 < len(starts) {
			hi = starts[i+1].Add(-time.Second)
		}
		if tl, ok := chooseTimeline(lines, restores, lo); ok && !hi.Before(lo) {
			out = append(out, s.stretch(tl, lo, hi)...)
		}
	}
	// A target between the stop and the promotion of a restore is refused.
	for _, r := range restores {
		out = without(out, parseT(r.Restore.StoppedAt), parseT(r.Restore.PromotedAt))
	}
	return joined(out)
}

type spanner struct {
	lines    []catalog.Line
	exists   func(catalog.Line) bool
	restores []catalog.Line
	wal      walIndex
	dated    map[int64]bool // the bases whose end is dated ahead (DatedAhead)
	// run is, for each timeline, the last position of the unbroken run of existing segments that starts at a position.
	run map[int]map[uint64]uint64
}

// runEnd is the last segment of the unbroken run from a position; false when the segment of that position is not there.
func (s *spanner) runEnd(timeline int, from uint64) (uint64, bool) {
	m, ok := s.run[timeline]
	if !ok {
		m = map[uint64]uint64{}
		if t := s.wal[timeline]; t != nil {
			for i := len(t.idx) - 1; i >= 0; i-- {
				at := t.idx[i]
				if !t.there[at] {
					continue
				}
				m[at] = at
				if end, next := m[at+1]; next {
					m[at] = end
				}
			}
		}
		s.run[timeline] = m
	}
	end, ok := m[from]
	return end, ok
}

// whole says that every position from `from` up to, and not including, `to` is there.
func (s *spanner) whole(timeline int, from, to uint64) bool {
	if from >= to {
		return true
	}
	end, ok := s.runEnd(timeline, from)
	return ok && end >= to-1
}

// stretch is the spans of the targets between lo and hi, which all restore on one timeline. Step 1 takes the newest usable base that
// ended at or before the target, so each base answers for the time from its end to the end of the next one. A base whose end is dated ahead
// answers for that second alone.
func (s *spanner) stretch(tl int, lo, hi time.Time) []Span {
	path, forks := pathOf(tl, s.restores)
	var bases, ahead []catalog.Line
	for _, l := range s.lines {
		switch {
		case !usableBase(l, forks, s.exists):
		case s.dated[l.N]:
			ahead = append(ahead, l)
		default:
			bases = append(bases, l)
		}
	}
	sort.SliceStable(bases, func(i, j int) bool { return parseT(bases[i].EndTime).Before(parseT(bases[j].EndTime)) })
	// Of two bases that ended in the same second, step 1 takes the first one.
	n := 0
	for _, b := range bases {
		if n == 0 || bases[n-1].EndTime != b.EndTime {
			bases[n] = b
			n++
		}
	}
	bases = bases[:n]
	var out []Span
	for i, b := range bases {
		end := parseT(b.EndTime)
		from, upto := end, hi
		if from.Before(lo) {
			from = lo
		}
		if i+1 < len(bases) {
			if next := parseT(bases[i+1].EndTime).Add(-time.Second); next.Before(upto) {
				upto = next
			}
		}
		if from.After(upto) {
			continue
		}
		hops := hopsFrom(s.restores, path, b.Timeline)
		reach, timed := s.reach(b, hops)
		if timed && !reach.Before(from) {
			if reach.Before(upto) {
				upto = reach
			}
			got := []Span{{Timeline: tl, From: from, To: upto}}
			// The times that a clock which ran ahead makes unreachable are cut out, as step 1 refuses them.
			for _, c := range s.wal.spellsFrom(hopsFrom(s.restores, path, path[0]), b, end) {
				got = without(got, c.lo, c.hi)
			}
			out = append(out, got...)
			if len(got) > 0 && got[0].From.Equal(end) {
				continue
			}
		}
		if p, ok := s.pointOf(b, hops, tl, lo, hi); ok {
			out = append(out, p)
		}
	}
	for _, b := range ahead {
		if p, ok := s.pointOf(b, hopsFrom(s.restores, path, b.Timeline), tl, lo, hi); ok {
			out = append(out, p)
		}
	}
	return out
}

// pointOf is the end of a base by itself, by a point restore, which reads the base's own WAL alone.
func (s *spanner) pointOf(b catalog.Line, hops []Hop, tl int, lo, hi time.Time) (Span, bool) {
	end := parseT(b.EndTime)
	first, last, ok := ownWAL(b)
	if !ok || end.Before(lo) || end.After(hi) || !s.whole(b.Timeline, first, last+1) || !s.histories(hops) {
		return Span{}, false
	}
	return Span{Timeline: tl, From: end, To: end, Point: true}, true
}

// histories says that the history file of every later timeline of the path is there (VerifyObjects asks for each).
func (s *spanner) histories(hops []Hop) bool {
	for i := 1; i < len(hops); i++ {
		if !historyThere(s.lines, s.exists, hops[i].Timeline) {
			return false
		}
	}
	return true
}

// reach is the newest time a timed recovery from a base can be given: the time of the last segment of the unbroken run on the target
// timeline, when the run goes past the base's own WAL. It is the walk of Plan.needed.
func (s *spanner) reach(b catalog.Line, hops []Hop) (time.Time, bool) {
	start, endSeg, ok := ownWAL(b)
	if !ok || len(hops) == 0 || hops[0].Timeline != b.Timeline {
		return time.Time{}, false
	}
	from := start
	for i := 0; i < len(hops)-1; i++ {
		fork, ok := segOf(hops[i].ForkLSN)
		// The segment of the fork itself may be missing on the parent: the child timeline writes it.
		if !ok || !s.whole(hops[i].Timeline, from, fork) {
			return time.Time{}, false
		}
		from = fork
	}
	if !s.histories(hops) {
		return time.Time{}, false
	}
	tl := hops[len(hops)-1].Timeline
	end, ok := s.runEnd(tl, from)
	if !ok || (len(hops) == 1 && end <= endSeg) {
		return time.Time{}, false
	}
	t := s.wal[tl]
	// A gap line written after the base says WAL was lost from then on (9.4): nothing archived after it extends the base's span.
	for _, g := range s.lines {
		if g.Kind != catalog.KindGap || g.N <= b.N {
			continue
		}
		for end >= from && t.lines[end].N > g.N {
			if end == 0 {
				return time.Time{}, false
			}
			end--
		}
		if end < from || (len(hops) == 1 && end <= endSeg) {
			return time.Time{}, false
		}
		break
	}
	return t.lines[end].At(), true
}

// without takes the open interval (stop, promoted) out of the spans.
func without(spans []Span, stop, promoted time.Time) []Span {
	first, last := stop.Add(time.Second), promoted.Add(-time.Second)
	if last.Before(first) {
		return spans
	}
	var out []Span
	for _, s := range spans {
		if s.To.Before(first) || s.From.After(last) {
			out = append(out, s)
			continue
		}
		if s.From.Before(first) {
			out = append(out, Span{Timeline: s.Timeline, From: s.From, To: stop})
		}
		if s.To.After(last) {
			out = append(out, Span{Timeline: s.Timeline, From: promoted, To: s.To})
		}
	}
	return out
}

// joined orders the spans and makes one of those of a timeline that touch. A point stays a point only while nothing else joins it.
func joined(spans []Span) []Span {
	sort.Slice(spans, func(i, j int) bool {
		if spans[i].Timeline != spans[j].Timeline {
			return spans[i].Timeline < spans[j].Timeline
		}
		return spans[i].From.Before(spans[j].From)
	})
	var out []Span
	for _, s := range spans {
		if n := len(out); n > 0 && out[n-1].Timeline == s.Timeline && !s.From.After(out[n-1].To.Add(time.Second)) {
			p := &out[n-1]
			p.Point = p.Point && s.Point && s.From.Equal(p.From)
			if s.To.After(p.To) {
				p.To = s.To
			}
			continue
		}
		out = append(out, s)
	}
	return out
}
