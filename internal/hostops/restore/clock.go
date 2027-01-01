package restore

import (
	"errors"
	"fmt"
	"math"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/catalog"
)

// Every time in a catalog line, and every commit stamp of the WAL, is the clock of the server at that moment. A server that ran with a
// clock ahead and was then set back leaves times that go backwards, and a recovery to a time stops at the first commit stamped later than
// the time asked: at the first change written with the wrong clock, however much was written after it. It promotes there without an error.
// Everything that judges a base or a time goes through this file, so step 1, the windows and the retention agree (T407-backup-C4).

// clockSlack is how far a line may be dated before an earlier one before the times count as gone back. One run a minute writes the lines
// in the order of the WAL, so with a clock that only moves forward they never fall; the steps of a time daemon are smaller than this.
const clockSlack = time.Minute

// archiveGap is well above the time between the dates of two segments that a running server writes one after the other: archive_timeout
// closes a segment every minute and the run archives it within the next. A step of the dates that is far longer is a clock that was moved
// forward, or a server that stood still.
const archiveGap = 10 * time.Minute

// ErrClockSpell is the refusal of a time that a recovery from the base cannot reach, because of a clock that ran ahead and was set back.
var ErrClockSpell = errors.New("restore: the clock of the server ran ahead and was set back while the WAL after that base was written")

// spell is one stretch of wrong times: no recovery from the base reaches a time strictly between lo and hi.
type spell struct {
	lo, hi time.Time
	since  int64 // the number of the first line written after the clock was set back
}

// lineStamp is the time and number of the line that first named a WAL position.
type lineStamp struct {
	at time.Time
	n  int64
}

// stamps is the dates of the positions along full, the path from its oldest timeline, in the order recovery reads them, and how many of
// them are before position start of timeline, where a base's own WAL begins. A position counts whether or not its object is still there:
// its line says what the clock did, and a segment that is gone must not read as a step of the clock.
func (w walIndex) stamps(full []Hop, timeline int, start uint64) (out []lineStamp, before int) {
	var from uint64
	reached := false // the timeline of the base
	for i, h := range full {
		limit := uint64(math.MaxUint64)
		if i < len(full)-1 {
			fork, ok := segOf(h.ForkLSN)
			if !ok {
				break
			}
			limit = fork
		}
		reached = reached || h.Timeline == timeline
		if t := w[h.Timeline]; t != nil {
			for _, at := range t.idx {
				if at < from || at >= limit {
					continue
				}
				if !reached || h.Timeline == timeline && at < start {
					before++
				}
				out = append(out, t.first[at])
			}
		}
		from = limit
	}
	return out, before
}

// spellsFrom is the stretches of time that no recovery from base b reaches. full is the path from its oldest timeline and floor the end
// of the base.
func (w walIndex) spellsFrom(full []Hop, b catalog.Line, floor time.Time) []spell {
	start, _, ok := ownWAL(b)
	if !ok {
		return nil
	}
	all, before := w.stamps(full, b.Timeline, start)
	return spells(all, before, floor)
}

// spells finds where the dates fall back, after position base, to a moment that is still after floor, the end of that base: the segments
// before the fall that are dated after it were written with a clock that ran ahead. A fall to before floor is the other case, a clock that
// ran behind, which hides nothing that a recovery from this base would lose.
//
// The stretch begins where the clock jumped ahead, not at the first date that was written twice: no commit carries a date between the
// last one before the jump and the first one after it, so a recovery to such a time stops at the jump, however long the clock then stayed
// wrong. An lo before floor says that the jump is before the base, which then has no timed recovery up to hi at all.
func spells(stamps []lineStamp, base int, floor time.Time) []spell {
	var out []spell
	for j := base + 1; j < len(stamps); j++ {
		back := stamps[j].at
		fall := stamps[j-1].at.Sub(back)
		if fall <= clockSlack || back.Before(floor.Add(-clockSlack)) {
			continue
		}
		s := spell{lo: floor, since: stamps[j].n}
		i := j - 1
		for ; i >= 0 && stamps[i].at.Sub(back) > clockSlack; i-- {
			if stamps[i].at.After(s.hi) {
				s.hi = stamps[i].at
			}
		}
		if i >= 0 && stamps[i].at.After(floor) {
			s.lo = stamps[i].at
		}
		if at, ok := jumpedFrom(stamps[:j], back, fall); ok && at.Before(s.lo) {
			s.lo = at
		}
		out = append(out, s)
	}
	return out
}

// jumpedFrom is the last date written before the clock was moved forward by what the fall to back then took away: the nearest step of the
// dates that is about as long as the fall or longer, from a date no later than the corrected one (a date from before the jump is a true
// one, written before the correction). It says no when the fall is too short to tell its jump from the ordinary steps of the archive; the
// stretch then begins at the first date written twice, and a recovery loses no more than about the length of the fall. A server that stood
// still for longer than the clock was ahead, while it was ahead, is taken for the jump: ClockSetBack is what the owner is told then.
func jumpedFrom(stamps []lineStamp, back time.Time, fall time.Duration) (time.Time, bool) {
	least := fall - archiveGap
	if least < archiveGap {
		return time.Time{}, false
	}
	for k := len(stamps) - 1; k > 0; k-- {
		prev := stamps[k-1].at
		if stamps[k].at.Sub(prev) >= least && !prev.After(back.Add(clockSlack)) {
			return prev, true
		}
	}
	return time.Time{}, false
}

// ClockSetBack is the newest step back of the dates of the chain, among the lines after line `after`, that is longer than archiveGap: the
// clock was set back there. The owner is told beside a window or a plan, because the order of the dates cannot always show from when the
// clock had been wrong.
func ClockSetBack(lines []catalog.Line, after int64) (from, to time.Time, ok bool) {
	for i := 1; i < len(lines); i++ {
		if lines[i].N > after && lines[i-1].At().Sub(lines[i].At()) > archiveGap {
			from, to, ok = lines[i-1].At(), lines[i].At(), true
		}
	}
	return from, to, ok
}

// DatedAhead names, by line number, the bases whose recorded end is later than a line written after them: the clock ran ahead while they
// were made. Their end says nothing about their age, so no time is restored from them and no age is judged by them; the state at their end
// is still there, named by that time. The later line must not be older than the end of the base before (or than the start of the chain):
// one that is was written by a clock that ran behind, and leaves the base as it is.
func DatedAhead(lines []catalog.Line) map[int64]bool {
	out := map[int64]bool{}
	if len(lines) == 0 {
		return out
	}
	at := make([]time.Time, len(lines))
	for i, l := range lines {
		at[i] = l.At()
	}
	floor := at[0]
	for i, b := range lines {
		if b.Kind != catalog.KindBase {
			continue
		}
		end := parseT(b.EndTime)
		low, high := floor.Add(-clockSlack), end.Add(-clockSlack)
		for j := i + 1; j < len(lines) && !out[b.N]; j++ {
			if at[j].Before(high) && !at[j].Before(low) {
				out[b.N] = true
			}
		}
		if !out[b.N] && end.After(floor) {
			floor = end
		}
	}
	return out
}

// spellRefusal says why the time cannot be reached and what still can be restored: a time before the spell, the end of the WAL, and a time
// from the end of the first base taken since.
func spellRefusal(s spell, lines []catalog.Line, usable func(catalog.Line) bool) error {
	stampText := func(t time.Time) string { return t.UTC().Format(catalog.TimeLayout) }
	since := ""
	for _, b := range lines {
		if b.N > s.since && usable(b) {
			since = fmt.Sprintf("; a time from %s on restores from a base taken since", b.EndTime)
			break
		}
	}
	return fmt.Errorf("%w, so a recovery to a time between %s and %s would stop at the first change written with the wrong clock: give a time up to %s, or leave out --to to restore to the end of the WAL%s",
		ErrClockSpell, stampText(s.lo), stampText(s.hi), stampText(s.lo), since)
}
