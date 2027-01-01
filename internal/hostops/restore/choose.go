// Package restore is the restore of everything and to a point in time (p7-admin-ops 9.6, 9.7's carrying seams): the choice of
// timeline, base and WAL (step 1), the state file that lets a stopped run go on, the safe extraction of a base, the recovery
// settings, the feeder that decrypts WAL for `restore_command` without an identity ever touching a file of the server, and the
// sequence of the steps over the Host seam.
//
// The facts of 9.7 (what a restore may not bring back), their replay, the key lines of step 8 and ClickHouse (step 9) are package
// C1's. This package calls them through Host, names where, and refuses to finish a restore that skipped them.
package restore

import (
	"errors"
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/catalog"
)

// Refusals of step 1, each carrying the window it judged by, so the operator sees what can be restored.
var (
	ErrNoBase     = errors.New("restore: no base that ended before that time on a timeline of the path")
	ErrMissingWAL = errors.New("restore: a WAL file between the base and the target is missing")
	// Step 1 does not switch the WAL of a running server (p7-admin-ops 9.13), so a target in the last minute or two can be in the database
	// and not yet in the repository; the text says what to do then (T407-backup-C5).
	ErrAfterNewest  = errors.New("restore: the target is after the newest WAL of the timeline; a running server archives the last minute or two only after that, so for such a target wait two minutes and try again")
	ErrRestoreGap   = errors.New("restore: the target lies between the stop and the promotion of an earlier restore")
	ErrNoTimeline   = errors.New("restore: the catalog names no timeline to restore")
	ErrBeforeOldest = errors.New("restore: the target is before the end of the oldest base")
)

// errShortChain marks a catalog that ends before what an open restore proved. The lines past its end are gone with their files, and an
// object that has no line stops `backup verify`, so the advice to bring one file back does not serve here.
var errShortChain = errors.New("the catalog read here ends before what this restore proved")

// Plan is what step 1 decided.
type Plan struct {
	Timeline int
	// Path lists the timelines from the base's to Timeline, with the position at which each hands over to the next ("" for the last).
	Path   []Hop
	Base   catalog.Line
	Target time.Time // zero: to the end of the WAL
	// Newest is the time of the newest catalog line, which the operator is shown (a cut end of the chain looks like an older loss).
	Newest time.Time
	// Needed lists the WAL names (plain, no suffix) that recovery will ask for in order, from the base's first segment; history files
	// of every timeline on the path come with them.
	Needed []string
	// Window is the span the timeline can be restored in.
	From, To time.Time
	// Point says that only the state at the end of the base can be restored: the WAL after the base's own is gone (retention kept a
	// Friday base with the segments of its own backup, not the ones after it) or is not archived yet. Recovery then stops where the base
	// becomes consistent (`recovery_target = 'immediate'`) and not at a time, which it could never reach (T407-backup-C1).
	Point bool
	// SetBackFrom and SetBackTo are set for a recovery to a time when the clock of the server was set back after the base was written
	// (ClockSetBack): the operator is told, because the dates cannot always show from when the clock had been wrong.
	SetBackFrom, SetBackTo time.Time
}

// Recorded is what restore.json holds of step 1 for a restore that is open: the base, the timeline, and how far the WAL was proven.
type Recorded struct {
	Line     int64
	Name     string
	Timeline int
	// WALEnd is the last segment step 1 listed; Until is the time it restores to, which stands in for WALEnd in an older restore.json.
	WALEnd, Until string
	// Moved says the data of before the restore has been moved, or may have been: `restore abort` is refused from then on.
	Moved bool
}

// Hop is one timeline of the path and the LSN where it forks to the next.
type Hop struct {
	Timeline int
	ForkLSN  string
}

// Inputs of Choose.
type Inputs struct {
	Lines []catalog.Line
	// To is the target time; zero means to the end of the WAL of the newest timeline.
	To time.Time
	// Exists says whether the object of a line is in the repository: an aged line is not a base to restore from, and a WAL line whose
	// object is gone is a hole.
	Exists func(catalog.Line) bool
	// Point is what restore.json recorded of a point restore, so that a resume does not turn into a timed recovery because the drain of
	// step 3 archived segments that were not there when the operator confirmed.
	Point bool
	// Resume holds step 1 to the base of an open restore. The choice was made and confirmed, and the data may have been moved aside since:
	// neither a base that a later line shows as dated ahead nor a step of the clock that only shows after the confirmation may change or
	// refuse it. The warning about a recovery that ends short (ShortOfTarget) still covers that case.
	Resume *Recorded
}

// Choose is step 1 of 9.6 (the part before anything stops): the timeline, the base, and the proof that every WAL file between them and
// the target is there.
func Choose(in Inputs) (Plan, error) {
	var p Plan
	restores := restoreLines(in.Lines)
	for _, l := range in.Lines {
		if l.At().After(p.Newest) {
			p.Newest = l.At()
		}
	}
	// A target in the hole between a restore's stop and its promotion falls on no timeline.
	if !in.To.IsZero() {
		for _, r := range restores {
			s, e := parseT(r.Restore.StoppedAt), parseT(r.Restore.PromotedAt)
			if in.To.After(s) && in.To.Before(e) {
				return p, fmt.Errorf("%w (%s to %s)", ErrRestoreGap, r.Restore.StoppedAt, r.Restore.PromotedAt)
			}
		}
	}
	tl, ok := chooseTimeline(in.Lines, restores, in.To)
	// A resume keeps the timeline step 1 chose: step 10 appends the restore line before the services start, and a resume that followed it
	// would ask for WAL of a timeline that may have none yet.
	if in.Resume != nil && in.Resume.Timeline > 0 {
		tl, ok = in.Resume.Timeline, true
	}
	if !ok {
		return p, ErrNoTimeline
	}
	p.Timeline = tl
	p.Target = in.To
	path, forks := pathOf(tl, restores)
	// The base: the newest that ended before the target on the timeline, or on an ancestor before its fork. One whose end is dated ahead
	// (DatedAhead) is only restored as the point of that end. To the end of the WAL the dates do not bound recovery: the base written last
	// among the others is taken, and one dated ahead only when there is no other, or when it was written after that one and the WAL from
	// that one is not whole.
	dated := DatedAhead(in.Lines)
	var best, ahead *catalog.Line
	for i := range in.Lines {
		b := in.Lines[i]
		if in.Resume != nil {
			// The object is not asked for: from step 4 on it has been extracted already.
			if b.N == in.Resume.Line && b.Name == in.Resume.Name && usableBase(b, forks, func(catalog.Line) bool { return true }) {
				best = &in.Lines[i]
			}
			continue
		}
		if !usableBase(b, forks, in.Exists) {
			continue
		}
		switch {
		case in.To.IsZero():
			if dated[b.N] {
				ahead = &in.Lines[i]
			} else {
				best = &in.Lines[i]
			}
		case parseT(b.EndTime).After(in.To):
		case dated[b.N]:
			if ahead == nil && parseT(b.EndTime).Equal(in.To) {
				ahead = &in.Lines[i]
			}
		case best == nil || parseT(b.EndTime).After(parseT(best.EndTime)):
			best = &in.Lines[i]
		}
	}
	if best == nil && in.Resume != nil {
		return p, fmt.Errorf("%w: the base that restore.json records (line %d) is not on the path of this catalog; give the same --repo and --last as before", ErrNoBase, in.Resume.Line)
	}
	if best == nil && in.To.IsZero() {
		best, ahead = ahead, nil
	}
	if best == nil && ahead == nil {
		return p, ErrNoBase
	}
	take := func(b *catalog.Line) {
		p.Base = *b
		p.Path = hopsFrom(restores, path, b.Timeline)
		p.From = parseT(b.EndTime)
	}
	w := indexWAL(in.Lines, in.Exists)
	// Only a base dated ahead ends at the time named, or a recorded point restore was chosen from one.
	if best == nil || in.Point && ahead != nil && !parseT(best.EndTime).Equal(in.To) {
		take(ahead)
		return p, p.point(w)
	}
	take(best)
	// The point restore of a base is named by the operator: --to is exactly the end of that base. It is never put in the place of another
	// time, which the refusal below answers with the points there are.
	named := !in.To.IsZero() && in.To.Equal(p.From)
	if in.Point {
		if !named {
			return p, errors.New("restore: the recorded point restore does not name the end of the base it was chosen from")
		}
		return p, p.point(w)
	}
	err := p.needed(in, w)
	if err == nil && !in.To.IsZero() {
		p.SetBackFrom, p.SetBackTo, _ = ClockSetBack(in.Lines, p.Base.N)
		if in.Resume == nil {
			for _, s := range w.spellsFrom(hopsFrom(restores, path, path[0]), p.Base, p.From) {
				if in.To.After(s.lo) && in.To.Before(s.hi) {
					err = spellRefusal(s, in.Lines, func(b catalog.Line) bool { return !dated[b.N] && usableBase(b, forks, in.Exists) })
					break
				}
			}
		}
	}
	if err == nil {
		return p, nil
	}
	// To the end of the WAL, a base written after the chosen one replays what lies past a hole between the two, although a clock that ran
	// ahead dated it. It is a normal restore to the end and never a point, so a hole after that base still refuses.
	if in.To.IsZero() && ahead != nil && ahead.N > best.N {
		take(ahead)
		if p.needed(in, w) == nil {
			return p, nil
		}
		take(best)
	}
	if named && (errors.Is(err, ErrMissingWAL) || errors.Is(err, ErrAfterNewest) || errors.Is(err, ErrClockSpell)) && p.point(w) == nil {
		return p, nil
	}
	// A base dated ahead that ends at the very time named: its point is what is left. With no time named there is no such base: a hole is
	// then refused, and never answered with the state of an older base that the operator did not ask for (T407-backup-C1).
	if ahead != nil && !in.To.IsZero() {
		take(ahead)
		if p.point(w) == nil {
			return p, nil
		}
		take(best)
	}
	if errors.Is(err, ErrMissingWAL) {
		// An open restore takes neither another time nor another --repo, so the advice to a new run is not its own.
		switch {
		case in.Resume == nil:
			err = holeRefusal(err, in)
		case in.Resume.Moved && errors.Is(err, errShortChain):
			// Put aside and not merged: a copy that keeps existing files would keep the shorter catalog file of the month.
			err = fmt.Errorf("%w; an open restore takes no other time: move what is at the path this resume reads aside, put a whole newer copy of the backups (catalog files and objects, as the off-site copy holds them) there, then run `restore full --resume` again", err)
		case in.Resume.Moved:
			err = fmt.Errorf("%w; an open restore takes no other time: bring the file back into the backups this restore reads, from the off-site copy, then run `restore full --resume` again", err)
		default:
			err = fmt.Errorf("%w; no data has moved yet: `restore abort` ends this restore, and a new one can choose another point", err)
		}
	}
	return p, err
}

// usableBase reports whether a line is a base that recovery along a path may start from: its object is there, and it is on a timeline of
// the path, ended below the position where that timeline forks to the next.
func usableBase(b catalog.Line, forks map[int]uint64, exists func(catalog.Line) bool) bool {
	if b.Kind != catalog.KindBase || !exists(b) {
		return false
	}
	lim, onPath := forks[b.Timeline]
	return onPath && (lim == 0 || lsnValue(b.EndLSN) < lim)
}

// hopsFrom is the path with its fork positions, trimmed to start at the timeline of the base.
func hopsFrom(restores []catalog.Line, path []int, baseTimeline int) []Hop {
	var hops []Hop
	for _, tl := range path {
		h := Hop{Timeline: tl}
		if f, ok := forkLSN(restores, tl, path); ok {
			h.ForkLSN = f
		}
		hops = append(hops, h)
	}
	for i, h := range hops {
		if h.Timeline == baseTimeline {
			return hops[i:]
		}
	}
	return hops
}

// holeRefusal adds to a missing WAL file what the operator can still do: the single points of this repository, which are mostly the Friday
// bases whose later WAL has aged away, and the off-site copy, which keeps every segment for five weeks (9.5).
func holeRefusal(err error, in Inputs) error {
	var points []string
	for _, s := range Spans(in.Lines, in.Exists) {
		if s.Point {
			points = append(points, "--to "+s.From.UTC().Format(catalog.TimeLayout))
		}
	}
	can := ""
	if len(points) > 0 {
		can = "; this repository can still restore the end of a base by itself, named exactly: " + strings.Join(points, ", ")
	}
	return fmt.Errorf("%w%s; an off-site copy keeps the WAL of five weeks, and `restore full --repo COPY` reads one", err, can)
}

// point lists the WAL of the base's own backup, which is all that a point restore reads, and marks the plan as one.
func (p *Plan) point(w walIndex) error {
	first, last, ok := ownWAL(p.Base)
	if !ok {
		return errors.New("restore: the base line has no start and end position")
	}
	var names []string
	t := w[p.Base.Timeline]
	for idx := first; idx <= last; idx++ {
		if t == nil || !t.there[idx] {
			return fmt.Errorf("%w (%s)", ErrMissingWAL, segName(p.Base.Timeline, idx))
		}
		names = append(names, catalog.PlainWALName(t.lines[idx].Name))
	}
	p.Needed, p.Point, p.To = names, true, p.From
	return nil
}

// needed proves the WAL is whole from the base's first segment to the target and lists it.
func (p *Plan) needed(in Inputs, w walIndex) error {
	startSeg, endSeg, ok := ownWAL(p.Base)
	if !ok {
		return errors.New("restore: the base line has no start and end position")
	}
	p.Needed = nil
	for i, h := range p.Path {
		last := i == len(p.Path)-1
		from := startSeg
		if i > 0 {
			f, _ := segOf(p.Path[i-1].ForkLSN)
			from = f
		}
		var to uint64
		have := w[h.Timeline]
		if have == nil {
			have = &timelineWAL{}
		}
		// The position past which a hole ends the list and refuses nothing.
		proven := uint64(math.MaxUint64)
		if last {
			if len(have.idx) == 0 {
				return fmt.Errorf("%w (timeline %d has no WAL)", ErrMissingWAL, h.Timeline)
			}
			newest := have.idx[len(have.idx)-1]
			if in.To.IsZero() {
				to = newest
				p.To = have.lines[newest].At()
				// A resume recovers no less than step 1 proved: a chain that ends before that is an older copy or another disk. Once the data
				// has moved it also proves no more, and the first hole past it ends the list, as it ended the first run's recovery, and the
				// run says so (holeAfter). Before that `restore abort` is open, and a hole anywhere is refused.
				if in.Resume != nil {
					end := have.provenEnd(*in.Resume, endSeg)
					if newest < end {
						return fmt.Errorf("%w (%s): %w", ErrMissingWAL, segName(h.Timeline, newest+1), errShortChain)
					}
					if in.Resume.Moved {
						proven = end
					}
				}
			} else {
				// The segment that holds the target is the first one archived at or after it (a segment is archived within the minute it
				// closes, archive_timeout, 9.2).
				found := false
				for _, idx := range have.idx {
					if idx >= from && !have.lines[idx].At().Before(in.To) {
						to, found = idx, true
						break
					}
				}
				// The segment that ends the base's backup was switched when the backup stopped, so it holds nothing later than that: a
				// timed recovery needs at least the next one, or PostgreSQL ends before it reaches the target and fails the restore.
				if found && i == 0 && to <= endSeg {
					to = endSeg + 1
					found = to <= newest
				}
				if !found {
					p.To = have.lines[newest].At()
					return fmt.Errorf("%w (newest %s)", ErrAfterNewest, have.lines[newest].Time)
				}
				p.To = in.To
			}
		} else {
			f, ok := segOf(h.ForkLSN)
			if !ok {
				return errors.New("restore: a timeline's fork position is unknown")
			}
			to = f
		}
		if to < from {
			to = from
		}
		for idx := from; idx <= to; idx++ {
			if !have.there[idx] {
				// The segment of the fork itself is written by the child timeline as a .partial or a full copy; a hole elsewhere is fatal.
				if !last && idx == to {
					continue
				}
				if idx > proven {
					p.To = have.lines[idx-1].At()
					break
				}
				return fmt.Errorf("%w (%s)", ErrMissingWAL, segName(h.Timeline, idx))
			}
			p.Needed = append(p.Needed, catalog.PlainWALName(have.lines[idx].Name))
		}
	}
	return nil
}

// restoreLines are the distinct restore lines by origin, oldest first.
func restoreLines(lines []catalog.Line) []catalog.Line {
	seen := map[int64]bool{}
	var out []catalog.Line
	for _, l := range lines {
		if l.Kind != catalog.KindRestore {
			continue
		}
		o := l.Restore.Origin(l.N)
		if seen[o] {
			continue
		}
		seen[o] = true
		out = append(out, l)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Restore.Origin(out[i].N) < out[j].Restore.Origin(out[j].N) })
	return out
}

// chooseTimeline: without a target that of the newest restore line, with one that of the newest restore whose promotion is not
// after it, and the first timeline where there is none. A timeline that no restore line names is what a killed run left.
func chooseTimeline(lines, restores []catalog.Line, to time.Time) (int, bool) {
	pick := 0
	for _, r := range restores {
		if to.IsZero() || !parseT(r.Restore.PromotedAt).After(to) {
			pick = r.Restore.Timeline
		}
	}
	if pick != 0 {
		return pick, true
	}
	first := 0
	for _, l := range lines {
		if l.Kind == catalog.KindBase || l.Kind == catalog.KindWAL {
			if first == 0 || l.Timeline < first {
				first = l.Timeline
			}
		}
	}
	return first, first != 0
}

// pathOf lists the timelines from the oldest ancestor to tl, and for each timeline on it the LSN below which its bases may be used
// (the fork to the next one; 0 for the last).
func pathOf(tl int, restores []catalog.Line) ([]int, map[int]uint64) {
	parent := map[int]catalog.RestoreInfo{}
	for _, r := range restores {
		parent[r.Restore.Timeline] = *r.Restore
	}
	chain := []int{tl}
	for cur := tl; ; {
		r, ok := parent[cur]
		if !ok || r.Parent < 1 {
			break
		}
		chain = append([]int{r.Parent}, chain...)
		cur = r.Parent
		if len(chain) > 64 {
			break
		}
	}
	lim := map[int]uint64{}
	for i, t := range chain {
		if i == len(chain)-1 {
			lim[t] = 0
			continue
		}
		lim[t] = lsnValue(parent[chain[i+1]].ForkLSN)
	}
	return chain, lim
}

func forkLSN(restores []catalog.Line, tl int, path []int) (string, bool) {
	for i, t := range path {
		if t != tl || i == len(path)-1 {
			continue
		}
		for _, r := range restores {
			if r.Restore.Timeline == path[i+1] {
				return r.Restore.ForkLSN, true
			}
		}
	}
	return "", false
}

func parseT(s string) time.Time {
	t, _ := time.Parse(catalog.TimeLayout, s)
	return t
}

// lsnValue turns `X/Y` into one number; an unreadable one is 0, which a caller treats as "no limit" only for the last timeline.
func lsnValue(s string) uint64 {
	hi, lo, ok := strings.Cut(s, "/")
	if !ok {
		return 0
	}
	h, err1 := strconv.ParseUint(hi, 16, 32)
	l, err2 := strconv.ParseUint(lo, 16, 32)
	if err1 != nil || err2 != nil {
		return 0
	}
	return h<<32 | l
}

// segOf is the linear index of the 16 MiB segment that holds an LSN.
func segOf(lsn string) (uint64, bool) {
	v := lsnValue(lsn)
	if v == 0 && lsn != "0/0" {
		return 0, false
	}
	return v >> 24, true
}

// segIndex is the linear index of the 16-hex-digit position of a segment name (log id, segment within the log: 256 per log id).
func segIndex(s string) uint64 {
	hi, _ := strconv.ParseUint(s[:8], 16, 32)
	lo, _ := strconv.ParseUint(s[8:], 16, 32)
	return hi<<8 | lo
}

func segName(tl int, idx uint64) string {
	return fmt.Sprintf("%08X%08X%08X", tl, idx>>8, idx&0xFF)
}
