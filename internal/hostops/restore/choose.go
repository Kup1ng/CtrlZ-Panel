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
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/catalog"
)

// Refusals of step 1, each carrying the window it judged by, so the operator sees what can be restored.
var (
	ErrNoBase       = errors.New("restore: no base that ended before that time on a timeline of the path")
	ErrMissingWAL   = errors.New("restore: a WAL file between the base and the target is missing")
	ErrAfterNewest  = errors.New("restore: the target is after the newest WAL of the timeline")
	ErrRestoreGap   = errors.New("restore: the target lies between the stop and the promotion of an earlier restore")
	ErrNoTimeline   = errors.New("restore: the catalog names no timeline to restore")
	ErrBeforeOldest = errors.New("restore: the target is before the end of the oldest base")
)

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
	// Exists says whether the object of a line is in the repository (an aged line is not a base to restore from).
	Exists func(catalog.Line) bool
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
	if !ok {
		return p, ErrNoTimeline
	}
	p.Timeline = tl
	p.Target = in.To
	path, forks := pathOf(tl, restores)
	// The base: the newest that ended before the target on the timeline, or on an ancestor before its fork.
	var best *catalog.Line
	for i := range in.Lines {
		b := in.Lines[i]
		if b.Kind != catalog.KindBase || !in.Exists(b) {
			continue
		}
		lim, onPath := forks[b.Timeline]
		if !onPath {
			continue
		}
		if lim != 0 && lsnValue(b.EndLSN) >= lim {
			continue
		}
		if !in.To.IsZero() && parseT(b.EndTime).After(in.To) {
			continue
		}
		if best == nil || parseT(b.EndTime).After(parseT(best.EndTime)) {
			best = &in.Lines[i]
		}
	}
	if best == nil {
		return p, ErrNoBase
	}
	p.Base = *best
	for _, tlp := range path {
		h := Hop{Timeline: tlp}
		if f, ok := forkLSN(restores, tlp, path); ok {
			h.ForkLSN = f
		}
		p.Path = append(p.Path, h)
	}
	// Trim the path to start at the base's timeline.
	for i, h := range p.Path {
		if h.Timeline == p.Base.Timeline {
			p.Path = p.Path[i:]
			break
		}
	}
	if err := p.needed(in); err != nil {
		return p, err
	}
	p.From = parseT(p.Base.EndTime)
	return p, nil
}

// needed proves the WAL is whole from the base's first segment to the target and lists it.
func (p *Plan) needed(in Inputs) error {
	segs := map[int][]segLine{}
	for _, l := range in.Lines {
		if l.Kind != catalog.KindWAL {
			continue
		}
		if catalog.IsHistory(l.Name) {
			continue
		}
		if !catalog.IsSegment(l.Name) {
			continue
		}
		s, _ := catalog.SegmentOf(l.Name)
		segs[l.Timeline] = append(segs[l.Timeline], segLine{idx: segIndex(s), line: l})
	}
	for tl := range segs {
		sort.Slice(segs[tl], func(i, j int) bool { return segs[tl][i].idx < segs[tl][j].idx })
	}
	startSeg, ok := segOf(p.Base.StartLSN)
	if !ok {
		return errors.New("restore: the base line has no start position")
	}
	for i, h := range p.Path {
		last := i == len(p.Path)-1
		from := startSeg
		if i > 0 {
			f, _ := segOf(p.Path[i-1].ForkLSN)
			from = f
		}
		var to uint64
		have := segs[h.Timeline]
		if last {
			if len(have) == 0 {
				return fmt.Errorf("%w (timeline %d has no WAL)", ErrMissingWAL, h.Timeline)
			}
			newest := have[len(have)-1]
			if in.To.IsZero() {
				to = newest.idx
			} else {
				// The segment that holds the target is the first one archived at or after it (a segment is archived within the minute it
				// closes, archive_timeout, 9.2).
				found := false
				for _, sl := range have {
					if !sl.line.At().Before(in.To) {
						to, found = sl.idx, true
						break
					}
				}
				if !found {
					p.To = newest.line.At()
					return fmt.Errorf("%w (newest %s)", ErrAfterNewest, newest.line.Time)
				}
			}
			p.To = in.To
			if p.To.IsZero() {
				p.To = newest.line.At()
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
		have2 := map[uint64]catalog.Line{}
		for _, sl := range have {
			have2[sl.idx] = sl.line
		}
		for idx := from; idx <= to; idx++ {
			l, ok := have2[idx]
			if !ok {
				// The segment of the fork itself is written by the child timeline as a .partial or a full copy; a hole elsewhere is fatal.
				if !last && idx == to {
					continue
				}
				return fmt.Errorf("%w (%s)", ErrMissingWAL, segName(h.Timeline, idx))
			}
			p.Needed = append(p.Needed, catalog.PlainWALName(l.Name))
		}
	}
	return nil
}

type segLine struct {
	idx  uint64
	line catalog.Line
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
