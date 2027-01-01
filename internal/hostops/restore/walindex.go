package restore

import (
	"fmt"
	"sort"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/catalog"
)

// The WAL of a repository as recovery reads it: by timeline and by segment position. Step 1 (Choose) and the windows the owner is told
// (Spans) both walk this index and nothing else, so what the status line calls restorable is what step 1 accepts (T407-backup-C4).

// timelineWAL is the segments of one timeline.
type timelineWAL struct {
	// idx lists every segment position a line names, in order, whether or not its object is still there: the newest one is where the WAL
	// of the timeline ends, and a lost object must read as a hole and never as an earlier end.
	idx   []uint64
	lines map[uint64]catalog.Line
	there map[uint64]bool // the line's object is in the repository
	// first is the stamp of the first line of a position: when its WAL was archived, which a later line of the same position would hide.
	first map[uint64]lineStamp
}

type walIndex map[int]*timelineWAL

// indexWAL builds the index. exists is asked once for each segment line.
func indexWAL(lines []catalog.Line, exists func(catalog.Line) bool) walIndex {
	w := walIndex{}
	for _, l := range lines {
		if l.Kind != catalog.KindWAL || catalog.IsHistory(l.Name) || !catalog.IsSegment(l.Name) {
			continue
		}
		s, _ := catalog.SegmentOf(l.Name)
		at := segIndex(s)
		t := w[l.Timeline]
		if t == nil {
			t = &timelineWAL{lines: map[uint64]catalog.Line{}, there: map[uint64]bool{}, first: map[uint64]lineStamp{}}
			w[l.Timeline] = t
		}
		there := exists(l)
		if _, have := t.lines[at]; !have {
			t.idx = append(t.idx, at)
			t.first[at] = lineStamp{at: l.At(), n: l.N}
		} else if t.there[at] && !there {
			continue // a second line of one position: the one that has its object is kept
		}
		t.lines[at], t.there[at] = l, there
	}
	for _, t := range w {
		sort.Slice(t.idx, func(i, j int) bool { return t.idx[i] < t.idx[j] })
	}
	return w
}

// provenEnd is the last position of the timeline that step 1 of an open restore listed, and never less than floor. A restore.json that
// does not name it names the time of that end, and what the drain added since is dated after it.
func (t *timelineWAL) provenEnd(r Recorded, floor uint64) uint64 {
	if s, ok := catalog.SegmentOf(r.WALEnd + ".zst.age"); ok {
		return max(segIndex(s), floor)
	}
	until := parseT(r.Until)
	for _, idx := range t.idx {
		if !t.first[idx].at.After(until) {
			floor = max(floor, idx)
		}
	}
	return floor
}

// ownWAL is the positions of the first and of the last segment that hold the WAL of a base's own backup, from its start to the position
// where it became consistent. The last one is the segment of the byte before the end position: pg_backup_stop switches the WAL right
// after it, so nothing later than the end of the backup is in that segment.
func ownWAL(b catalog.Line) (first, last uint64, ok bool) {
	first, ok = segOf(b.StartLSN)
	end := lsnValue(b.EndLSN)
	if !ok || end == 0 {
		return 0, 0, false
	}
	return first, max((end-1)>>24, first), true
}

// historyThere says whether the history file of a timeline is in the repository: recovery asks for it before it follows the timeline.
func historyThere(lines []catalog.Line, exists func(catalog.Line) bool, timeline int) bool {
	name := fmt.Sprintf("%08X.history", timeline)
	for _, l := range lines {
		if l.Kind == catalog.KindWAL && catalog.PlainWALName(l.Name) == name && exists(l) {
			return true
		}
	}
	return false
}

// holeAfter is the first segment past what step 1 listed that no line names although a later one of the plan's timeline has a line, and how
// many of those later ones there are; "" when there is no such hole. Lines that lack their object are not holes here: the feeder stops on those.
func holeAfter(lines []catalog.Line, p Plan) (missing string, later int) {
	t := indexWAL(lines, func(catalog.Line) bool { return true })[p.Timeline]
	if t == nil || len(p.Needed) == 0 {
		return "", 0
	}
	last, ok := catalog.SegmentOf(p.Needed[len(p.Needed)-1] + ".zst.age")
	if !ok {
		return "", 0
	}
	at := segIndex(last)
	i := sort.Search(len(t.idx), func(i int) bool { return t.idx[i] > at })
	for ; i < len(t.idx); i++ {
		if t.idx[i] != at+1 {
			return segName(p.Timeline, at+1), len(t.idx) - i
		}
		at = t.idx[i]
	}
	return "", 0
}
