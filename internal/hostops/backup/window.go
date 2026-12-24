package backup

import (
	"sort"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/catalog"
)

// Window is the span of one timeline in which any second can be restored: from the end of a base that has an object to the newest
// WAL line after it with no gap in between (9.4, `ctrlz backup status`).
type Window struct {
	Timeline int
	From, To time.Time
}

// Windows computes the windows of a catalog. exists says whether an object is still in the repository: a line whose object has
// aged is not a base to restore from. A gap line closes every window, and a base opens its timeline's window again; a WAL line
// extends only an open one.
func Windows(lines []catalog.Line, exists func(catalog.Line) bool) []Window {
	type state struct {
		from, to time.Time
		open     bool
		have     bool
	}
	st := map[int]*state{}
	for _, l := range lines {
		switch l.Kind {
		case catalog.KindGap:
			for _, s := range st {
				s.open = false
			}
		case catalog.KindBase:
			if !exists(l) {
				continue
			}
			s := st[l.Timeline]
			if s == nil {
				s = &state{}
				st[l.Timeline] = s
			}
			end := endOf(l)
			if !s.open {
				// A base after a gap starts a new span; the span before it is closed and no longer a window.
				s.from, s.to, s.open, s.have = end, end, true, true
			} else if end.Before(s.from) {
				s.from = end
			}
		case catalog.KindWAL:
			if s := st[l.Timeline]; s != nil && s.open && !catalog.IsHistory(l.Name) && l.At().After(s.to) {
				s.to = l.At()
			}
		}
	}
	var out []Window
	for tl, s := range st {
		if s.have {
			out = append(out, Window{Timeline: tl, From: s.from, To: s.to})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Timeline < out[j].Timeline })
	return out
}

// LastGapWithoutBase reports the newest gap line that no base follows: the alert backup_gap (9.5).
func LastGapWithoutBase(lines []catalog.Line) (catalog.Line, bool) {
	for i := len(lines) - 1; i >= 0; i-- {
		switch lines[i].Kind {
		case catalog.KindBase:
			return catalog.Line{}, false
		case catalog.KindGap:
			return lines[i], true
		}
	}
	return catalog.Line{}, false
}
