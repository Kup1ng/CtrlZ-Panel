package backup

import (
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/catalog"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/restore"
)

// Window is a span of one timeline that a restore can be given, or a single point of it (restore.Span).
type Window = restore.Span

// Windows computes what `ctrlz backup status`, the Backup page, the alerts and the rehearsal call restorable: exactly what step 1 of a
// restore accepts, so a window is never longer than the WAL that is really there, and a Friday base whose later WAL retention removed is
// a point (T407-backup-C4). exists says whether an object is still in the repository.
func Windows(lines []catalog.Line, exists func(catalog.Line) bool) []Window {
	return restore.Spans(lines, exists)
}

// NewestWindow is the window that ends last among those that start at or before now, the one a restore to "now" uses, or false when
// nothing can be restored. A window that starts after now is the end of a base that a clock running ahead dated; it is taken only when
// there is no other, so it cannot hide the real window or the silence of WAL that stopped.
func NewestWindow(ws []Window, now time.Time) (Window, bool) {
	var best Window
	found, bestAhead := false, false
	for _, w := range ws {
		ahead := w.From.After(now)
		if !found || bestAhead && !ahead || bestAhead == ahead && w.To.After(best.To) {
			best, found, bestAhead = w, true, ahead
		}
	}
	return best, found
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
