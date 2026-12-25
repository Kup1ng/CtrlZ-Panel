package backup

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/catalog"

	_ "time/tzdata" // the Tehran week of the Friday bases is computed without a host zone database
)

// The retention of 9.5 (D31).
const (
	KeepWindow      = 14 * 24 * time.Hour // bases and all WAL
	KeepFriday      = 35 * 24 * time.Hour // Friday bases, five weeks
	KeepClickHouse  = 7                   // the newest seven
	KeepSecretsAge  = 35 * 24 * time.Hour // and longer while a kept base may need one; always one
	pullAckKeepNote = ""                  // (the server never waits for the off-site machine to delete: 9.5 keeps Repository disk alert only)
)

// Retained is the result of the rule: the object lines to delete.
type Retained struct {
	Delete []catalog.Line
}

// Plan applies the rule of 9.5 to the object lines of a catalog and says which objects go. It decides from the catalog and the
// clock alone, so it can be tested without a disk, and it never deletes the newest base or the objects the 14-day window needs.
//
//   - Bases and all WAL: 14 days. Any second of the window can be restored, so the window's start also needs the newest base that
//     ended before it, and the WAL from that base on.
//   - Friday bases (in Tehran), each with the WAL of its own backup, 5 weeks.
//   - A `.history` file stays while a base or segment of its timeline or a later one does.
//   - ClickHouse: the newest 7.
//   - Secrets: 35 days, by age and never by count, because a restore looks in them for the key line that the rows of an older base
//     name, and one rotation of every key domain writes about fifteen sets in an hour. A set also stays while a kept base may need
//     it: every set since the start of the oldest kept base, and the newest one before it. The newest set always stays.
func Plan(lines []catalog.Line, now time.Time) Retained {
	var bases, walls, chs, secs []catalog.Line
	for _, l := range lines {
		switch l.Kind {
		case catalog.KindBase:
			bases = append(bases, l)
		case catalog.KindWAL:
			walls = append(walls, l)
		case catalog.KindClickHouse:
			chs = append(chs, l)
		case catalog.KindSecrets:
			secs = append(secs, l)
		}
	}
	keep := map[string]bool{} // object path
	mark := func(l catalog.Line) { keep[catalog.ObjectPath(l)] = true }

	sort.Slice(bases, func(i, j int) bool { return endOf(bases[i]).Before(endOf(bases[j])) })
	cutoff := now.Add(-KeepWindow)
	var anchor *catalog.Line
	for i := range bases {
		b := bases[i]
		if !endOf(b).Before(cutoff) {
			mark(b)
		} else {
			anchor = &bases[i] // the newest base that ended before the window starts
		}
	}
	// With no base older than the window, the oldest base is where the window really begins.
	if anchor == nil && len(bases) > 0 {
		anchor = &bases[0]
	}
	var from time.Time
	if anchor != nil {
		mark(*anchor)
		from = startOf(*anchor)
	}
	if anchor != nil {
		for _, w := range walls {
			if !w.At().Before(from) {
				mark(w)
			}
		}
	}
	// Friday bases: the newest base of each Friday of the last five weeks.
	tehran, err := time.LoadLocation("Asia/Tehran")
	if err == nil {
		perDay := map[string]catalog.Line{}
		for _, b := range bases {
			if now.Sub(endOf(b)) > KeepFriday {
				continue
			}
			t := endOf(b).In(tehran)
			if t.Weekday() != time.Friday {
				continue
			}
			perDay[t.Format("2006-01-02")] = b // bases are in time order: the last one of the day wins
		}
		for _, b := range perDay {
			mark(b)
			lo, ok1 := SegmentName(b.Timeline, b.StartLSN)
			hi, ok2 := SegmentName(b.Timeline, b.EndLSN)
			if !ok1 || !ok2 {
				continue
			}
			for _, w := range walls {
				if w.Timeline != b.Timeline {
					continue
				}
				if seg, ok := catalog.SegmentOf(w.Name); ok && seg >= lo[8:] && seg <= hi[8:] {
					mark(w)
				}
			}
		}
	}
	// ClickHouse and secrets, by time.
	sort.Slice(chs, func(i, j int) bool { return chs[i].At().After(chs[j].At()) })
	for i, l := range chs {
		if i < KeepClickHouse {
			mark(l)
		}
	}
	sort.Slice(secs, func(i, j int) bool { return secs[i].At().After(secs[j].At()) })
	var oldest time.Time // the start of the oldest kept base
	for _, b := range bases {
		if s := startOf(b); keep[catalog.ObjectPath(b)] && (oldest.IsZero() || s.Before(oldest)) {
			oldest = s
		}
	}
	before := false // the newest set from before that base is marked
	for i, l := range secs {
		since := !oldest.IsZero() && !l.At().Before(oldest)
		first := !oldest.IsZero() && !since && !before
		before = before || first
		if i == 0 || since || first || now.Sub(l.At()) <= KeepSecretsAge {
			mark(l)
		}
	}
	// History files: kept while a kept base or segment is on that timeline or a later one.
	maxKept := 0
	for _, l := range append(append([]catalog.Line(nil), bases...), walls...) {
		if keep[catalog.ObjectPath(l)] && l.Timeline > maxKept && !catalog.IsHistory(l.Name) {
			maxKept = l.Timeline
		}
	}
	var out Retained
	for _, l := range lines {
		if !l.Kind.HasObject() {
			continue
		}
		p := catalog.ObjectPath(l)
		if keep[p] {
			continue
		}
		if l.Kind == catalog.KindWAL && catalog.IsHistory(l.Name) {
			if tl, ok := catalog.WALTimeline(l.Name); ok && tl <= maxKept {
				continue
			}
		}
		out.Delete = append(out.Delete, l)
	}
	return out
}

func endOf(b catalog.Line) time.Time {
	if t, err := time.Parse(catalog.TimeLayout, b.EndTime); err == nil {
		return t
	}
	return b.At()
}

func startOf(b catalog.Line) time.Time {
	if t, err := time.Parse(catalog.TimeLayout, b.StartTime); err == nil {
		return t
	}
	return b.At()
}

// RetentionReport is what a retention run removed.
type RetentionReport struct {
	Objects int
	Files   int
}

// Retention deletes what Plan says, under the catalog lock (every deletion of a file or an object is a writer's act, 9.1), then the
// monthly catalog files whose every object has gone (9.4). It deletes nothing when the catalog does not read.
func (e *Env) Retention(ctx context.Context) (RetentionReport, error) {
	var rep RetentionReport
	w, err := e.writer()
	if err != nil {
		return rep, err
	}
	err = w.Update(ctx, func(tx *catalog.Tx) error {
		lines, err := tx.Lines()
		if err != nil {
			return err
		}
		plan := Plan(lines, e.Now().UTC())
		for _, l := range plan.Delete {
			if err := tx.Root().Remove(catalog.ObjectPath(l)); err == nil {
				rep.Objects++
			} else if !errors.Is(err, os.ErrNotExist) {
				return err
			}
		}
		names, err := catalog.ListFiles(e.Paths.Repo)
		if err != nil {
			return err
		}
		// A catalog file goes when no kept object is older than its last line (9.4), which is a leading run of files: the first file
		// that still holds an object ends it, and no file after that one goes, whatever it holds. A file in the middle that went
		// would leave a jump in the line numbers that Verify, the pull and a restore all refuse (P7A5-r1-4). The newest file stays.
		for _, n := range names[:max(len(names)-1, 0)] {
			if held, err := e.holdsObject(n); err != nil {
				return err
			} else if held {
				break
			}
			if err := tx.Remove(n); err != nil {
				return err
			}
			rep.Files++
		}
		return nil
	})
	return rep, err
}

// holdsObject reports whether any line of a monthly file names an object that is still in the repository.
func (e *Env) holdsObject(file string) (bool, error) {
	b, err := readSmall(filepath.Join(e.Paths.Repo, file), 256<<20)
	if err != nil {
		return false, err
	}
	for _, text := range strings.Split(string(b), "\n") {
		if text == "" {
			continue
		}
		l, err := catalog.ParseLine([]byte(text))
		if err != nil {
			return true, nil // a file that does not read is not removed on a guess
		}
		if !l.Kind.HasObject() {
			continue
		}
		if _, err := os.Lstat(filepath.Join(e.Paths.Repo, filepath.FromSlash(catalog.ObjectPath(l)))); err == nil {
			return true, nil
		}
	}
	return false, nil
}
