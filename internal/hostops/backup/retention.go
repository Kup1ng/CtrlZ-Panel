package backup

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/catalog"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/restore"

	_ "time/tzdata" // the Tehran week of the Friday bases is computed without a host zone database
)

// The retention of 9.5 (D31).
const (
	KeepWindow      = 14 * 24 * time.Hour // bases and all WAL
	KeepFriday      = 35 * 24 * time.Hour // Friday bases, five weeks
	KeepClickHouse  = 7                   // the newest seven
	KeepSecretsAge  = 35 * 24 * time.Hour // and longer while a kept base may need one; always one
	KeepNewestBases = 2                   // whatever the clock says, a base goes only when this many newer ones are there
)

// Everything retention deletes is judged by the clock, so the catalog bounds it (retentionClock).
const (
	holdFuture = 5 * time.Minute // the line written last is later than now: the clock stepped back
	holdStale  = 48 * time.Hour  // ages are judged no later than this after the newest base: the clock is ahead, or no base has been made
)

// Retained is the result of the rule: the object lines to delete.
type Retained struct {
	Delete []catalog.Line
}

// Plan applies the rule of 9.5 to the object lines of a catalog and says which objects go. It decides from the catalog, the clock
// and which base objects are there, so it can be tested without a disk, and it never deletes the newest base or the objects the
// 14-day window needs.
//
// exists is nil for a caller that cannot see the server's objects, which is the off-site pull: every base is then taken as there, and
// the floor of the two newest is not applied, so that the pull requires nothing that a server of an earlier release may have deleted.
// A base dated ahead is not required there once its recorded end has aged, since a server of this release removes it.
//
//   - Bases and all WAL: 14 days. Any second of the window can be restored, so the window's start also needs the newest base that
//     ended before it, and the WAL from that base on.
//   - Never fewer than the two newest bases, with the WAL from the older of them: a clock that jumped weeks ahead would otherwise
//     leave only what it wrote itself (T407-backup-S4). The off-site machine keeps the same rule (pull/age.go).
//   - A base dated ahead (restore.DatedAhead) is neither the start of the window nor one of the two. A segment written after one of
//     them, at or past its start position, stays whatever its date says, since a clock that ran behind dates WAL out of its order.
//   - Friday bases (in Tehran), each with the WAL of its own backup, 5 weeks.
//   - A `.history` file stays while a base or segment of its timeline or a later one does.
//   - ClickHouse: the newest 7.
//   - Secrets: 35 days, by age and never by count, because a restore looks in them for the key line that the rows of an older base
//     name, and one rotation of every key domain writes about fifteen sets in an hour. A set also stays while a kept base may need
//     it: every set since the start of the oldest kept base, and the newest one before it. The newest set always stays.
func Plan(lines []catalog.Line, now time.Time, exists func(catalog.Line) bool) Retained {
	// The rules that a wrong clock calls for keep more than the plain ones, so the pull, which must require nothing that a server of an
	// earlier release deleted, takes none of them.
	floor := exists != nil
	var ahead, notPulled map[int64]bool
	if floor {
		ahead = restore.DatedAhead(lines)
	} else {
		// The pull chooses as a server of an earlier release does and then leaves out the anchor this release would not keep: choosing an
		// older one in its place would require a base that an earlier server may have removed.
		notPulled = restore.DatedAhead(lines)
		exists = func(catalog.Line) bool { return true }
	}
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
	var anchor, oldestThere, anyThere *catalog.Line
	for i := range bases {
		b := bases[i]
		if !endOf(b).Before(cutoff) {
			mark(b)
		} else if exists(b) && !ahead[b.N] {
			anchor = &bases[i] // the newest base that ended before the window starts
		}
		if !exists(b) {
			continue
		}
		if anyThere == nil {
			anyThere = &bases[i]
		}
		if oldestThere == nil && !ahead[b.N] {
			oldestThere = &bases[i]
		}
	}
	// With no base older than the window, the oldest base is where the window really begins.
	if anchor == nil {
		anchor = oldestThere
	}
	if anchor == nil {
		anchor = anyThere
	}
	var from time.Time
	var froms []catalog.Line // the bases whose WAL stays by its position too
	if anchor != nil {
		if !notPulled[anchor.N] {
			mark(*anchor)
		}
		from = startOf(*anchor)
		froms = append(froms, *anchor)
	}
	// The two newest bases that are there stay whatever their age, and the WAL from the older of them.
	for i, newer := len(bases)-1, 0; floor && i >= 0 && newer < KeepNewestBases; i-- {
		b := bases[i]
		if !exists(b) || ahead[b.N] || endOf(b).After(now.Add(holdFuture)) {
			continue
		}
		mark(b)
		newer++
		froms = append(froms, b)
		if s := startOf(b); s.Before(from) {
			from = s
		}
	}
	if anchor != nil {
		for _, w := range walls {
			if !w.At().Before(from) || floor && fromStartOf(w, froms) {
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

// fromStartOf says that a WAL line is a segment written after one of the bases, at or past its start position on its timeline.
func fromStartOf(w catalog.Line, bases []catalog.Line) bool {
	seg, ok := catalog.SegmentOf(w.Name)
	if !ok {
		return false
	}
	for _, b := range bases {
		if lo, ok := SegmentName(b.Timeline, b.StartLSN); ok && w.Timeline == b.Timeline && w.N > b.N && seg >= lo[8:] {
			return true
		}
	}
	return false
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

// RetentionReport is what a retention run removed, and why it held back.
type RetentionReport struct {
	Objects int
	Files   int
	// Held is why retention deleted nothing, or judged ages by an earlier time than the clock's, "" when it did neither. It names times
	// and nothing else.
	Held string
}

// retentionClock is the time retention judges ages by and, when that is not now, why (T407-backup-S4). The zero time deletes nothing.
//
// Only the line written last says that the clock stepped back. A line dated ahead by a clock that was wrong for a while stays in the
// signed chain until it is aged, so judging by the newest date would switch retention off until that date had passed; the run a minute
// after the clock is set right ends this hold instead. And when no base is recent, ages are judged as of holdStale after the newest one:
// a clock that is ahead then removes no more than a right one would have, while what has aged by then still goes, so a disk that base
// backups filled can be freed by the next base. Bases dated ahead or in the future say nothing about how recent the last one is. A disk
// that stays too full for that base ages on (ageForRoom).
func retentionClock(lines []catalog.Line, now time.Time, exists func(catalog.Line) bool) (time.Time, string) {
	stamp := func(t time.Time) string { return t.UTC().Format(catalog.TimeLayout) }
	if n := len(lines); n > 0 && lines[n-1].At().After(now.Add(holdFuture)) {
		return time.Time{}, fmt.Sprintf("nothing is deleted, the last catalog line is of %s and the clock of this server says %s: check the clock", stamp(lines[n-1].At()), stamp(now))
	}
	ahead := restore.DatedAhead(lines)
	var base time.Time
	for _, l := range lines {
		if l.Kind == catalog.KindBase && !ahead[l.N] && !endOf(l).After(now.Add(holdFuture)) && endOf(l).After(base) && exists(l) {
			base = endOf(l)
		}
	}
	if !base.IsZero() && now.Sub(base) > holdStale {
		asOf := base.Add(holdStale)
		return asOf, fmt.Sprintf("ages are judged as of %s, two days after the newest base of %s, while the clock of this server says %s: check the clock, and that base backups still run", stamp(asOf), stamp(base), stamp(now))
	}
	return now, ""
}

// ageForRoom moves the time that ages are judged by on past asOf, a day at a time, while the repository's disk cannot take the next base:
// the frozen time of retentionClock lets two days of data age after the last base, and where that is not enough for the next one no night
// would ever free more, so the disk would stay full and no base would ever end the hold. It stops at the first day that makes the room,
// and stays at asOf when no day up to now would: removing backups for a base that still could not be written only loses them. The two
// newest bases stay whatever it says (Plan), and the line written last already agrees with the clock.
func (e *Env) ageForRoom(lines []catalog.Line, asOf, now time.Time, exists func(catalog.Line) bool) time.Time {
	free, _, ok, err := e.free(e.Paths.Repo)
	if err != nil || !ok {
		return asOf
	}
	need := e.newestObjectSize("base") + MinFreeBytes
	// Past KeepFriday nothing more ages by a later day.
	for at := asOf; at.Before(now.Add(24*time.Hour)) && at.Sub(asOf) <= KeepFriday+24*time.Hour; at = at.Add(24 * time.Hour) {
		if at.After(now) {
			at = now
		}
		room := free
		for _, l := range Plan(lines, at, exists).Delete {
			if exists(l) {
				room += uint64(max(l.Size, 0))
			}
		}
		if room >= need {
			return at
		}
	}
	return asOf
}

// Retention deletes what Plan says, under the catalog lock (every deletion of a file or an object is a writer's act, 9.1), then the
// monthly catalog files whose every object has gone (9.4). It deletes nothing when the catalog does not read. While the clock cannot be
// trusted it holds back (retentionClock), which it keeps for the status row so that the owner is told (the alert backup_verify_failed).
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
		exists := func(l catalog.Line) bool {
			_, err := os.Lstat(filepath.Join(e.Paths.Repo, filepath.FromSlash(catalog.ObjectPath(l))))
			return err == nil
		}
		now := e.Now().UTC()
		var asOf time.Time
		if asOf, rep.Held = retentionClock(lines, now, exists); asOf.IsZero() {
			return nil
		}
		if asOf.Before(now) {
			if later := e.ageForRoom(lines, asOf, now, exists); later.After(asOf) {
				asOf = later
				rep.Held += "; the disk of the repository has no room for a base, so ages are judged as of " + later.UTC().Format(catalog.TimeLayout) + " to make it"
			}
		}
		plan := Plan(lines, asOf, exists)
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
	if err != nil {
		return rep, err
	}
	return rep, e.UpdateChecks(ctx, func(c *Checks) { c.RetentionHeld = rep.Held != "" })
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
