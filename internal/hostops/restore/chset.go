package restore

import (
	"errors"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/catalog"
)

// ChooseCHSet is the newest ClickHouse set of the catalog written at or before the target (zero is the newest of all). It is here, and
// backup.ChooseCHSet is this function, because step 9 pins the line in restore.json before anything is truncated and `backup` imports `restore`.
func ChooseCHSet(lines []catalog.Line, to time.Time) (catalog.Line, error) {
	var best catalog.Line
	for _, l := range lines {
		if l.Kind != catalog.KindClickHouse {
			continue
		}
		if !to.IsZero() {
			t, err := time.Parse(catalog.TimeLayout, l.Time)
			if err != nil || t.After(to) {
				continue
			}
		}
		if l.N > best.N {
			best = l
		}
	}
	if best.N == 0 {
		return best, errors.New("the catalog has no ClickHouse set at or before the target time")
	}
	return best, nil
}

// lineByN finds a line of the catalog by its number.
func lineByN(lines []catalog.Line, n int64) (catalog.Line, bool) {
	for _, l := range lines {
		if l.N == n {
			return l, true
		}
	}
	return catalog.Line{}, false
}

// PurgeCutoff is the time before which step 9 does not trust a purge: one hour before the earlier of the base's start and, when ClickHouse is
// restored, the time of the set that came back. A purge masked between an older ClickHouse set and the base is not in the restored counts, so the
// base alone would miss it (9.6 step 9, 9.13 item 17).
func PurgeCutoff(baseStart time.Time, ch *catalog.Line) (time.Time, error) {
	t := baseStart
	if ch != nil {
		ct, err := time.Parse(catalog.TimeLayout, ch.Time)
		if err != nil {
			return time.Time{}, errors.New("the ClickHouse line has no time, so the purges cannot be judged")
		}
		if ct.Before(t) {
			t = ct
		}
	}
	return t.Add(-time.Hour), nil
}

// PurgeRowKeep is how long a finished analytics purge row stays in the database before the janitor deletes it (store.qPurgesDeleteDone: 30 days).
// Step 9 can reopen only the rows that are still there, so a ClickHouse set older than the base by about this much would bring back analytics that
// a Clear or a retention purge had hidden, with no row left to hide them again (C1R-SEC-7).
const PurgeRowKeep = 30 * 24 * time.Hour

// purgeMargin is the room left under PurgeRowKeep for the janitor's own timing.
const purgeMargin = 24 * time.Hour

// CHSetFreshEnough refuses a ClickHouse set so old that purges finished after it, and already deleted at the time the database is restored to, cannot be
// reopened. until is that time: the target of the restore, or the end of the WAL window when there is none. It is not the base's start, because the base
// is up to a WAL span older than the state it is replayed to, and a purge row that the janitor deletes 30 days after it finished lives in the database as it
// is at until (C1R-r3 R2-7). It runs at step 1 (before anything stops) and again at step 9 (a resume).
func CHSetFreshEnough(until time.Time, ch catalog.Line) error {
	ct, err := time.Parse(catalog.TimeLayout, ch.Time)
	if err != nil {
		return errors.New("the ClickHouse line has no time, so the purges cannot be judged")
	}
	if ct.Before(until.Add(-(PurgeRowKeep - purgeMargin))) {
		return errors.New("the newest ClickHouse set at or before the target is older than the finished purge rows of the restored state (30 days): restoring it could show analytics that were cleared since; restore without --clickhouse, or take it from a newer set")
	}
	return nil
}
