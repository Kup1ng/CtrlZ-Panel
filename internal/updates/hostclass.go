package updates

import (
	"context"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// hostClasses folds what the host tool recorded into the rows of the classes `panel` and `os` (p7-admin-ops 10.9 item 8, T-360). Neither
// class has a bundle the panel imports as a way of installing: a panel release and an os set are installed by `ctrlz upgrade` and `ctrlz os
// upgrade`, so the only record of what runs is the newest good run of each in ops_runs. Per class:
//
//   - panel: the run's manifest version becomes update_status.active_version, which is what the mirror hint of the class is compared with
//     (haveOf), so `update_available` follows the release in use. No bundle row of that kind ever exists, so nothing else holds it.
//   - os: active_version is not written. For os that column is the set the nodes are offered (the importer and `:activate` write it), and the
//     host's own os set is a different fact that merely has the same number space; two writers of one column made it flip. The mirror hint of
//     the class is compared with the host's run directly (hostVersionOf), next to the staged bundles.
//   - both: the end of the run is a success of the class, so a host that is offline (no online source ever succeeds) still has an age, and
//     update_stale follows its last upgrade (panel 180 days, os 45); and an available release that the host has now installed is cleared in the
//     same pass, so the info alert closes with the upgrade and not at the next daily try of the mirror.
//
// It runs every pass, reads two statements and writes only on a change, so a quiet system costs two reads. It touches nothing else of the row:
// the try, the failures and the alert flags belong to the scheduler.
func (e *Engine) hostClasses(ctx context.Context) error {
	wrote := false
	err := e.db.Do(ctx, func(tx Tx) error {
		wrote = false // a retried transaction starts again
		runs, err := tx.HostClassRuns()
		if err != nil {
			return err
		}
		rows, err := tx.UpdateStatusAll()
		if err != nil {
			return err
		}
		now := e.now()
		for _, class := range []Class{ClassPanel, ClassOS} {
			run, ok := runs[class.String()]
			if !ok || run.Version <= 0 {
				continue
			}
			spec, ok := specOf(class)
			if !ok {
				continue
			}
			for _, st := range rows {
				if Class(st.Class) != class {
					continue
				}
				if next, changed := foldHostRun(spec, st, run, now); changed {
					if _, err := tx.UpdateStatusSet(next); err != nil {
						return err
					}
					wrote = true
				}
			}
		}
		return nil
	})
	if err == nil && wrote {
		// The alerts follow the row in this pass: the upgrade that was just folded closes update_available and update_stale now, not at the
		// next timed sync.
		e.alertDirty = true
	}
	return err
}

// foldHostRun is what one good run of the host changes in its class row, and whether it changes anything.
func foldHostRun(spec Spec, st store.UpdateClass, run store.HostRun, now time.Time) (store.UpdateClass, bool) {
	next, changed := st, false
	if spec.Class == ClassPanel && (st.ActiveVersion == nil || *st.ActiveVersion != run.Version) {
		v := run.Version
		next.ActiveVersion, changed = &v, true
	}
	if t := run.FinishedAt; !t.IsZero() && (st.LastOKAt == nil || t.After(*st.LastOKAt)) {
		next.LastOKAt, changed = &t, true
	}
	if n := availableNumber(st.AvailableVersion); n > 0 && n <= run.Version {
		next.AvailableVersion, changed = "", true
	}
	if changed {
		next.State = stateOf(spec, next, now)
	}
	return next, changed
}

// hostVersionOf is the version the host runs of a class, from its newest good run: the os set the panel host has installed. known is false
// for a host that never ran the command, whose set nobody has written, so no alert is raised on a guess.
func (e *Engine) hostVersionOf(ctx context.Context, class Class) (v uint64, known bool, err error) {
	err = e.db.Do(ctx, func(tx Tx) error {
		runs, err := tx.HostClassRuns()
		if err != nil {
			return err
		}
		if r, ok := runs[class.String()]; ok && r.Version > 0 {
			v, known = uint64(r.Version), true
		}
		return nil
	})
	return v, known, err
}
