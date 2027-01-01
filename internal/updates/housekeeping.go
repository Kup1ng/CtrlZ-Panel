package updates

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"time"

	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
	"github.com/Kup1ng/CtrlZ-Shared/manifest"

	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
	"github.com/Kup1ng/CtrlZ-Panel/internal/trust"
)

const (
	houseEvery = time.Hour
	// alertEvery is how often the alerts are brought in step with the rows when nothing changed: AlertOnce is idempotent, but an alert
	// that an operator acknowledged while the condition stays true is raised again at the next sync (6.6: "an operator's ack closes
	// the alert and the next failure opens a new one"), so a quiet row is judged again on a timer and not left forever.
	alertEvery = 10 * time.Minute
	// keepVersions is the newest versions of a kind the retention keeps beside the active, the previous and the wanted ones (12).
	keepVersions = 3
	// stagingKeep is how old a staging directory must be before the hourly pass removes it: one that is being read is minutes old.
	stagingKeep = 6 * time.Hour
	// listLimit bounds the rows of a kind the retention reads; a kind has a few dozen versions at most, because it deletes.
	listLimit = 500
)

// start is the work of a worker's first pass (6.2 item 7 and the flags of the classes): the tree and the rows are made to agree, the
// `online` flag of each class says whether it has a source (with the repair of 6.7 rule 3), and the failure streaks are read back from
// the rows.
func (e *Engine) start(ctx context.Context) error {
	if err := e.reconcileTree(ctx); err != nil {
		return err
	}
	rows, err := e.classRows(ctx)
	if err != nil {
		return err
	}
	for _, st := range rows {
		spec, ok := specOf(Class(st.Class))
		if !ok || spec.Class == ClassCertificate {
			continue
		}
		online := e.hasSource(spec)
		if st.Failures > 0 && st.LastTryAt != nil {
			e.firstFail[spec.Class] = *st.LastTryAt
		}
		// The tree is sound, so the wait that noteTreeMissing wrote about is over. A class with no source, or one tried an hour ago with a
		// day's interval, would otherwise show the word (and its hand step) until an unrelated import or its far next try, on a healthy
		// system (O3b-r1-1). Only that code goes; the failure count, the state and the next try are not touched.
		cleared := st.LastError == string(CodeTreeMissing)
		if cleared {
			// noteTreeMissing writes the word only on a row that had no code, so putting the empty code back restores the row as it was
			// (a class that failed for its own reason keeps that reason all through the wait, see there).
			st.LastError = ""
		}
		if st.Online == online && !cleared {
			continue
		}
		withdrawn := st.Online && !online && (spec.Class == ClassFilters || spec.Class == ClassServices)
		st.Online = online
		err := e.db.Do(ctx, func(tx Tx) error {
			row := st
			if withdrawn {
				since, err := activeSince(tx, spec.Kind)
				if err != nil {
					return err
				}
				row.LastOKAt = since
				row.State = stateOf(spec, row, e.now())
			}
			_, err := tx.UpdateStatusSet(row)
			return err
		})
		if err != nil {
			return err
		}
	}
	e.alertDirty = true
	return nil
}

// activeSince is when the kind's active bundle was put in use, or nil with none. It repairs the last success of filters and services
// once, at the start where they stop being online (p6-ops 6.7 rule 3): while no source was announced every scheduled run fetched
// nothing and was recorded as a success, so the stored time says the lists are fresh when they are as old as the last bundle. It runs
// once because the row is written online = false in the same statement.
func activeSince(tx Tx, kind Kind) (*time.Time, error) {
	rows, err := tx.BundlesOfKind(KindName(kind), listLimit)
	if err != nil {
		return nil, err
	}
	for _, b := range rows {
		if b.State == "active" {
			return b.ActivatedAt, nil
		}
	}
	return nil, nil
}

// hasSource says the class can be fetched: it registered a fetch function and has a client, or it is a binary class with the release
// client and a mirror (Xray needs the client only, for its version hint).
func (e *Engine) hasSource(spec Spec) bool {
	if e.getterFor(spec.Class) == nil {
		return false
	}
	if _, ok := e.fetchers[spec.Class]; ok {
		return true
	}
	if !spec.Release {
		return false
	}
	return e.cfg.MirrorBase != "" || spec.Class == ClassXray
}

// reconcileTree is item 7: a directory no row names is deleted, and a row whose directory is gone becomes failed with `files_missing`.
// Staging directories left by a worker that stopped in the middle go too. It runs before any import of the pass, under the lease, so no
// directory it meets is one being written.
func (e *Engine) reconcileTree(ctx context.Context) error {
	br, err := openRoot(e.cfg.BundlesDir)
	if err != nil {
		return err
	}
	defer br.Close()
	// Fail closed: a tree that holds none of the versions the store names is a mount that is late or a host restored before its data, not a
	// tree that lost every file. Marking every row failed there would take the active and the previous version of every kind out of use,
	// and the retention after it would delete the rows (6.1: the active version is never deleted). Nothing is changed and nothing
	// else runs until the mount is there: the start fails and the next pass looks again.
	lost, err := e.treeIsMissing(ctx, br)
	if err != nil {
		return err
	}
	if lost {
		// The start fails, so the worker does no work this pass and looks again on the next: nothing may write into a directory that is
		// not the tree (an import there would make the next start read it as sound and fail every older row, O3b-r2-5). A tree that was
		// truly lost is accepted by creating the marker file by hand.
		e.log.Error("the bundles directory holds none of the versions the store names; no row is marked failed and the worker waits")
		return errTreeMissing
	}
	if f, err := br.OpenFile(treeMarker, os.O_WRONLY|os.O_CREATE|openExtra, 0o644); err == nil {
		_ = f.Close()
	}
	removeAll(br, stagingDir)
	for _, k := range allKinds() {
		kn := KindName(k)
		var rows []store.Bundle
		err := e.db.Do(ctx, func(tx Tx) error {
			var err error
			rows, err = tx.BundlesOfKind(kn, listLimit)
			return err
		})
		if err != nil {
			return err
		}
		named := map[string]bool{}
		for _, b := range rows {
			named[strconv.FormatInt(b.Version, 10)] = true
			if b.State == "failed" || exists(br, versionDir(k, uint64(b.Version))) {
				continue
			}
			err := e.db.Do(ctx, func(tx Tx) error {
				_, err := tx.BundleSetState(b.ID, "failed", b.ActivatedAt, string(CodeFilesMissing))
				return err
			})
			if err != nil {
				return err
			}
		}
		d, err := openDir(br, kn)
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				continue
			}
			removeAll(br, kn) // a file or a link where the kind's directory should be
			continue
		}
		names, err := d.Readdirnames(-1)
		_ = d.Close()
		if err != nil {
			continue
		}
		for _, n := range names {
			if !named[n] {
				removeAll(br, kn+"/"+n)
			}
		}
	}
	return nil
}

// noteTreeMissing writes tree_missing into last_error of every class the engine would run, so the status page names the stuck tree and the
// hand step behind it, not only a class that is stale or failing for a reason that looks like its own. It changes nothing else: the
// failure count, the state and the next try stay, because the source did nothing wrong and the streak of update_failed is not this
// engine's wait. A class that waits for approval keeps its `held`, the more useful word for the person who can act, and a class that is
// failing with a code of its own keeps that code: it already shows a failure, and the word is kept nowhere but the row, so a restart or
// another worker could not give it back (O3b-r1-2, r1-5). The next try of a class replaces the code (a success clears it, a failure sets
// its own), and the start that finds the tree sound clears the word at once, for the classes whose next try is far away or never (O3b-r1-1).
func (e *Engine) noteTreeMissing(ctx context.Context) error {
	rows, err := e.classRows(ctx)
	if err != nil {
		return err
	}
	for _, st := range rows {
		spec, ok := specOf(Class(st.Class))
		if !ok || spec.Class == ClassCertificate || !st.Enabled ||
			st.LastError == string(CodeTreeMissing) || st.LastError == string(CodeHeld) ||
			(st.Failures > 0 && st.LastError != "") {
			continue
		}
		st.LastError = string(CodeTreeMissing)
		if err := e.db.Do(ctx, func(tx Tx) error {
			_, err := tx.UpdateStatusSet(st)
			return err
		}); err != nil {
			return err
		}
	}
	return nil
}

var errTreeMissing = errors.New("updates: the bundles directory is not the tree the store names")

// treeMarker is a file the worker leaves in the root of the tree after a start that found it sound. A directory that is not the tree (a
// mount that is late, a host restored before its data) does not have it, which is what tells the two apart when a single version is
// named, and a tree that lost one version's directory still does.
const treeMarker = ".tree"

// treeIsMissing says the store names versions (rows that are not failed), the tree has no marker and holds the directory of none of them.
func (e *Engine) treeIsMissing(ctx context.Context, br *os.Root) (bool, error) {
	if exists(br, treeMarker) {
		return false, nil
	}
	named := 0
	for _, k := range allKinds() {
		var rows []store.Bundle
		err := e.db.Do(ctx, func(tx Tx) error {
			var err error
			rows, err = tx.BundlesOfKind(KindName(k), listLimit)
			return err
		})
		if err != nil {
			return false, err
		}
		for _, b := range rows {
			if b.State == "failed" {
				continue
			}
			if exists(br, versionDir(k, uint64(b.Version))) {
				return false, nil
			}
			named++
		}
	}
	return named > 0, nil
}

func allKinds() []Kind {
	var out []Kind
	for _, c := range Classes() {
		if s, _ := specOf(c); s.Kind != 0 {
			out = append(out, s.Kind)
		}
	}
	return out
}

// housekeeping is the hourly work: retention (item 6), the sweeps of requests and uploads, the staging directories of dead imports and the
// signing again of what is half its life old (item 9).
func (e *Engine) housekeeping(ctx context.Context) error {
	now := e.now()
	if !e.lastHouse.IsZero() && now.Sub(e.lastHouse) < houseEvery {
		return nil
	}
	var errs []error
	if err := e.retention(ctx); err != nil {
		errs = append(errs, err)
	}
	if err := e.db.Sweep(ctx, now); err != nil {
		errs = append(errs, err)
	}
	if err := e.cleanStaging(); err != nil {
		errs = append(errs, err)
	}
	if err := e.resign(ctx); err != nil {
		errs = append(errs, err)
	}
	if ctx.Err() == nil {
		e.lastHouse = now
	}
	return errors.Join(errs...)
}

// retention is item 6: per kind, a version that is not active, not previous, not wanted by a node and not among the newest three is
// deleted, the row first and then the files, so a crash between leaves a directory with no row, which the next start removes.
func (e *Engine) retention(ctx context.Context) error {
	br, err := openRoot(e.cfg.BundlesDir)
	if err != nil {
		return err
	}
	defer br.Close()
	for _, k := range allKinds() {
		kn := KindName(k)
		var rows []store.Bundle
		wanted := map[int64]bool{}
		err := e.db.Do(ctx, func(tx Tx) error {
			var err error
			if rows, err = tx.BundlesOfKind(kn, listLimit); err != nil {
				return err
			}
			ws, err := tx.NodeBundleWantsOfKind(kn, 2000)
			for _, w := range ws {
				wanted[w.Version] = true
			}
			return err
		})
		if err != nil {
			return err
		}
		// rows come newest first.
		for i, b := range rows {
			if i < keepVersions || b.State == "active" || b.State == "previous" || wanted[b.Version] {
				continue
			}
			var gone bool
			err := e.db.Do(ctx, func(tx Tx) error {
				var err error
				gone, err = tx.BundleDelete(b.ID)
				return err
			})
			if err != nil {
				return err
			}
			if gone {
				removeAll(br, versionDir(k, uint64(b.Version)))
			}
		}
	}
	return nil
}

// cleanStaging removes the staging directories that a pass that died left, once they are old enough not to be one being read.
func (e *Engine) cleanStaging() error {
	br, err := openRoot(e.cfg.BundlesDir)
	if err != nil {
		return err
	}
	defer br.Close()
	d, err := openDir(br, stagingDir)
	if err != nil {
		return nil // no staging directory, nothing to clean
	}
	defer d.Close()
	infos, _ := d.Readdir(256)
	now := e.now()
	for _, fi := range infos {
		if now.Sub(fi.ModTime()) > stagingKeep {
			removeAll(br, stagingDir+"/"+fi.Name())
		}
	}
	return nil
}

// resign is item 9: the active content of geoip and dnsroot is signed again under the highest version plus 1 when half its life is over,
// or when the root no longer accepts its manifest. A kind with no ResignCheck is left alone, because what the content must be is its
// owner's to say (CAT's rows, the root zone checks of 8.2).
func (e *Engine) resign(ctx context.Context) error {
	if len(e.cfg.Resign) == 0 {
		return nil
	}
	root, err := trust.ReadRootFile(filepath.Join(e.cfg.TrustDir, "root.json"))
	if err != nil {
		return errors.New("updates: the root of trust cannot be read")
	}
	kinds := make([]Kind, 0, len(e.cfg.Resign))
	for k := range e.cfg.Resign {
		kinds = append(kinds, k)
	}
	sort.Slice(kinds, func(i, j int) bool { return kinds[i] < kinds[j] })
	var errs []error
	for _, k := range kinds {
		if err := e.resignKind(ctx, root, k); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (e *Engine) resignKind(ctx context.Context, root *signv1.Root, k Kind) error {
	kn := KindName(k)
	var active *store.Bundle
	err := e.db.Do(ctx, func(tx Tx) error {
		// The whole kind, as installedRoot reads it: refused dnsroot uploads leave failed rows with higher versions above the active
		// one, and a short window would lose it (O8b-r2-3).
		rows, err := tx.BundlesOfKind(kn, listLimit)
		for i := range rows {
			if rows[i].State == "active" {
				b := rows[i]
				active = &b
			}
		}
		return err
	})
	if err != nil || active == nil {
		return err
	}
	now := e.now()
	due := e.manifestNeedsSigning(root, k, active, now)
	if !due {
		return nil
	}
	dir := filepath.Join(e.cfg.BundlesDir, filepath.FromSlash(versionDir(k, uint64(active.Version))))
	if err := e.cfg.Resign[k](ctx, k, dir); err != nil {
		// The owner's check said no: the content is not what it must be, so nothing new is signed. The class's own alerts say why.
		return nil
	}
	// The files are those of the active version, so the new one is in use since the same time (publish).
	_, err = e.publish(ctx, k, dir, &Manifest{}, active.ActivatedAt)
	return err
}

// manifestNeedsSigning is the two reasons of item 9: half of the life is over, or the installed root and the clock refuse the manifest
// as it is (a catalog key rotated away, dates of a clock that was wrong).
func (e *Engine) manifestNeedsSigning(root *signv1.Root, k Kind, b *store.Bundle, now time.Time) bool {
	if b.BuiltAt != nil && b.ExpiresAt != nil {
		life := b.ExpiresAt.Sub(*b.BuiltAt)
		if life > 0 && now.Sub(*b.BuiltAt) >= life/2 {
			return true
		}
	}
	br, err := openRoot(e.cfg.BundlesDir)
	if err != nil {
		return false
	}
	defer br.Close()
	raw, err := readSmall(br, versionDir(k, uint64(b.Version))+"/"+manifest.ArchiveManifestName, manifest.MaxArchiveManifest)
	if err != nil {
		return true
	}
	env, err := trust.DecodeManifestEnvelope(raw)
	if err != nil {
		return true
	}
	m, err := manifest.VerifyManifest(env, root, k, now.Unix())
	if err != nil {
		return true
	}
	return manifest.CheckManifestFresh(m, now.Unix(), 0) != nil
}

// alerts brings the alerts in step with the rows when a row changed or the timer says so.
func (e *Engine) alerts(ctx context.Context) error {
	now := e.now()
	if !e.alertDirty && now.Sub(e.lastAlertSync) < alertEvery {
		return nil
	}
	rows, err := e.classRows(ctx)
	if err != nil {
		return err
	}
	// The row is judged at the time of the sync, not of the last write: a class goes stale with no one writing it.
	for i, st := range rows {
		spec, ok := specOf(Class(st.Class))
		if !ok || spec.Class == ClassCertificate {
			continue
		}
		if state := stateOf(spec, st, now); state != st.State {
			rows[i].State = state
			if err := e.db.Do(ctx, func(tx Tx) error {
				_, err := tx.UpdateStatusSet(rows[i])
				return err
			}); err != nil {
				return err
			}
		}
	}
	e.syncAlerts(ctx, rows, now)
	e.alertDirty = false
	e.lastAlertSync = now
	return nil
}
