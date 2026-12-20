package importer

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// ErrNothingToRestore is the answer of a restore that has no source to return (6.5): the request ends `nothing_to_restore`.
var ErrNothingToRestore = errors.New("importer: nothing to restore")

// ErrRevisionState is the answer of a request that names a revision that is not in the state it needs.
var ErrRevisionState = errors.New("importer: the revision is not in the state this needs")

// Crash recovery (6.4) ---------------------------------------------------------------------------------------------------

// recoverStaged makes a version found staged at start `failed` with `crashed` in its report. The same inputs are built once more with the same trigger,
// before any other build (maybeBuild reads the report); after a second crash only the admin's rebuild builds them again, and the alert says so.
func (c *Catalog) recoverStaged(ctx context.Context) error {
	var crashedTwice bool
	err := c.do(ctx, func(tx Tx) error {
		vs, err := tx.CatalogVersionList(200)
		if err != nil {
			return err
		}
		for i, v := range vs {
			if v.State != stateStaged {
				continue
			}
			n := 1
			// An earlier failed version with the same inputs that also crashed makes this the second.
			for _, o := range vs[i+1:] {
				if o.State != stateFailed {
					continue
				}
				var r crashReport
				if sameInputs(o.Inputs, v.Inputs) && json.Unmarshal(o.Report, &r) == nil && r.Crashed {
					n = r.Crashes + 1
				}
				break
			}
			if v.Trigger == TriggerRestore {
				if err := undoCrashedRestore(tx, v); err != nil {
					return err
				}
			}
			rep, _ := json.Marshal(crashReport{Crashed: true, Crashes: n})
			if err := tx.CatalogVersionBuilt(v.Version, rep, 0); err != nil {
				return err
			}
			if _, err := tx.CatalogVersionMove(v.Version, stateStaged, stateFailed); err != nil {
				return err
			}
			if n >= 2 {
				crashedTwice = true
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	if crashedTwice {
		c.raiseBuildFailed(ctx)
	}
	return nil
}

// swapRecs is what a restore changes in the rows, kept on the staged version (see inputsDoc.Swap).
func swapRecs(revs []restoreRev) []swapRec {
	var out []swapRec
	for _, r := range revs {
		if r.bad != nil && r.bad.ID == r.good.ID {
			continue // already back: nothing changed
		}
		rec := swapRec{Source: r.source, Good: r.good.ID.String(), GoodState: r.good.State}
		if r.bad != nil {
			rec.Bad = r.bad.ID.String()
		}
		out = append(out, rec)
	}
	return out
}

// undoCrashedRestore puts the rows of a restore by request that died back to what they were (6.5: a restore that cannot build changes no row). It undoes
// exactly the swap written on the staged version when the rows were changed, never what the rows differ in from the current version: a base or an import
// source that only a person puts back, a source the restore skipped, or a revision accepted after the current version is not the restore's to undo
// (S2-r4-1, S2-r4-2). An owed restore writes no swap, so it keeps its rows and its retry carries on (S2-r3-4). The current version is not needed, so a
// long run of failed builds above it cannot hide the swap (S2-r4-3).
func undoCrashedRestore(tx Tx, staged store.CatalogVersion) error {
	for _, rec := range docOf(staged).Swap {
		good, err1 := uuid.Parse(rec.Good)
		bad, err2 := uuid.Parse(rec.Bad)
		if err1 != nil || (rec.Bad != "" && err2 != nil) {
			continue
		}
		rs, err := tx.CatalogRevisionsOf(rec.Source, 50)
		if err != nil {
			return err
		}
		// Only rows still as the restore left them: the returning one accepted and the replaced one previous.
		var goodNow, badNow *store.CatalogRevision
		for i := range rs {
			switch rs[i].ID {
			case good:
				goodNow = &rs[i]
			case bad:
				badNow = &rs[i]
			}
		}
		if goodNow == nil || goodNow.State != revAccepted || (rec.Bad != "" && (badNow == nil || badNow.State != revPrevious)) {
			continue
		}
		if _, err := tx.CatalogRevisionSetState(good, rec.GoodState, nil, uuid.Nil); err != nil {
			return err
		}
		if rec.Bad != "" {
			if _, err := tx.CatalogRevisionSetState(bad, revAccepted, nil, uuid.Nil); err != nil {
				return err
			}
		}
	}
	return nil
}

// canonical re-encodes JSON so two documents are compared by content.
func canonical(b []byte) []byte {
	var v any
	if json.Unmarshal(b, &v) != nil {
		return b
	}
	out, _ := json.Marshal(v)
	return out
}

// The owed restore (6.5) ---------------------------------------------------------------------------------------------

func docOf(v store.CatalogVersion) inputsDoc {
	var d inputsDoc
	_ = json.Unmarshal(v.Inputs, &d)
	return d
}

// restoreRevs are the revisions a restore would put back: for each source that differs between the good version and the bad one, the revision the good
// version used.
type restoreRev struct {
	source string
	good   store.CatalogRevision
	bad    *store.CatalogRevision // the accepted revision it replaces, nil when none is accepted
}

// The three sources a restore never puts back by itself (6.5, last row): the base and the two import sources, where only a person decides.
func personOnly(id string) bool {
	return id == sourceBase || id == sourceBootmortis || id == sourceCategoryIR
}

// restorable computes the sources of the pair that can go back. A source goes back only to a revision that is not `rejected` and has its files (a base:
// its body); a source that is off stays as it is. That is checked before any row changes (6.5).
func (c *Catalog) restorable(ctx context.Context, good, bad store.CatalogVersion) ([]restoreRev, error) {
	gd, bd := docOf(good), docOf(bad)
	var out []restoreRev
	ids := make([]string, 0, len(bd.Sources))
	for id := range bd.Sources {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	var revsBySource map[string][]store.CatalogRevision
	if err := c.do(ctx, func(tx Tx) error {
		revsBySource = map[string][]store.CatalogRevision{}
		for _, id := range ids {
			if personOnly(id) || gd.Sources[id] == bd.Sources[id] || gd.Sources[id] == "" {
				continue
			}
			// A source that is off stays as it is (6.5).
			if row, found, err := tx.CatalogSourceGet(id); err != nil {
				return err
			} else if !found || !row.Enabled {
				continue
			}
			rs, err := tx.CatalogRevisionsOf(id, 50)
			if err != nil {
				return err
			}
			revsBySource[id] = rs
		}
		return nil
	}); err != nil {
		return nil, err
	}
	for _, id := range ids {
		rs, ok := revsBySource[id]
		if !ok {
			continue
		}
		src, ok := c.cfg.Reg.Get(id)
		if !ok {
			continue
		}
		want, err := hex.DecodeString(gd.Sources[id])
		if err != nil {
			continue
		}
		var target *store.CatalogRevision
		var acc *store.CatalogRevision
		for i := range rs {
			if bytes.Equal(rs[i].SHA256, want) {
				target = &rs[i]
			}
			if rs[i].State == revAccepted {
				acc = &rs[i]
			}
		}
		if target == nil || target.State == revRejected || !c.hasFiles(src, target.SHA256) {
			continue
		}
		out = append(out, restoreRev{source: id, good: *target, bad: acc})
	}
	return out, nil
}

// owed reports the restore that 6.5 says is owed, from rows alone: the released version with the greatest number is `failed`, its trigger is not
// `restore`, and no version of trigger `restore` has a greater number (that is swapped: a compensation put the references back). The good version is
// `current`. revs are the sources of the pair that can go back, and may be none: the swap is then still a fact that raises `catalog_restored` (6.6), and
// nothing runs by itself.
func (c *Catalog) owed(ctx context.Context) (revs []restoreRev, swapped bool, err error) {
	var vs []store.CatalogVersion
	if err := c.do(ctx, func(tx Tx) (err error) { vs, err = versionWindow(tx, 200); return err }); err != nil {
		return nil, false, err
	}
	var bad *store.CatalogVersion
	for i := range vs { // newest first
		if vs[i].ReleasedAt != nil {
			bad = &vs[i]
			break
		}
	}
	if bad == nil || bad.State != stateFailed || bad.Trigger == TriggerRestore {
		return nil, false, nil
	}
	for i := range vs {
		v := &vs[i]
		// A restore that died is built once more (6.4), by this same step: its rows were put back in the transaction that staged it, so the retry has
		// no swap of its own to remember (S2-r3-2).
		retry := v.State == stateFailed && v.ReleasedAt == nil && crashRetryOwed(v)
		if v.Trigger == TriggerRestore && v.Version > bad.Version && !retry {
			return nil, false, nil
		}
	}
	cur := currentVersion(vs)
	if cur == nil {
		return nil, false, nil
	}
	revs, err = c.restorable(ctx, *cur, *bad)
	return revs, true, err
}

// runOwedRestore runs the restore that is owed, if one is: it raises `catalog_restored`, puts the sources back and builds with the trigger `restore`
// before anything else (6.5), the rows and the staged version in one transaction. It answers whether it released, and the version it released.
func (c *Catalog) runOwedRestore(ctx context.Context) (bool, int64, error) {
	revs, swapped, err := c.owed(ctx)
	if err != nil || !swapped {
		return false, 0, err
	}
	c.applyAlerts(ctx, []alertOp{scopeOp(AlertRestored, sevCritical, scopeRelease, true, 0)}, nil)
	if len(revs) == 0 {
		return false, 0, nil
	}
	res, version, err := c.maybeBuild(ctx, buildPlan{trigger: TriggerRestore, force: true, swap: revs, owed: true})
	return res == builtReleased, version, err
}

// putBackRows changes the revisions of a restore inside the caller's transaction: each returning one becomes `accepted` (decided by `by`, the nil UUID for
// a restore the worker runs by itself) and the one it replaces `previous`. The replaced one is not rejected here: rejecting clears its body and its files
// are dropped, yet the version that is still current uses it until the restore version is released. rejectReplaced does that afterwards (S2-r2-5). A base
// is never rejected, because its body is the only copy of the content and a person may want the newer one back (6.5, last row).
func putBackRows(tx Tx, revs []restoreRev, by uuid.UUID) error {
	for _, r := range revs {
		if r.bad != nil && r.bad.ID == r.good.ID {
			continue // already back
		}
		if r.bad != nil {
			if _, err := tx.CatalogRevisionSetState(r.bad.ID, revPrevious, nil, uuid.Nil); err != nil {
				return err
			}
		}
		if _, err := tx.CatalogRevisionSetState(r.good.ID, revAccepted, nil, by); err != nil {
			return err
		}
	}
	return nil
}

// undoPutBackRows is putBackRows run backwards, for a restore whose build was refused, failed or stopped: the returning revision goes back to the state it
// had and the one it replaced to `accepted`, so the sources are those of the version that is current. Who decided the returning one is not put back: a
// refused restore of a person leaves that person on a revision that was not accepted, which is the only trace of the try.
func undoPutBackRows(tx Tx, revs []restoreRev) error {
	for _, r := range revs {
		if r.bad != nil && r.bad.ID == r.good.ID {
			continue
		}
		if _, err := tx.CatalogRevisionSetState(r.good.ID, r.good.State, nil, uuid.Nil); err != nil {
			return err
		}
		if r.bad != nil {
			if _, err := tx.CatalogRevisionSetState(r.bad.ID, revAccepted, nil, uuid.Nil); err != nil {
				return err
			}
		}
	}
	return nil
}

// rejectReplaced runs after a restore version is released: the revisions it replaced (but a base) become `rejected`, which clears their bodies (6.3), and
// their files are removed. A hash another source still names stays (dropRaw). A worker that stops before this leaves them `previous`, which is safe: the
// sweep of 3.3 still bounds them, and a person can restore them.
func (c *Catalog) rejectReplaced(ctx context.Context, revs []restoreRev) {
	for _, r := range revs {
		if r.bad == nil || r.bad.ID == r.good.ID || r.source == sourceBase {
			continue
		}
		if err := c.do(ctx, func(tx Tx) error {
			_, err := tx.CatalogRevisionSetState(r.bad.ID, revRejected, nil, uuid.Nil)
			return err
		}); err != nil {
			continue
		}
		if src, ok := c.cfg.Reg.Get(r.source); ok {
			c.dropRaw(ctx, src, r.bad.SHA256)
		}
	}
}

// replacedByOwed finds from the rows what an owed restore replaced: the revisions of the failed version that the build left behind as `previous`. The
// plan's own swap names them too, but a retry after a crash has none, and a re-run after a clean stop finds the rows already put back (S2-r3-2). A source
// only a person puts back is left out, as it is when the restore is made.
func (c *Catalog) replacedByOwed(ctx context.Context, vs []store.CatalogVersion, doc inputsDoc) []restoreRev {
	var bad *store.CatalogVersion
	for i := range vs { // newest first
		if vs[i].ReleasedAt != nil {
			bad = &vs[i]
			break
		}
	}
	if bad == nil || bad.State != stateFailed || bad.Trigger == TriggerRestore {
		return nil
	}
	bd := docOf(*bad)
	ids := make([]string, 0, len(bd.Sources))
	for id := range bd.Sources {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	var out []restoreRev
	for _, id := range ids {
		if personOnly(id) || doc.Sources[id] == "" || doc.Sources[id] == bd.Sources[id] {
			continue
		}
		want, err := hex.DecodeString(bd.Sources[id])
		if err != nil {
			continue
		}
		var rs []store.CatalogRevision
		if err := c.do(ctx, func(tx Tx) (err error) { rs, err = tx.CatalogRevisionsOf(id, 50); return err }); err != nil {
			continue
		}
		for i := range rs {
			if bytes.Equal(rs[i].SHA256, want) && rs[i].State == revPrevious {
				out = append(out, restoreRev{source: id, bad: &rs[i]})
			}
		}
	}
	return out
}

// viewSwap changes a snapshot into what it would be after the restore, without writing a row, so the checks that decide whether the build can run (the
// base, the raw files) are made before anything changes (6.5: "checked before any row changes").
func (c *Catalog) viewSwap(ctx context.Context, s *snapshot, revs []restoreRev, by uuid.UUID) error {
	for _, r := range revs {
		s.accepted[r.source] = r.good
		s.decided[r.source] = r.good.DecidedBy != uuid.Nil || by != uuid.Nil
		if r.source != sourceBase {
			continue
		}
		s.baseBody = nil
		if err := c.do(ctx, func(tx Tx) error {
			body, found, err := tx.CatalogRevisionBody(r.good.ID)
			if found {
				s.baseBody = body
			}
			return err
		}); err != nil {
			return err
		}
	}
	return nil
}

// Undo by request (6.5) ----------------------------------------------------------------------------------------------

// restoreParams are the params of a `restore` request (15.1): the source to put back, and for the three that only a person puts back, the id of the
// accepted revision it replaces.
type restoreParams struct {
	Source   string `json:"source"`
	Replaces string `json:"replaces"`
}

// restore runs a `restore` request and builds with the trigger `restore`; by is the admin who asked (the nil UUID for OPS's rollback). The rows and the
// staged version are one transaction, made only after the checks that can refuse the build. ErrNothingToRestore and ErrRevisionState are answers, not
// failures.
func (c *Catalog) restore(ctx context.Context, p restoreParams, by uuid.UUID) (buildResult, int64, error) {
	if p.Source == "" {
		var vs []store.CatalogVersion
		if err := c.do(ctx, func(tx Tx) (err error) { vs, err = versionWindow(tx, 200); return err }); err != nil {
			return builtNothing, 0, err
		}
		var cur, prev *store.CatalogVersion
		for i := range vs {
			switch vs[i].State {
			case stateCurrent:
				cur = &vs[i]
			case statePrevious:
				prev = &vs[i]
			}
		}
		if cur == nil || prev == nil {
			return builtNothing, 0, ErrNothingToRestore
		}
		revs, err := c.restorable(ctx, *prev, *cur)
		if err != nil {
			return builtNothing, 0, err
		}
		if len(revs) == 0 {
			return builtNothing, 0, ErrNothingToRestore
		}
		return c.maybeBuild(ctx, buildPlan{trigger: TriggerRestore, force: true, swap: revs, by: by})
	}
	src, ok := c.cfg.Reg.Get(p.Source)
	if !ok {
		return builtNothing, 0, ErrNothingToRestore
	}
	var rs []store.CatalogRevision
	var row store.CatalogSource
	if err := c.do(ctx, func(tx Tx) (err error) {
		if row, _, err = tx.CatalogSourceGet(src.ID); err != nil {
			return err
		}
		rs, err = tx.CatalogRevisionsOf(src.ID, 50)
		return err
	}); err != nil {
		return builtNothing, 0, err
	}
	if !row.Enabled {
		return builtNothing, 0, ErrNothingToRestore // a source that is off stays as it is (6.5)
	}
	var acc *store.CatalogRevision
	var prev *store.CatalogRevision
	for i := range rs { // newest first
		switch rs[i].State {
		case revAccepted:
			acc = &rs[i]
		case revPrevious:
			if prev == nil && c.hasFiles(src, rs[i].SHA256) {
				prev = &rs[i]
			}
		}
	}
	if prev == nil {
		return builtNothing, 0, ErrNothingToRestore
	}
	if personOnly(src.ID) {
		// Only by a person, and the request names the revision it replaces, so a person cannot undo something other than what the page showed (6.5).
		id, err := uuid.Parse(p.Replaces)
		if err != nil || acc == nil || acc.ID != id {
			return builtNothing, 0, ErrRevisionState
		}
	}
	return c.maybeBuild(ctx, buildPlan{trigger: TriggerRestore, force: true, swap: []restoreRev{{source: src.ID, good: *prev, bad: acc}}, by: by})
}
