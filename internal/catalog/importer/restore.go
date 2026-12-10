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
				if bytes.Equal(canonical(o.Inputs), canonical(v.Inputs)) && json.Unmarshal(o.Report, &r) == nil && r.Crashed {
					n = r.Crashes + 1
				}
				break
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
// `restore`, no version of trigger `restore` has a greater number, and a source of the pair can go back. The good version is `current`.
func (c *Catalog) owed(ctx context.Context) (revs []restoreRev, ok bool, err error) {
	var vs []store.CatalogVersion
	if err := c.do(ctx, func(tx Tx) (err error) { vs, err = tx.CatalogVersionList(200); return err }); err != nil {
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
	for _, v := range vs {
		if v.Trigger == TriggerRestore && v.Version > bad.Version {
			return nil, false, nil
		}
	}
	cur := currentVersion(vs)
	if cur == nil {
		return nil, false, nil
	}
	revs, err = c.restorable(ctx, *cur, *bad)
	if err != nil || len(revs) == 0 {
		return nil, false, err
	}
	return revs, true, nil
}

// runOwedRestore runs the restore that is owed, if one is: it raises `catalog_restored`, puts the sources back and builds with the trigger `restore`
// before anything else (6.5). It answers whether it released.
func (c *Catalog) runOwedRestore(ctx context.Context) (bool, error) {
	revs, ok, err := c.owed(ctx)
	if err != nil || !ok {
		return false, err
	}
	c.applyAlerts(ctx, []alertOp{scopeOp(AlertRestored, sevCritical, scopeRelease, true, 0)})
	if err := c.putBack(ctx, revs); err != nil {
		return false, err
	}
	res, _, err := c.maybeBuild(ctx, buildPlan{trigger: TriggerRestore, force: true})
	return res == builtReleased, err
}

// putBack changes the revisions of a restore in one transaction: each returning one becomes `accepted` and the one it replaces `rejected`, with the
// files of a rejected one removed after the commit (6.3).
func (c *Catalog) putBack(ctx context.Context, revs []restoreRev) error {
	err := c.do(ctx, func(tx Tx) error {
		for _, r := range revs {
			if r.bad != nil && r.bad.ID == r.good.ID {
				continue // already back
			}
			if r.bad != nil {
				if _, err := tx.CatalogRevisionSetState(r.bad.ID, revRejected, nil, uuid.Nil); err != nil {
					return err
				}
			}
			if _, err := tx.CatalogRevisionSetState(r.good.ID, revAccepted, nil, uuid.Nil); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	for _, r := range revs {
		if r.bad == nil || r.bad.ID == r.good.ID {
			continue
		}
		if src, ok := c.cfg.Reg.Get(r.source); ok && c.ownsFiles(src) {
			_ = c.cfg.Disk.RemoveRaw(c.filesDir(src), r.bad.SHA256)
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

// restore runs a `restore` request and builds with the trigger `restore`. ErrNothingToRestore and ErrRevisionState are answers, not failures.
func (c *Catalog) restore(ctx context.Context, p restoreParams) (buildResult, int64, error) {
	if p.Source == "" {
		var vs []store.CatalogVersion
		if err := c.do(ctx, func(tx Tx) (err error) { vs, err = tx.CatalogVersionList(200); return err }); err != nil {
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
		if err := c.putBack(ctx, revs); err != nil {
			return builtNothing, 0, err
		}
		res, v, err := c.maybeBuild(ctx, buildPlan{trigger: TriggerRestore, force: true})
		return res, v, err
	}
	src, ok := c.cfg.Reg.Get(p.Source)
	if !ok {
		return builtNothing, 0, ErrNothingToRestore
	}
	var rs []store.CatalogRevision
	if err := c.do(ctx, func(tx Tx) (err error) { rs, err = tx.CatalogRevisionsOf(src.ID, 50); return err }); err != nil {
		return builtNothing, 0, err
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
	if err := c.putBack(ctx, []restoreRev{{source: src.ID, good: *prev, bad: acc}}); err != nil {
		return builtNothing, 0, err
	}
	res, v, err := c.maybeBuild(ctx, buildPlan{trigger: TriggerRestore, force: true})
	return res, v, err
}
