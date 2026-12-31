package importer

import (
	"context"
	"encoding/json"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/build"
	"github.com/Kup1ng/CtrlZ-Panel/internal/closed"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// The alert kinds of 6.6 that the worker raises. `catalog_failed` is the compiler's and `catalog_node_lag` the hub's.
const (
	AlertSourceStale       = "catalog_source_stale"
	AlertChangeHeld        = "catalog_change_held"
	AlertFilterUnavailable = "catalog_filter_unavailable"
	AlertSentinel          = "catalog_sentinel"
	AlertBuildFailed       = "catalog_build_failed"
	AlertRestored          = "catalog_restored"
	AlertCatalogFailed     = "catalog_failed"
)

const (
	sevWarning  = "warning"
	sevCritical = "critical"
)

// scope is the key part of the alerts that name no source: the one build, the one release, the services as a whole. Its list is the three words.
type scope string

const (
	scopeBuild    scope = "build"
	scopeRelease  scope = "release"
	scopeServices scope = "services"
)

func (s scope) String() string { return string(s) }

func (s scope) Valid() bool {
	switch s {
	case scopeBuild, scopeRelease, scopeServices:
		return true
	}
	return false
}

// AlertID is the opaque id that names a source or a filter in an alert key and in its params. An alert holds only closed values and opaque ids (the rule
// of internal/closed), and a registry id is neither, so it travels as the version-5 UUID of its text under a fixed namespace; the admin's page, which
// knows the registry, computes the same id to link an alert to its source or filter.
func AlertID(id string) uuid.UUID {
	return uuid.NewSHA1(uuid.MustParse("5c1d2a64-7a53-4c58-9d0a-2c5a3d6e8b11"), []byte(id))
}

type paramsOf struct {
	Subject uuid.UUID `json:"subject"`
	Count   int       `json:"count"`
}

type paramsVersion struct {
	Version int64 `json:"version"`
}

type alertOp struct {
	kind     string
	severity string
	key      closed.Key
	params   closed.Params
	on       bool
}

func subjectOp(kind, sev, id string, on bool, count int) alertOp {
	p, _ := closed.NewParams(paramsOf{Subject: AlertID(id), Count: count})
	return alertOp{kind: kind, severity: sev, key: closed.NewKey(closed.ID(AlertID(id))), params: p, on: on}
}

func scopeOp(kind, sev string, sc scope, on bool, version int64) alertOp {
	p, _ := closed.NewParams(paramsVersion{Version: version})
	return alertOp{kind: kind, severity: sev, key: closed.NewKey(sc), params: p, on: on}
}

// stateMove is the change of a source's state that goes with its stale alert: ok to stale when the alert is raised, stale to ok when it is closed.
type stateMove struct{ id, from, to string }

// applyAlerts raises or closes each alert, and then makes the state moves, in one transaction of its own: it never shares a transaction with a write of the
// catalogue tables that a release makes, and a failed alert never undoes a release. The moves share the transaction of the alerts so that the `state` of a
// source on the admin page and its alert cannot disagree for want of one commit. Alerts rank below the configuration band that catalog_sources belongs to
// (lockrank), so every alert is written before the first move.
func (c *Catalog) applyAlerts(ctx context.Context, ops []alertOp, moves []stateMove) {
	if len(ops) == 0 && len(moves) == 0 {
		return
	}
	_ = c.do(ctx, func(tx Tx) error {
		for _, o := range ops {
			var err error
			if o.on {
				_, err = tx.AlertOnce(o.severity, o.kind, o.key, o.params)
			} else {
				_, err = tx.WorkerAlertClose(o.kind, o.key)
			}
			if err != nil {
				return err
			}
		}
		for _, m := range moves {
			if _, err := tx.CatalogSourceStateMove(m.id, m.from, m.to); err != nil {
				return err
			}
		}
		return nil
	})
}

func (c *Catalog) raiseBuildFailed(ctx context.Context) {
	c.applyAlerts(ctx, []alertOp{scopeOp(AlertBuildFailed, sevCritical, scopeBuild, true, 0)}, nil)
}

// afterRelease closes what a release ends and raises what it found (6.6): `catalog_build_failed` ends with a release, and `catalog_restored` with a
// release of another trigger than a restore; a restore that was released raises it.
func (c *Catalog) afterRelease(ctx context.Context, out *build.Output, trigger string) {
	ops := []alertOp{scopeOp(AlertBuildFailed, sevCritical, scopeBuild, false, 0)}
	ops = append(ops, scopeOp(AlertRestored, sevCritical, scopeRelease, trigger == TriggerRestore, int64(out.Version)))
	ops = append(ops, scopeOp(AlertCatalogFailed, sevCritical, scopeRelease, false, 0))
	c.applyAlerts(ctx, ops, nil)
	c.syncAlerts(ctx)
}

// syncAlerts brings the alerts that follow rows in step with the rows (6.6: "at each import, build, release and hourly step the worker closes its own when the
// condition is gone"): a source past its age, a held revision, a filter that is unavailable, a sentinel drop, a service with kept import rows.
func (c *Catalog) syncAlerts(ctx context.Context) {
	var (
		now      time.Time
		sources  []store.CatalogSource
		accepted []store.CatalogRevision
		held     []store.CatalogRevision
		filters  []store.CatalogFilterInfo
		versions []store.CatalogVersion
	)
	if err := c.do(ctx, func(tx Tx) (err error) {
		if now, err = tx.CatalogNow(); err != nil {
			return err
		}
		if sources, err = tx.CatalogSources(); err != nil {
			return err
		}
		if accepted, err = tx.CatalogRevisionsByState(revAccepted, 500); err != nil {
			return err
		}
		if held, err = tx.CatalogRevisionsByState(revHeld, 500); err != nil {
			return err
		}
		if filters, err = tx.CatalogFiltersAll(); err != nil {
			return err
		}
		versions, err = versionWindow(tx, 5)
		return err
	}); err != nil {
		return
	}
	acc := map[string]store.CatalogRevision{}
	for _, r := range accepted {
		acc[r.SourceID] = r
	}
	hel := map[string]bool{}
	for _, r := range held {
		hel[r.SourceID] = true
	}
	var ops []alertOp
	var moves []stateMove
	for _, s := range sources {
		if !isCatalogClass(s.Class) {
			continue
		}
		src, ok := c.cfg.Reg.Get(s.ID)
		if !ok {
			continue
		}
		stale := false
		if r, ok := acc[s.ID]; ok && s.Enabled {
			at := r.FetchedAt
			if r.UpstreamTime != nil {
				at = *r.UpstreamTime
			}
			// The registry is the one source of the limit: its parser fills the default of 30 days and the entry of New Domains says 72 h (the registry's
			// parse test owns both values), so no second table of ages lives here to drift from it.
			stale = now.Sub(at) > src.MaxAge.Std()
		}
		ops = append(ops, subjectOp(AlertSourceStale, sevWarning, s.ID, stale, 0))
		// The state follows the alert (5.5 row 2), but only between `ok` and `stale`: a source that is `failing` or `held` keeps that state, because a failed
		// check or a revision waiting for a person is what the admin must see first, and the stale alert says the rest. The move is a compare-and-set, so a
		// check that committed after the rows were read is not undone. A check that ends `ok` (a 304, an unchanged body) leaves a `stale` row `stale`
		// (qCatalogSourceChecked), so only this sync moves it back, after a fresh revision; there is no flap in between.
		switch {
		case stale && s.State == stateOK:
			moves = append(moves, stateMove{id: s.ID, from: stateOK, to: stateStale})
		case !stale && s.State == stateStale:
			moves = append(moves, stateMove{id: s.ID, from: stateStale, to: stateOK})
		}
		ops = append(ops, subjectOp(AlertChangeHeld, sevWarning, s.ID, hel[s.ID] && s.Enabled, 0))
	}
	var rep build.Report
	if cur := currentVersion(versions); cur != nil {
		_ = json.Unmarshal(cur.Report, &rep)
	}
	sentinel := map[string]int{}
	for _, a := range rep.Alerts {
		if a.Kind == AlertSentinel {
			sentinel[a.Filter] += a.Count
		}
	}
	for _, f := range filters {
		ops = append(ops, subjectOp(AlertFilterUnavailable, sevWarning, f.ID, f.State == "unavailable", 0))
		ops = append(ops, subjectOp(AlertSentinel, sevWarning, f.ID, sentinel[f.ID] > 0, sentinel[f.ID]))
	}
	ops = append(ops, scopeOp(AlertChangeHeld, sevWarning, scopeServices, len(rep.Services.Held) > 0, int64(len(rep.Services.Held))))
	c.applyAlerts(ctx, ops, moves)
}
