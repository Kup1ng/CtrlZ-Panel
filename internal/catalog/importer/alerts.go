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
	// nrdStaleAfter is the age after which New Domains raises the stale alert (6.6: 72 h), whatever its registry max_age.
	nrdStaleAfter = 72 * time.Hour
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

// applyAlerts raises or closes each alert in one transaction of its own: an alert ranks above the band of the catalogue tables (lockrank), so it never
// shares a transaction with a write of the catalogue, and a failed alert never undoes a release.
func (c *Catalog) applyAlerts(ctx context.Context, ops []alertOp) {
	if len(ops) == 0 {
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
		return nil
	})
}

func (c *Catalog) raiseBuildFailed(ctx context.Context) {
	c.applyAlerts(ctx, []alertOp{scopeOp(AlertBuildFailed, sevCritical, scopeBuild, true, 0)})
}

// afterRelease closes what a release ends and raises what it found (6.6): `catalog_build_failed` ends with a release, and `catalog_restored` with a
// release of another trigger than a restore; a restore that was released raises it.
func (c *Catalog) afterRelease(ctx context.Context, out *build.Output, trigger string) {
	ops := []alertOp{scopeOp(AlertBuildFailed, sevCritical, scopeBuild, false, 0)}
	ops = append(ops, scopeOp(AlertRestored, sevCritical, scopeRelease, trigger == TriggerRestore, int64(out.Version)))
	ops = append(ops, scopeOp(AlertCatalogFailed, sevCritical, scopeRelease, false, 0))
	c.applyAlerts(ctx, ops)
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
		versions, err = tx.CatalogVersionList(5)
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
			limit := src.MaxAge.Std()
			if len(src.ExpectModes) > 0 {
				limit = nrdStaleAfter
			}
			if limit == 0 {
				limit = 30 * 24 * time.Hour
			}
			stale = now.Sub(at) > limit
		}
		ops = append(ops, subjectOp(AlertSourceStale, sevWarning, s.ID, stale, 0))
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
	c.applyAlerts(ctx, ops)
}
