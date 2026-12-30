package importer

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"regexp"
	"slices"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/base"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/build"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/source"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// The triggers of catalog_versions (3.2 item 3).
const (
	TriggerSchedule = "schedule"
	TriggerAdmin    = "admin"
	TriggerBundle   = "bundle"
	TriggerRestore  = "restore"
)

const (
	// buildLimit is the end of a build (T-158: 15 minutes; the target is 3).
	buildLimit = 15 * time.Minute
	// reportBytes is the cap of catalog_versions.report (3.2 item 3).
	reportBytes = 200 << 10

	stateCurrent  = "current"
	statePrevious = "previous"
	stateStaged   = "staged"
	stateFailed   = "failed"
)

// buildResult says what a maybeBuild did.
type buildResult int

const (
	builtNothing buildResult = iota // the inputs are those of the current version (or of the newest failed one): nothing to do
	builtReleased
	builtFailed
	builtBaseMissing
	builtFilesMissing
)

type buildPlan struct {
	trigger string
	// force builds even when the inputs are the same as the current version's (a `rebuild` request, 6.1).
	force bool
	take  map[string]string
	// swap is a restore (6.5): the sources it puts back. maybeBuild checks the build against the state they would give, and changes their rows in the
	// transaction that stages the version, so a restore that cannot build changes nothing and one that can has its rows and its version together. by is the
	// admin who asked for it, the nil UUID when the worker runs it by itself.
	swap []restoreRev
	by   uuid.UUID
	// owed marks the restore that 6.5 owes after a compensation (a crashed one is owed once more: see owed). The version that is current already has the sources the rows
	// are put back to, so a build that fails keeps those rows: undoing them would make the failed version's content the accepted one again, and the next
	// hourly build would release it (S2-r3-1, S2-r3-3).
	owed bool
}

// maybeBuild computes the inputs of the build, compares them with the current version's and the newest failed one's (6.1), and builds and releases a
// version when they differ. The version it releases is returned.
func (c *Catalog) maybeBuild(ctx context.Context, p buildPlan) (buildResult, int64, error) {
	s, err := c.snapshot(ctx)
	if err != nil {
		return builtNothing, 0, err
	}
	if len(p.swap) > 0 {
		if err := c.viewSwap(ctx, s, p.swap, p.by); err != nil {
			return builtNothing, 0, err
		}
	}
	if len(s.baseBody) == 0 {
		return builtBaseMissing, 0, nil
	}
	if missing := c.missingFiles(s); len(missing) > 0 {
		// 3.3: no build runs until the file is back or the source is off; the alert says so.
		c.raiseBuildFailed(ctx)
		return builtFilesMissing, 0, nil
	}
	doc := c.inputs(s, p.take)
	if !p.force {
		if cur := currentVersion(s.versions); cur != nil && doc.equal(cur.Inputs) {
			return builtNothing, 0, nil
		}
		if f := newestFailed(s.versions); f != nil && doc.equal(f.Inputs) {
			if !crashRetryOwed(f) {
				return builtNothing, 0, nil
			}
			// The retry of a crash is the same build, so it keeps the trigger of the one that died (6.4); a release of it reads as that trigger.
			p.trigger = f.Trigger
		}
	}
	b, err := parseBase(s.baseBody)
	if err != nil {
		return builtFailed, 0, nil
	}
	key := make([]byte, 16)
	if _, err := rand.Read(key); err != nil {
		return builtNothing, 0, err
	}
	undo := p.swap
	if p.owed {
		undo = nil
	}
	var version int64
	if err := c.do(ctx, func(tx Tx) (err error) {
		if err := putBackRows(tx, p.swap, p.by); err != nil {
			return err
		}
		staged := doc
		if !p.owed {
			staged.Swap = swapRecs(p.swap)
		}
		version, err = tx.CatalogVersionStage(key, nil, p.trigger, staged.json())
		return err
	}); err != nil {
		return builtNothing, 0, err
	}
	in := c.buildInput(s, version, key, b, p.take)
	bctx, cancel := context.WithTimeout(ctx, c.cfg.BuildLimit)
	defer cancel()
	start := c.cfg.Now() // a length between two readings of this process: no stored time is compared with it
	out, berr := build.Run(bctx, in)
	took := c.cfg.Now().Sub(start)
	ms := int32(min(took.Milliseconds(), 1<<30))
	// T-158 bounds the whole build. The build looks at its context between the modes and while it reads a list, and not while it writes its last
	// tables, so one that passes its limit there, or is stopped there, comes back as built. It is judged here as well: a build over the limit would
	// otherwise be released, and a stop would leave the staged row for the next start to call a crash.
	over := took > c.cfg.BuildLimit || errors.Is(bctx.Err(), context.DeadlineExceeded)
	if berr == nil {
		switch {
		case ctx.Err() != nil:
			berr = ctx.Err()
		case over:
			berr = context.DeadlineExceeded
		}
	}
	if berr != nil {
		var refused *build.RefusedError
		switch {
		case errors.As(berr, &refused):
			return builtFailed, version, c.failStaged(ctx, version, out, ms, "", undo)
		case ctx.Err() != nil:
			// A clean stop deletes the staged row (6.4); a fresh context, because the caller's has ended. The rows a restore changed go back in the same
			// transaction, so a stop in the middle of a restore leaves the sources of the version that is current (6.5).
			dctx := context.WithoutCancel(ctx)
			_ = c.do(dctx, func(tx Tx) error {
				if err := tx.CatalogStagedDrop(version); err != nil {
					return err
				}
				return undoPutBackRows(tx, undo)
			})
			return builtNothing, 0, ctx.Err()
		default:
			// `build_timeout` tells whoever reads the report that the lists or the host are too slow for the limit, which a fault in a list does
			// not. A build that was only too slow still has its report.
			why := "build_error"
			if over {
				why = "build_timeout"
			}
			return builtFailed, version, c.failStaged(ctx, version, out, ms, why, undo)
		}
	}
	if err := c.recordAndRelease(ctx, s, b, out, version, ms, p.trigger); err != nil {
		return builtNothing, 0, err
	}
	// Only now is the replaced revision of a restore let go: until its replacement is released, the version that stays current still uses it (S2-r2-5).
	c.rejectReplaced(ctx, p.swap)
	if p.owed {
		c.rejectReplaced(ctx, c.replacedByOwed(ctx, s.versions, doc))
	}
	return builtReleased, version, nil
}

func newestFailed(vs []store.CatalogVersion) *store.CatalogVersion {
	for i := range vs { // CatalogVersionList is newest first
		if vs[i].State == stateFailed {
			return &vs[i]
		}
	}
	return nil
}

// crashReport is the report of a version found staged at start (6.4).
type crashReport struct {
	Crashed bool `json:"crashed"`
	Crashes int  `json:"crashes"`
}

// crashRetryOwed says the failed version crashed for the first time: its inputs are built once more with the same trigger (6.4).
func crashRetryOwed(v *store.CatalogVersion) bool {
	var r crashReport
	return json.Unmarshal(v.Report, &r) == nil && r.Crashed && r.Crashes == 1
}

// reportJSON encodes a report within the cap; a report over it keeps only the gate lines and counts, marked truncated (6.3: a cap never fails a run).
func reportJSON(out *build.Output, extra map[string]any) []byte {
	m := map[string]any{}
	if out != nil {
		b, _ := json.Marshal(out.Report)
		_ = json.Unmarshal(b, &m)
	}
	for k, v := range extra {
		m[k] = v
	}
	b, _ := json.Marshal(m)
	if len(b) > reportBytes && out != nil {
		small := map[string]any{"truncated": true, "lines": out.Report.Lines, "categories": out.Report.Categories}
		for k, v := range extra {
			small[k] = v
		}
		b, _ = json.Marshal(small)
	}
	return b
}

// failStaged records the report of a refused build on its staged row and makes the row `failed` (6.4), then raises `catalog_build_failed`. The rows a
// restore put back go back to what they were in the same transaction: a restore that cannot release changes nothing (6.5).
func (c *Catalog) failStaged(ctx context.Context, version int64, out *build.Output, ms int32, why string, undo []restoreRev) error {
	extra := map[string]any{}
	if why != "" {
		extra["error"] = why
	}
	rep := reportJSON(out, extra)
	err := c.do(ctx, func(tx Tx) error {
		if err := tx.CatalogVersionBuilt(version, rep, ms); err != nil {
			return err
		}
		if _, err := tx.CatalogVersionMove(version, stateStaged, stateFailed); err != nil {
			return err
		}
		return undoPutBackRows(tx, undo)
	})
	if err != nil {
		return err
	}
	c.raiseBuildFailed(ctx)
	return nil
}

var publicVersionRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+:-]{0,127}$`)

// recordAndRelease writes the files of a finished build to the staged version, in a transaction of their own, and then releases it in one transaction
// that begins with the lock (6.5). A crash between the two leaves a staged row that the next start fails with `crashed`.
func (c *Catalog) recordAndRelease(ctx context.Context, s *snapshot, b *base.Base, out *build.Output, version int64, ms int32, trigger string) error {
	rep := reportJSON(out, nil)
	if err := c.do(ctx, func(tx Tx) error {
		if err := tx.CatalogVersionBuilt(version, rep, ms); err != nil {
			return err
		}
		for _, t := range out.Filters {
			if err := tx.CatalogFilterTableAdd(version, t.Key.Filter(), t.Key.Mode(), t.Hash, t.Size, int64(t.Entries)); err != nil {
				return err
			}
		}
		for _, f := range []struct {
			kind string
			ref  build.TableRef
		}{{"service", out.Service}, {"category", out.Category}, {"no_redirect", out.NoRedir}} {
			if err := tx.CatalogFileAdd(version, f.kind, f.ref.Hash, f.ref.Size, int64(f.ref.Entries)); err != nil {
				return err
			}
		}
		for _, r := range out.Rewrites {
			if err := tx.CatalogRewriteAdd(version, string(r.Kind), r.Name, r.Target); err != nil {
				return err
			}
		}
		for _, p := range out.Common {
			if err := tx.CatalogCommonDomainAdd(version, p); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		return err
	}
	if err := c.do(ctx, func(tx Tx) error { return c.release(tx, s, b, out, version) }); err != nil {
		return err
	}
	c.afterRelease(ctx, out, trigger)
	return nil
}

// release is the transaction of 6.5. The rows in force are read before the lock (nobody else writes content: the worker is the only writer and runs one
// release at a time), so the job for a change of regions can be the first statement after the lock, as the admin routes do it.
func (c *Catalog) release(tx Tx, s *snapshot, b *base.Base, out *build.Output, version int64) error {
	svcs, err := tx.CatalogServicesAll()
	if err != nil {
		return err
	}
	doms, err := tx.CatalogServiceDomainsAll()
	if err != nil {
		return err
	}
	aliases, err := tx.CatalogAliasesAll()
	if err != nil {
		return err
	}
	prot, err := tx.CatalogProtectedAll()
	if err != nil {
		return err
	}
	deny, err := tx.CatalogDenylistAll()
	if err != nil {
		return err
	}
	nr, err := tx.CatalogNoRedirectAll()
	if err != nil {
		return err
	}
	modes, err := tx.CatalogFilterModesAll()
	if err != nil {
		return err
	}
	filters, err := tx.CatalogFiltersAll()
	if err != nil {
		return err
	}
	over := s.override
	keep := keptServices(s, applySets(b, over.set), over).rows
	desired := desiredServices(out, over, keep)
	sd := diffServices(svcs, desired)

	if _, err := tx.CatalogRelease(version, sd.LocationsChanged); err != nil {
		return err
	}
	built := map[string]bool{}
	for _, d := range desired {
		built[d.Slug] = true
	}
	if err := batches(sd.Upsert, func(p []store.CatalogSvc) error { return tx.CatalogServicesUpsert(version, p) }); err != nil {
		return err
	}
	if err := batches(sd.Deprecate, func(p []string) error { return tx.CatalogServicesDeprecate(version, p) }); err != nil {
		return err
	}
	up, rmS, rmP := diffDomains(doms, desiredDomains(out, keep, doms), built)
	if err := batches(up, tx.CatalogServiceDomainsUpsert); err != nil {
		return err
	}
	for i := 0; i < len(rmS); i += store.MaxCatalogBatch {
		j := min(i+store.MaxCatalogBatch, len(rmS))
		if err := tx.CatalogServiceDomainsRemove(rmS[i:j], rmP[i:j]); err != nil {
			return err
		}
	}
	aup, arm := diffAliases(aliases, desiredAliases(out, over), built)
	if err := batches(aup, tx.CatalogAliasesUpsert); err != nil {
		return err
	}
	if err := batches(arm, tx.CatalogAliasesRemove); err != nil {
		return err
	}
	pup, prm := diffList(prot, desiredList(out.Protected, over.build.ProtectedAdd))
	if err := batches(pup, tx.CatalogProtectedUpsert); err != nil {
		return err
	}
	if err := batches(prm, tx.CatalogProtectedRemove); err != nil {
		return err
	}
	dup, drm := diffList(deny, desiredList(out.Denylist, over.build.DenylistAdd))
	if err := batches(dup, tx.CatalogDenylistUpsert); err != nil {
		return err
	}
	if err := batches(drm, tx.CatalogDenylistRemove); err != nil {
		return err
	}
	nup, nrm := diffNoRedirect(nr, desiredNoRedirect(out, b, nr, c.importsOff(s) || !c.importRunAdvances(s)))
	if err := batches(nup, tx.CatalogNoRedirectUpsert); err != nil {
		return err
	}
	if err := batches(nrm, tx.CatalogNoRedirectRemove); err != nil {
		return err
	}

	// The filter modes take the version and the sources of this build; a filter is unavailable when its default mode (the lowest wire id) has no
	// entry (5.5).
	entries := map[string]int{}
	for _, t := range out.Filters {
		entries[string(t.Key)] = t.Entries
	}
	defaults := map[string]store.CatalogModeRow{}
	for _, m := range modes {
		if d, ok := defaults[m.Filter]; !ok || m.WireID < d.WireID {
			defaults[m.Filter] = m
		}
		key := source.ModeKey(m.Filter + "/" + m.Mode)
		var srcs []string
		for _, id := range c.cfg.Reg.SourcesOf(key) {
			if _, ok := s.accepted[id]; ok {
				srcs = append(srcs, id)
			}
		}
		if srcs == nil {
			srcs = []string{}
		}
		sj, _ := json.Marshal(srcs)
		if err := tx.CatalogFilterModeSet(m.Filter, m.Mode, version, sj); err != nil {
			return err
		}
	}
	for _, f := range filters {
		d, ok := defaults[f.ID]
		if !ok {
			continue
		}
		state := "available"
		if entries[d.Filter+"/"+d.Mode] == 0 {
			state = "unavailable"
		}
		if err := tx.CatalogFilterStateSet(f.ID, state); err != nil {
			return err
		}
	}

	ids := make([]string, 0, len(s.accepted))
	for id, r := range s.accepted {
		v := hex.EncodeToString(r.SHA256[:6])
		if r.UpstreamVersion != nil && publicVersionRE.MatchString(*r.UpstreamVersion) {
			v = *r.UpstreamVersion
		}
		if err := tx.CatalogPublicSourceSet(id, v); err != nil {
			return err
		}
		ids = append(ids, id)
	}
	// The row of a source of the geoip class (DB-IP) is the geoip importer's, not this release's: the prune keeps it (3.2 item 10).
	for _, src := range c.cfg.Reg.Sources() {
		if src.Class == source.ClassGeoIP {
			ids = append(ids, src.ID)
		}
	}
	if err := tx.CatalogPublicSourcesKeep(ids); err != nil {
		return err
	}
	// 7 item 6 and 8.5: a service domain among last month's new names (itself or its registrable name) may have changed owner, and the admin's flag
	// is the only place a person learns of it. It is recorded with the release, so a build that is refused flags nothing. The store takes a hit only
	// for a pattern first seen more than 35 days ago, and every release that still finds the name renews it, which is what "90 days after the last
	// hit" counts from. A hit changes no table and no alert of its own.
	// It is batched and the last write on purpose: the daily domain check writes the same rows and gives up on a lock it waits 10 s for, and the
	// number of hits follows a list somebody else publishes.
	return batches(out.Registered.Services, tx.CatalogDomainsReregistered)
}

// batches calls f over rows in groups of store.MaxCatalogBatch, so one statement never carries more than the store takes.
func batches[T any](rows []T, f func([]T) error) error {
	for i := 0; i < len(rows); i += store.MaxCatalogBatch {
		if err := f(rows[i:min(i+store.MaxCatalogBatch, len(rows))]); err != nil {
			return err
		}
	}
	return nil
}

// unavailableFilters lists the filters the release made unavailable, for the alert of 6.6.
func unavailableFilters(out *build.Output, modes []store.CatalogModeRow) []string {
	entries := map[string]int{}
	for _, t := range out.Filters {
		entries[string(t.Key)] = t.Entries
	}
	defaults := map[string]store.CatalogModeRow{}
	for _, m := range modes {
		if d, ok := defaults[m.Filter]; !ok || m.WireID < d.WireID {
			defaults[m.Filter] = m
		}
	}
	var out2 []string
	for f, d := range defaults {
		if entries[d.Filter+"/"+d.Mode] == 0 {
			out2 = append(out2, f)
		}
	}
	slices.Sort(out2)
	return out2
}
