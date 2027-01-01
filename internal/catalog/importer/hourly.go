package importer

import (
	"context"
	"encoding/hex"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

const (
	hourly = time.Hour
	// interruptedAge is above the 15 minutes of a build (6.4): a running request older than this belongs to a worker that died.
	interruptedAge = 20 * time.Minute
	// The retentions of 3.3, 6.3 and 6.5.
	retiredKeep  = 24 * time.Hour
	rejectedKeep = 90 * 24 * time.Hour
	rejectedMin  = 10
	requestsKeep = 90 * 24 * time.Hour
	versionsDue  = 200
	// baseRetryEvery is how long ensureBase waits after a failed try of the base directory.
	baseRetryEvery = time.Minute
)

// stepper adapts the Catalog to updates.Stepper.
type stepper struct{ c *Catalog }

// Step is one beat: the requests of the admin, and once an hour the housekeeping (6.1, 6.5, 3.3).
func (s stepper) Step(ctx context.Context) error {
	c := s.c
	first := c.lastHourly.Load() == 0
	if err := c.prepare(ctx); err != nil {
		return err
	}
	if first {
		// The worker that has just taken the lease has no request running of its own: whatever is `running` belongs to one that died (3.2, M1).
		if err := c.do(ctx, func(tx Tx) error { _, err := tx.CatalogRequestsInterrupted(0); return err }); err != nil {
			return err
		}
	}
	if _, _, err := c.runOwedRestore(ctx, false); err != nil {
		return err
	}
	if err := c.runRequests(ctx); err != nil {
		return err
	}
	now := c.cfg.Now()
	if !first && now.Sub(time.Unix(0, c.lastHourly.Load())) < hourly {
		return nil
	}
	c.lastHourly.Store(now.UnixNano())
	return c.hourly(ctx, first)
}

// hourly is the step of 3.3, 6.3, 6.5 and 6.6: the build whose inputs changed without a run (a source that crossed its age), the retention of versions,
// revisions and files, the sweep of old requests and the alerts. The daily domain checks are not part of it: they last up to an hour, and a step that long
// would hold the update engine's lease and every other class behind it, so RunChecks runs them on a loop of their own (8.5).
func (c *Catalog) hourly(ctx context.Context, first bool) error {
	if !first {
		if err := c.do(ctx, func(tx Tx) error { _, err := tx.CatalogRequestsInterrupted(interruptedAge); return err }); err != nil {
			return err
		}
	}
	// A source whose accepted revision lost a raw file loses its validator, so the next run brings the body again (3.3).
	if err := c.forgetEtagsOfMissingFiles(ctx); err != nil {
		return err
	}
	if _, _, err := c.maybeBuild(ctx, buildPlan{trigger: TriggerSchedule}); err != nil {
		return err
	}
	if err := c.rebuildMissingTables(ctx); err != nil {
		return err
	}
	if err := c.purgeVersions(ctx); err != nil {
		return err
	}
	if err := c.pruneRevisions(ctx); err != nil {
		return err
	}
	if err := c.sweepFiles(ctx); err != nil {
		return err
	}
	var now time.Time
	if err := c.do(ctx, func(tx Tx) (err error) { now, err = tx.CatalogNow(); return err }); err != nil {
		return err
	}
	if err := c.cfg.DB.SweepRequests(ctx, now.Add(-requestsKeep)); err != nil {
		return err
	}
	c.syncAlerts(ctx)
	return nil
}

// ensureSources makes the row of every source of the registry and turns off the rows of sources the registry no longer has (3.2 item 1).
func (c *Catalog) ensureSources(ctx context.Context) error {
	if c.ensured.Load() {
		return nil
	}
	var ids []string
	for _, s := range c.cfg.Reg.Sources() {
		ids = append(ids, s.ID)
	}
	err := c.do(ctx, func(tx Tx) error {
		for _, s := range c.cfg.Reg.Sources() {
			if err := tx.CatalogSourceEnsure(s.ID, string(s.Class)); err != nil {
				return err
			}
		}
		_, err := tx.CatalogSourcesOff(ids)
		return err
	})
	if err == nil {
		c.ensured.Store(true)
	}
	return err
}

// ensureBase is D100: when the base was never offered (no revision of the source `base` at all), the files of the configured directory are taken through
// 8.1 like a bundle's, so the first release is made from the base alone, with every remote source off or not fetched yet.
//
// The directory counts as looked at only once its files were taken or a revision of the base exists. A try that fails (the database was busy, the mount
// was not ready at the first beat) is made again, at most once a minute, because a flag set before the try would leave the first release undone until the
// process restarted.
func (c *Catalog) ensureBase(ctx context.Context) error {
	if c.cfg.BaseDir == nil || c.baseTried.Load() {
		return nil
	}
	if at := c.baseRetryAt.Load(); at != 0 && c.cfg.Now().UnixNano() < at {
		return nil
	}
	var any bool
	if err := c.do(ctx, func(tx Tx) error {
		rs, err := tx.CatalogRevisionsOf(sourceBase, 1)
		any = len(rs) > 0
		return err
	}); err != nil {
		c.baseRetryAt.Store(c.cfg.Now().Add(baseRetryEvery).UnixNano())
		return err
	}
	if any {
		c.baseTried.Store(true)
		return nil
	}
	out, err := c.acceptBaseFS(ctx, c.cfg.BaseDir, originBundle, nil)
	if err != nil || out.failed > 0 {
		c.baseRetryAt.Store(c.cfg.Now().Add(baseRetryEvery).UnixNano())
		return err
	}
	c.baseTried.Store(true)
	return nil
}

func (c *Catalog) forgetEtagsOfMissingFiles(ctx context.Context) error {
	s, err := c.snapshot(ctx)
	if err != nil {
		return err
	}
	for _, id := range c.missingFiles(s) {
		row := s.sources[id]
		if row.ETag == nil {
			continue
		}
		if err := c.do(ctx, func(tx Tx) error { return tx.CatalogSourceEtagClear(id) }); err != nil {
			return err
		}
	}
	return nil
}

// rebuildMissingTables: a `current` version with a missing table raises `catalog_build_failed` and is built again (3.3).
func (c *Catalog) rebuildMissingTables(ctx context.Context) error {
	var vs []store.CatalogVersion
	var tables []store.CatalogFilterTable
	var files []store.CatalogFile
	if err := c.do(ctx, func(tx Tx) (err error) {
		if vs, err = versionWindow(tx, 5); err != nil {
			return err
		}
		cur := currentVersion(vs)
		if cur == nil {
			return nil
		}
		if tables, err = tx.CatalogTablesOf(cur.Version); err != nil {
			return err
		}
		files, err = tx.CatalogFilesOf(cur.Version)
		return err
	}); err != nil {
		return err
	}
	missing := false
	for _, t := range tables {
		missing = missing || !c.cfg.Disk.HasTable(t.Hash, t.Size)
	}
	for _, f := range files {
		missing = missing || !c.cfg.Disk.HasTable(f.Hash, f.Size)
	}
	if !missing {
		return nil
	}
	c.raiseBuildFailed(ctx)
	_, _, err := c.maybeBuild(ctx, buildPlan{trigger: TriggerSchedule, force: true})
	return err
}

// purgeVersions is the hourly step of 6.5: it stamps `retired_at` on a failed version that has none, deletes 24 hours after it the rows of tables, files,
// rewrites and common domains of a retired or failed one, and drops the version row after 90 days.
func (c *Catalog) purgeVersions(ctx context.Context) error {
	var due []store.CatalogDue
	var now time.Time
	if err := c.do(ctx, func(tx Tx) (err error) {
		if now, err = tx.CatalogNow(); err != nil {
			return err
		}
		due, err = tx.CatalogVersionsDue(versionsDue)
		return err
	}); err != nil {
		return err
	}
	for _, d := range due {
		err := c.do(ctx, func(tx Tx) error {
			if d.RetiredAt == nil {
				return tx.CatalogVersionStampFailed(d.Version)
			}
			if now.Sub(*d.RetiredAt) >= retiredKeep {
				if err := tx.CatalogVersionPurge(d.Version); err != nil {
					return err
				}
			}
			if now.Sub(*d.RetiredAt) >= 90*24*time.Hour {
				return tx.CatalogVersionDrop(d.Version)
			}
			return nil
		})
		if err != nil {
			return err
		}
	}
	return nil
}

// pruneRevisions deletes the revisions 6.3 lets go: of the `previous` ones the newest stays and any that the inputs of the `current` or `previous` version
// name; a rejected one after 90 days, the newest 10 of a source staying. The raw files go with the rows.
func (c *Catalog) pruneRevisions(ctx context.Context) error {
	var vs []store.CatalogVersion
	var srcs []store.CatalogSource
	var now time.Time
	if err := c.do(ctx, func(tx Tx) (err error) {
		if now, err = tx.CatalogNow(); err != nil {
			return err
		}
		if vs, err = versionWindow(tx, 5); err != nil {
			return err
		}
		srcs, err = tx.CatalogSources()
		return err
	}); err != nil {
		return err
	}
	named := map[string]bool{}
	for _, v := range vs {
		if v.State == stateCurrent || v.State == statePrevious {
			for id, sha := range docOf(v).Sources {
				named[id+"/"+sha] = true
			}
		}
	}
	for _, s := range srcs {
		if !isCatalogClass(s.Class) {
			continue
		}
		src, ok := c.cfg.Reg.Get(s.ID)
		if !ok {
			continue
		}
		var rs []store.CatalogRevision
		if err := c.do(ctx, func(tx Tx) (err error) { rs, err = tx.CatalogRevisionsOf(s.ID, 200); return err }); err != nil {
			return err
		}
		var del []store.CatalogRevision
		keptPrev, rejected := false, 0
		for _, r := range rs { // newest first
			switch r.State {
			case revPrevious:
				if !keptPrev {
					keptPrev = true
					continue
				}
				if !named[s.ID+"/"+hex.EncodeToString(r.SHA256)] {
					del = append(del, r)
				}
			case revRejected:
				rejected++
				at := r.FetchedAt
				if r.DecidedAt != nil {
					at = *r.DecidedAt
				}
				if rejected > rejectedMin && now.Sub(at) >= rejectedKeep {
					del = append(del, r)
				}
			}
		}
		if len(del) == 0 {
			continue
		}
		if err := c.do(ctx, func(tx Tx) error {
			for _, r := range del {
				if _, err := tx.CatalogRevisionDelete(r.ID); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			return err
		}
		for _, r := range del {
			c.dropRaw(ctx, src, r.SHA256)
		}
	}
	return nil
}

// sweepFiles deletes the files that no row names (3.3): raw directories of no revision, table files of no version. Rows hold the grace, so a restart
// shortens none.
func (c *Catalog) sweepFiles(ctx context.Context) error {
	var srcs []store.CatalogSource
	revKeys := map[RawKey]bool{}
	tableHashes := map[string]bool{}
	if err := c.do(ctx, func(tx Tx) (err error) {
		if srcs, err = tx.CatalogSources(); err != nil {
			return err
		}
		for _, s := range srcs {
			src, ok := c.cfg.Reg.Get(s.ID)
			if !ok || !c.ownsFiles(src) {
				continue
			}
			rs, err := tx.CatalogRevisionsOf(s.ID, 500)
			if err != nil {
				return err
			}
			for _, r := range rs {
				revKeys[RawKey{Dir: c.filesDir(src), SHA: hex.EncodeToString(r.SHA256)}] = true
			}
		}
		vs, err := tx.CatalogVersionList(versionsDue)
		if err != nil {
			return err
		}
		for _, v := range vs {
			ts, err := tx.CatalogTablesOf(v.Version)
			if err != nil {
				return err
			}
			for _, t := range ts {
				tableHashes[hex.EncodeToString(t.Hash)] = true
			}
			fs, err := tx.CatalogFilesOf(v.Version)
			if err != nil {
				return err
			}
			for _, f := range fs {
				tableHashes[hex.EncodeToString(f.Hash)] = true
			}
		}
		return nil
	}); err != nil {
		return err
	}
	raw, err := c.cfg.Disk.ListRaw()
	if err != nil {
		return err
	}
	for _, k := range raw {
		if !revKeys[k] {
			_ = c.cfg.Disk.RemoveRawKey(k)
		}
	}
	tabs, err := c.cfg.Disk.ListTables()
	if err != nil {
		return err
	}
	for _, t := range tabs {
		if !tableHashes[t] {
			_ = c.cfg.Disk.RemoveTable(t)
		}
	}
	return nil
}
