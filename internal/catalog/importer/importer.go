package importer

import (
	"context"
	"io/fs"
	"time"

	"github.com/google/uuid"

	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"

	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/fetcher"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/source"
	"github.com/Kup1ng/CtrlZ-Panel/internal/updates"
)

// baseDirName is the directory of a services bundle that holds the base (8.1).
const baseDirName = "base"

// Importer is the updates.Importer of one of the two classes that build the catalogue (6.1). The two share one Catalog: they accept different sources,
// but the build reads both classes' accepted revisions, so either one's import can release a version.
func (c *Catalog) Importer(class source.Class) updates.Importer {
	k := signv1.Kind_KIND_FILTERS
	if class == source.ClassServices {
		k = signv1.Kind_KIND_SERVICES
	}
	return &classImporter{c: c, class: class, kind: k}
}

// Stepper is the worker's beat for the requests and the hourly step (updates.Stepper).
func (c *Catalog) Stepper() updates.Stepper { return stepper{c} }

// FetchState is the fetcher's view of the store (fetcher.State).
func (c *Catalog) FetchState() fetcher.State { return fetchState{c} }

type classImporter struct {
	c     *Catalog
	class source.Class
	kind  updates.Kind
}

func (i *classImporter) Kind() updates.Kind { return i.kind }

// Import takes one directory (6.1): an owed restore first, then each source through 6.2 and 6.3 in transactions of its own, then a build and a release when
// the inputs differ from the current version's. The directory is what the class's fetch function wrote, or the files of a bundle.
func (i *classImporter) Import(ctx context.Context, files fs.FS, m *updates.Manifest, origin updates.Origin) (updates.Result, error) {
	c := i.c
	if err := c.prepare(ctx); err != nil {
		return updates.Result{}, err
	}
	if _, _, err := c.runOwedRestore(ctx, false); err != nil {
		return updates.Result{}, err
	}
	mf, err := fetcher.ReadManifest(files, c.cfg.Reg, i.class)
	if err != nil {
		return updates.Failed(updates.CodeBadFile), nil
	}
	if origin == updates.OriginOnline && len(mf.Sources) == 0 {
		// A run that asked no source says so before it gets here (p6-ops 6.7). An empty directory that arrives all the same is a fault
		// of the fetch function, and answered "unchanged" it would be recorded as a good fetch. A bundle may list no source: a
		// services bundle can carry the base alone.
		return updates.Failed(updates.CodeImportFailed), nil
	}
	org, trigger := originOnline, TriggerSchedule
	var contentAt *time.Time
	if origin != updates.OriginOnline {
		org, trigger = originBundle, TriggerBundle
		if m != nil && m.GetCreatedAt() > 0 {
			t := time.Unix(m.GetCreatedAt(), 0).UTC()
			contentAt = &t
		}
	}
	var out outcome
	if i.class == source.ClassServices {
		if sub, err := fs.Sub(files, baseDirName); err == nil {
			if st, err := fs.Stat(files, baseDirName); err == nil && st.IsDir() {
				o, err := c.acceptBaseFS(ctx, sub, org, contentAt)
				if err != nil {
					return updates.Result{}, err
				}
				out.merge(o)
			}
		}
	}
	o, err := c.acceptDir(ctx, files, mf, org, contentAt)
	if err != nil {
		return updates.Result{}, err
	}
	out.merge(o)
	return c.finish(ctx, out, trigger)
}

// finish builds when the inputs differ and answers as 6.1 says: activated{version}, unchanged, held when a revision waits and nothing else changed,
// failed.
func (c *Catalog) finish(ctx context.Context, out outcome, trigger string) (updates.Result, error) {
	res, version, err := c.maybeBuild(ctx, buildPlan{trigger: trigger})
	if err != nil {
		return updates.Result{}, err
	}
	c.syncAlerts(ctx)
	switch res {
	case builtReleased:
		return updates.Activated(uint64(version)), nil
	case builtFailed:
		return updates.Failed(updates.CodeImportFailed), nil
	case builtFilesMissing:
		return updates.Failed(updates.CodeFilesMissing), nil
	case builtBaseMissing:
		return updates.Held("base_missing"), nil
	}
	if len(out.held) > 0 {
		return updates.Held(out.reason), nil
	}
	if out.failed > 0 && len(out.accepted) == 0 && out.code != "" {
		return updates.Failed(out.code), nil
	}
	return updates.Unchanged(), nil
}

// Rollback is OPS's `:rollback` (6.5): on filters it is the restore of the pair `previous` and `current`; on services it changes nothing and answers
// `held`, which leads the admin to the page where a person puts the base or an import back.
func (i *classImporter) Rollback(ctx context.Context) (updates.Result, error) {
	if i.class != source.ClassFilters {
		return updates.Held("restore_by_person"), nil
	}
	c := i.c
	if err := c.prepare(ctx); err != nil {
		return updates.Result{}, err
	}
	// A restore that is owed is paid first (6.5). When it releases, it is the undo this call asks for: running the restore of the pair after it would put
	// the bad version back.
	// Marked as the pair's: a worker that stops before it writes the answer leaves only the version to say the filters did go back.
	if paid, v, err := c.runOwedRestore(ctx, true); err != nil {
		return updates.Result{}, err
	} else if paid {
		c.syncAlerts(ctx)
		return updates.Activated(uint64(v)), nil
	}
	res, version, err := c.restore(ctx, restoreParams{}, uuid.Nil)
	switch {
	case err == ErrNothingToRestore:
		return updates.Held("nothing_to_restore"), nil
	case err != nil:
		return updates.Result{}, err
	}
	c.syncAlerts(ctx)
	switch res {
	case builtReleased:
		return updates.Activated(uint64(version)), nil
	case builtFailed, builtBaseMissing:
		return updates.Failed(updates.CodeImportFailed), nil
	case builtFilesMissing:
		return updates.Failed(updates.CodeFilesMissing), nil
	}
	// A forced build answers nothing else; an `ok` for a restore that built nothing would tell the engine the old content is back.
	return updates.Unchanged(), nil
}

// prepare is what every entry does first: the registry's rows, a staged row left by a crash, and the base of D100 when none was ever offered.
func (c *Catalog) prepare(ctx context.Context) error {
	if err := c.ensureSources(ctx); err != nil {
		return err
	}
	if err := c.recoverStaged(ctx); err != nil {
		return err
	}
	return c.ensureBase(ctx)
}
