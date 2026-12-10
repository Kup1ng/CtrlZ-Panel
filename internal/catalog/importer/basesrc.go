package importer

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io/fs"
	"slices"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/base"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/check"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/parse"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// acceptBaseFS takes the files of a base directory (the `base/` of a services bundle, or the configured BaseDir) through 8.1: they become one gzip-less
// tar kept in the `body` of the revision of the source `base`, so the database backup has the base and no sweep loses it.
func (c *Catalog) acceptBaseFS(ctx context.Context, fsys fs.FS, origin string, contentAt *time.Time) (outcome, error) {
	files, err := base.ReadFS(fsys)
	if err != nil {
		return outcome{failed: 1}, c.failBase(ctx)
	}
	return c.acceptBase(ctx, files, origin, contentAt)
}

func (c *Catalog) failBase(ctx context.Context) error {
	var row store.CatalogSource
	if err := c.do(ctx, func(tx Tx) (err error) {
		row, _, err = tx.CatalogSourceGet(sourceBase)
		return err
	}); err != nil {
		return err
	}
	row.ID = sourceBase
	return c.markFailing(ctx, row, "bad_file")
}

// acceptBase judges a parsed base (8.1) and writes its revision. A base that fails a line marked R of 8.7, or the limits of 14, is held with the reason
// `base`; the part of S11 that compares with the current list is waived for a base (the page shows the rows a person would lose).
func (c *Catalog) acceptBase(ctx context.Context, files base.Files, origin string, contentAt *time.Time) (outcome, error) {
	var out outcome
	tar, err := base.WriteTar(files)
	if err != nil {
		return outcome{failed: 1}, c.failBase(ctx)
	}
	b, err := base.Parse(files)
	if err != nil {
		return outcome{failed: 1}, c.failBase(ctx)
	}
	sum := sha256.Sum256(tar)
	sha := sum[:]
	src, ok := c.cfg.Reg.Get(sourceBase)
	if !ok {
		return out, errors.New("importer: the registry has no base source")
	}

	var revs []store.CatalogRevision
	var hist []check.HistoryEntry
	var extra int
	var filters []string
	var row store.CatalogSource
	if err := c.do(ctx, func(tx Tx) error {
		var err error
		if row, _, err = tx.CatalogSourceGet(sourceBase); err != nil {
			return err
		}
		if !row.Enabled && row.ID == "" {
			row.ID = sourceBase
		}
		if revs, err = tx.CatalogRevisionsOf(sourceBase, 50); err != nil {
			return err
		}
		svcs, err := tx.CatalogServicesAll()
		if err != nil {
			return err
		}
		for _, s := range svcs {
			hist = append(hist, check.HistoryEntry{Slug: s.Slug, WireID: uint32(s.WireID)})
		}
		nr, err := tx.CatalogNoRedirectAll()
		if err != nil {
			return err
		}
		for _, r := range nr {
			if r.Origin != string(check.OriginBase) {
				extra++
			}
		}
		fl, err := tx.CatalogFiltersAll()
		if err != nil {
			return err
		}
		for _, f := range fl {
			filters = append(filters, f.ID)
		}
		return nil
	}); err != nil {
		return out, err
	}
	var same *store.CatalogRevision
	for i := range revs {
		if bytes.Equal(revs[i].SHA256, sha) {
			same = &revs[i]
		}
	}
	if same != nil {
		switch same.State {
		case revAccepted:
			// The files of the own cuts are re-read from the body in the same pass so a cut that was missing is made.
			o, err := c.acceptOwnCuts(ctx, files, sha, origin, contentAt)
			if err != nil {
				return out, err
			}
			out.merge(o)
			return out, c.do(ctx, func(tx Tx) error { return tx.CatalogSourceChecked(sourceBase, stateOK, 0, nil, nil, true, contentAt) })
		case revHeld, revRejected:
			st := stateOK
			if same.State == revHeld {
				st = stateHeld
			}
			return out, c.do(ctx, func(tx Tx) error { return tx.CatalogSourceChecked(sourceBase, st, 0, nil, nil, true, contentAt) })
		}
	}
	now := time.Time{}
	if err := c.do(ctx, func(tx Tx) (err error) { now, err = tx.CatalogNow(); return err }); err != nil {
		return out, err
	}
	j := base.Judge(base.JudgeInput{Base: b, History: hist, Now: now, Lab: c.cfg.Lab, ExtraNoRedirect: extra, Filters: filters})
	nr := store.CatalogRevisionNew{
		SourceID: sourceBase, SHA256: sha, Bytes: int64(len(tar)), Origin: origin, State: revAccepted, Body: tar, FetchedAt: contentAt,
	}
	cj, _ := json.Marshal(counts{Entries: int64(len(b.Services)), Lines: int64(len(b.NoRedirect))})
	nr.Counts = cj
	if j.Refused() {
		nr.State = revHeld
		nr.Reasons = []string{reasonBase}
		// The sample of a held base is the failed lines of the gate: ids and counts, never a domain.
		var lines []string
		for _, l := range j.Lines {
			if l.Failed() && (l.Required || l.ID == "limits") {
				lines = append(lines, l.ID)
			}
		}
		sj, _ := json.Marshal(map[string]any{"failed_lines": lines})
		nr.Sample = sj
	}
	o, err := c.install(ctx, src, nr, same, nil, contentAt)
	if err != nil {
		return out, err
	}
	out.merge(o)
	if nr.State == revAccepted {
		o, err := c.acceptOwnCuts(ctx, files, sha, origin, contentAt)
		if err != nil {
			return out, err
		}
		out.merge(o)
	}
	return out, nil
}

// acceptOwnCuts makes the revisions of the sources `own/<x>`, the cuts of the base (5.2): each reads one file of it. They have their own checks and
// hold, and their revision takes the base's digest, since nothing else says which base they belong to.
func (c *Catalog) acceptOwnCuts(ctx context.Context, files base.Files, baseSHA []byte, origin string, contentAt *time.Time) (outcome, error) {
	var out outcome
	for _, src := range c.cfg.Reg.Sources() {
		if src.Cut == nil || src.Cut.File == "" || src.Cut.From != sourceBase {
			continue
		}
		data, ok := files[src.Cut.File]
		if !ok {
			continue
		}
		var key [16]byte
		if _, err := rand.Read(key[:]); err != nil {
			return out, err
		}
		sc := &scanned{same: true, sha: baseSHA}
		st, err := parse.Parse(ctx, bytes.NewReader(data), parse.SpecFor(src), func(e *parse.Entry) error {
			sc.keys = append(sc.keys, e.Key(&key))
			return nil
		})
		if err != nil {
			// A cut whose file does not read keeps its accepted revision and fails alone.
			var row store.CatalogSource
			if gerr := c.do(ctx, func(tx Tx) (e error) { row, _, e = tx.CatalogSourceGet(src.ID); return e }); gerr != nil {
				return out, gerr
			}
			row.ID = src.ID
			out.failed++
			if merr := c.markFailing(ctx, row, "bad_file"); merr != nil {
				return out, merr
			}
			continue
		}
		sc.stats = *st
		sc.bytes = st.Bytes
		slices.Sort(sc.keys)
		sc.keys = slices.Compact(sc.keys)
		if len(sc.keys) == 0 {
			continue // an empty own file is a base whose cut has nothing yet, not a source to fail (the registry's `expect` holds the first one)
		}
		var enabled bool
		if err := c.do(ctx, func(tx Tx) error {
			r, found, err := tx.CatalogSourceGet(src.ID)
			enabled = found && r.Enabled
			return err
		}); err != nil {
			return out, err
		}
		if !enabled {
			continue
		}
		k := key
		o, err := c.decide(ctx, decideIn{src: src, sc: sc, origin: origin, contentAt: contentAt, key: k[:]})
		if err != nil {
			return out, err
		}
		out.merge(o)
	}
	return out, nil
}
