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
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/rules"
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
	return c.markFailing(ctx, row, rules.SourceBadFile)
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
	var oldBody []byte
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
		// The accepted base is read for the comparison a later base is held with (8.1).
		for _, r := range revs {
			if r.State == revAccepted && !bytes.Equal(r.SHA256, sha) {
				if oldBody, _, err = tx.CatalogRevisionBody(r.ID); err != nil {
					return err
				}
			}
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
	// A bundle made before the base's last good fetch must not move last_success_at back, as for any other source (decide, 13; CB1-r1-4).
	moves := !(origin == originBundle && contentAt != nil && row.LastSuccessAt != nil && contentAt.Before(*row.LastSuccessAt))
	if same != nil {
		switch same.State {
		case revAccepted:
			// The files of the own cuts are re-read from the body in the same pass so a cut that was missing is made.
			o, err := c.acceptOwnCuts(ctx, files, sha, origin, contentAt)
			if err != nil {
				return out, err
			}
			out.merge(o)
			return out, c.do(ctx, func(tx Tx) error { return tx.CatalogSourceChecked(sourceBase, stateOK, 0, nil, nil, moves, contentAt) })
		case revHeld, revRejected:
			st := stateOK
			if same.State == revHeld {
				st = stateHeld
			}
			return out, c.do(ctx, func(tx Tx) error { return tx.CatalogSourceChecked(sourceBase, st, 0, nil, nil, moves, contentAt) })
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
	cn := counts{Entries: int64(len(b.Services)), Lines: int64(len(b.NoRedirect))}
	var old *base.Base
	if len(oldBody) > 0 {
		old, _ = parseBase(oldBody)
	}
	if old != nil {
		// The never-proxied rows this base has that the accepted one lacks: what leaves if the accepted one comes back (6.3).
		n := int64(len(addedNoRedirect(old, b)))
		cn.Added = &n
		// The other side of the same number (6.8 item 6): a base has no key set to diff, so Added and Removed are both never-proxied rows, and a
		// base hold answers a number for each. Without Removed the route would answer null beside a sample that names removed_no_redirect.
		m := int64(len(addedNoRedirect(b, old)))
		cn.Removed = &m
	}
	cj, _ := json.Marshal(cn)
	nr.Counts = cj
	// The first base that passes is accepted. Every later one, a different one than the accepted, waits for a person (8.1), whatever the judge said: the
	// S11 floor is waived for a base because a person sees what leaves, so the person has to see it.
	later := slices.ContainsFunc(revs, func(r store.CatalogRevision) bool { return r.State == revAccepted && !bytes.Equal(r.SHA256, sha) })
	if j.Refused() || later {
		nr.State = revHeld
		nr.Reasons = []string{reasonBase}
		// The sample of a held base is the failed lines of the gate, the service slugs that differ from the accepted base (at most 100 of each), the
		// counts of the never-proxied rows, and for each file that differs its added and removed rows, the rewrites first (8.1, S2-r2-1).
		var files []fileSample
		var lines []string
		for _, l := range j.Lines {
			if l.Failed() && (l.Required || l.ID == "limits") {
				lines = append(lines, l.ID)
			}
		}
		smp := map[string]any{"failed_lines": lines}
		if old != nil {
			added, removed := baseServiceDiff(old, b)
			smp["added_services"], smp["removed_services"] = cutList(added, sampleMax), cutList(removed, sampleMax)
			smp["added_no_redirect"] = len(addedNoRedirect(old, b))
			smp["removed_no_redirect"] = len(addedNoRedirect(b, old))
			files = baseFileSamples(old, b)
		}
		nr.Sample = fitSample(smp, files)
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

// addedNoRedirect lists the never-proxied patterns that b has and a lacks.
func addedNoRedirect(a, b *base.Base) []string {
	have := make(map[string]struct{}, len(a.NoRedirect))
	for _, r := range a.NoRedirect {
		have[r.Row.Pattern] = struct{}{}
	}
	var out []string
	for _, r := range b.NoRedirect {
		if _, ok := have[r.Row.Pattern]; !ok {
			out = append(out, r.Row.Pattern)
		}
	}
	return out
}

// baseServiceDiff lists the slugs the new base has and the old one lacks, and the other way, sorted.
func baseServiceDiff(old, next *base.Base) (added, removed []string) {
	set := func(b *base.Base) map[string]struct{} {
		m := make(map[string]struct{}, len(b.Services))
		for _, s := range b.Services {
			m[s.Slug] = struct{}{}
		}
		return m
	}
	o, n := set(old), set(next)
	for s := range n {
		if _, ok := o[s]; !ok {
			added = append(added, s)
		}
	}
	for s := range o {
		if _, ok := n[s]; !ok {
			removed = append(removed, s)
		}
	}
	slices.Sort(added)
	slices.Sort(removed)
	return added, removed
}

func cutList(l []string, n int) []string {
	if len(l) > n {
		return l[:n]
	}
	return l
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
			if merr := c.markFailing(ctx, row, rules.SourceBadFile); merr != nil {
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
