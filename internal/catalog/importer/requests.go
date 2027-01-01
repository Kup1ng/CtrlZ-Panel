package importer

import (
	"context"
	"encoding/json"
	"errors"
	"slices"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/rules"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/source"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// The kinds of catalog_requests (3.2 item 9) and the codes a failed one carries in `error` (500 characters at most; these are fixed words).
const (
	ReqRebuild      = "rebuild"
	ReqAccept       = "accept"
	ReqReject       = "reject"
	ReqReopen       = "reopen"
	ReqRestore      = "restore"
	ReqCheckDomains = "check_domains"

	errNothingToRestore = rules.RequestNothingToRestore
	errRevisionState    = rules.RequestRevisionState
	errBuildFailed      = rules.RequestBuildFailed
	errBaseMissing      = rules.RequestBaseMissing
	errFilesMissing     = rules.RequestFilesMissing
	errBadRequest       = rules.RequestBadRequest
	errInternal         = rules.RequestInternal
)

// maxRequestsPerStep bounds one pass: the rest wait for the next, which is within 15 s (6.1).
const maxRequestsPerStep = 20

// The params of the requests, as A1's routes write them. `revision` is the id of a catalog_revisions row; for a rebuild, accept_imports are the digests an
// admin took (8.2 item 5, at most 100).
type revisionParams struct {
	Revision string `json:"revision"`
}

type rebuildParams struct {
	AcceptImports []struct {
		Slug       string `json:"slug"`
		RowsSHA256 string `json:"rows_sha256"`
	} `json:"accept_imports"`
}

// runRequests answers the queued requests of the admin, oldest first, each in transactions of its own (6.1: within 15 s of its row).
func (c *Catalog) runRequests(ctx context.Context) error {
	for i := 0; i < maxRequestsPerStep; i++ {
		var req store.CatalogRequest
		var found bool
		if err := c.do(ctx, func(tx Tx) (err error) { req, found, err = tx.CatalogRequestTake(); return err }); err != nil {
			return err
		}
		if !found {
			return nil
		}
		code, err := c.handle(ctx, req)
		if err != nil && ctx.Err() != nil {
			return err // the lease ended in the middle: the row stays `running` and the next start fails it as interrupted
		}
		if err != nil {
			code = errInternal
		}
		state := "done"
		var ec *string
		if code != "" {
			state = "failed"
			ec = &code
		}
		if err := c.do(ctx, func(tx Tx) error {
			_, err := tx.CatalogRequestFinish(req.ID, state, ec)
			return err
		}); err != nil {
			return err
		}
	}
	return nil
}

// handle runs one request and returns the code of a refusal ("" for done). An error is a failure of the machinery.
func (c *Catalog) handle(ctx context.Context, req store.CatalogRequest) (string, error) {
	// An owed restore comes before every request (6.5).
	if _, _, err := c.runOwedRestore(ctx, false); err != nil {
		return "", err
	}
	switch req.Kind {
	case ReqRebuild:
		var p rebuildParams
		if json.Unmarshal(req.Params, &p) != nil || len(p.AcceptImports) > 100 {
			return errBadRequest, nil
		}
		take := map[string]string{}
		for _, a := range p.AcceptImports {
			take[a.Slug] = a.RowsSHA256
		}
		res, _, err := c.maybeBuild(ctx, buildPlan{trigger: TriggerAdmin, force: true, take: take})
		return buildCode(res), err
	case ReqRestore:
		var p restoreParams
		if json.Unmarshal(req.Params, &p) != nil {
			return errBadRequest, nil
		}
		res, _, err := c.restore(ctx, p, req.RequestedBy)
		switch {
		case errors.Is(err, ErrNothingToRestore):
			return errNothingToRestore, nil
		case errors.Is(err, ErrRevisionState):
			return errRevisionState, nil
		}
		return buildCode(res), err
	case ReqAccept, ReqReject, ReqReopen:
		var p revisionParams
		id, perr := uuid.Parse("")
		if json.Unmarshal(req.Params, &p) == nil {
			id, perr = uuid.Parse(p.Revision)
		}
		if perr != nil {
			return errBadRequest, nil
		}
		return c.decideRevision(ctx, req.Kind, id, req.RequestedBy)
	case ReqCheckDomains:
		// The checks last up to an hour and run on the loop of RunChecks, outside the update engine's lease. The request asks it to run now and is done when
		// a run is under way; it fails when none began (no resolver, the lease is another worker's), so the page never says the checks ran when they did not.
		if !c.askChecks(ctx) {
			return errInternal, nil
		}
		return "", nil
	}
	return errBadRequest, nil
}

func buildCode(r buildResult) string {
	switch r {
	case builtFailed:
		return errBuildFailed
	case builtBaseMissing:
		return errBaseMissing
	case builtFilesMissing:
		return errFilesMissing
	}
	return ""
}

// decideRevision is accept, reject and reopen of 6.3. by is the admin who asked; a revision a person accepts has `decided_by` set, which waives S11's
// comparison and the two runs of 9.1 item 4 for that revision.
func (c *Catalog) decideRevision(ctx context.Context, kind string, id, by uuid.UUID) (string, error) {
	var rev store.CatalogRevision
	var found bool
	if err := c.do(ctx, func(tx Tx) (err error) { rev, found, err = tx.CatalogRevisionGet(id); return err }); err != nil {
		return "", err
	}
	if !found {
		return errRevisionState, nil
	}
	src, ok := c.cfg.Reg.Get(rev.SourceID)
	if !ok {
		return errRevisionState, nil
	}
	if src.Class == source.ClassGeoIP {
		return c.decideGeoip(ctx, kind, id, by)
	}
	switch kind {
	case ReqReject:
		if rev.State != revHeld {
			return errRevisionState, nil
		}
		if err := c.do(ctx, func(tx Tx) error {
			_, err := tx.CatalogRevisionSetState(rev.ID, revRejected, rev.Reasons, by)
			return err
		}); err != nil {
			return "", err
		}
		c.dropRaw(ctx, src, rev.SHA256)
		c.syncAlerts(ctx)
		return "", nil
	case ReqReopen:
		if rev.State != revRejected {
			return errRevisionState, nil
		}
		// The row goes and the validator is cleared (for a cut, the export's), so the next run or bundle brings the content through every check (6.3).
		return "", c.do(ctx, func(tx Tx) error {
			if _, err := tx.CatalogRevisionDelete(rev.ID); err != nil {
				return err
			}
			return tx.CatalogSourceEtagClear(etagOwner(src))
		})
	}
	// accept
	if rev.State != revHeld {
		return errRevisionState, nil
	}
	if err := c.acceptHeld(ctx, rev, by); err != nil {
		return "", err
	}
	if src.ID == sourceBase {
		if err := c.afterBaseAccepted(ctx, rev); err != nil {
			return "", err
		}
	}
	res, _, err := c.maybeBuild(ctx, buildPlan{trigger: TriggerAdmin})
	c.syncAlerts(ctx)
	if res == builtFailed {
		return errBuildFailed, err
	}
	return "", err
}

// acceptHeld makes a held revision accepted by a person. When its reasons are exactly `licence`, every other held revision whose reasons are exactly
// that, with the same licence text, is accepted with it, and gets no decided_by (5.5).
func (c *Catalog) acceptHeld(ctx context.Context, rev store.CatalogRevision, by uuid.UUID) error {
	return c.do(ctx, func(tx Tx) error {
		targets := []struct {
			r  store.CatalogRevision
			by uuid.UUID
		}{{rev, by}}
		if slices.Equal(rev.Reasons, []string{reasonLicence}) && rev.LicenceText != nil {
			held, err := tx.CatalogRevisionsByState(revHeld, 500)
			if err != nil {
				return err
			}
			for _, h := range held {
				// Only the geoip class is left out: a geoip month held for the same legalcode text is released by its own importer and must not be
				// marked accepted here (it has no active rows from this code, and demote would turn the month the nodes use into `previous`).
				// Filters and services still go together (5.5). The class is known by the source's id as well as by the registry, because a
				// release may drop dbip from sources.yaml while a month is held; decideRevision refuses a decision on such a revision for the same
				// reason, so the cascade must not be the one way to reach it.
				if hs, ok := c.cfg.Reg.Get(h.SourceID); h.SourceID == source.GeoIPSourceID || (ok && hs.Class == source.ClassGeoIP) {
					continue
				}
				if h.ID != rev.ID && slices.Equal(h.Reasons, []string{reasonLicence}) && h.LicenceText != nil && *h.LicenceText == *rev.LicenceText {
					targets = append(targets, struct {
						r  store.CatalogRevision
						by uuid.UUID
					}{h, uuid.Nil})
				}
			}
		}
		for _, t := range targets {
			cur, err := tx.CatalogRevisionsOf(t.r.SourceID, 50)
			if err != nil {
				return err
			}
			leaves := parseCounts(t.r.Counts).Added
			for _, o := range cur {
				if o.State == revAccepted {
					if err := demote(tx, o, leaves); err != nil {
						return err
					}
				}
			}
			if _, err := tx.CatalogRevisionSetState(t.r.ID, revAccepted, nil, t.by); err != nil {
				return err
			}
		}
		return nil
	})
}

// afterBaseAccepted makes the revisions of the own cuts of a base a person accepted, which a bundle's pass makes for one that nothing held.
func (c *Catalog) afterBaseAccepted(ctx context.Context, rev store.CatalogRevision) error {
	var body []byte
	if err := c.do(ctx, func(tx Tx) (err error) { body, _, err = tx.CatalogRevisionBody(rev.ID); return err }); err != nil {
		return err
	}
	b, err := parseBase(body)
	if err != nil {
		return nil // a base that does not read was held for it and cannot have been accepted by the page
	}
	_, err = c.acceptOwnCuts(ctx, b.Files, rev.SHA256, originBundle, nil)
	return err
}
