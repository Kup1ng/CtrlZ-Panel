package importer

import (
	"context"
	"errors"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/updates"
)

// GeoipDecider is what a held revision of a source of class geoip needs from the person's accept and reject (p6-catalog 10.2.1 item 9). A geoip
// revision is three files and three geoip_versions rows, a signed bundle and active.json, which only the geoip importer knows how to release, so the
// catalogue's own acceptHeld and dropRaw must never touch it: acceptHeld would mark the revision accepted and leave the rows inactive, so the nodes
// would keep last month's data while the page said otherwise. The worker fills this from the geoip importer (SetGeoipDecider); it is an interface
// here so that this package does not import the geoip one.
//
// An implementation answers ErrRevisionState for a revision that is not a held revision of the geoip source.
type GeoipDecider interface {
	Accept(ctx context.Context, id, by uuid.UUID) (updates.Result, error)
	Reject(ctx context.Context, id, by uuid.UUID) error
}

// SetGeoipDecider registers the decider of the geoip class. It is called once, while the worker is being built, before the engine runs. Without
// one, every accept, reject and reopen of a geoip revision is answered revision_state and nothing is touched.
func (c *Catalog) SetGeoipDecider(d GeoipDecider) { c.geoip = d }

// decideGeoip answers an accept, reject or reopen of a revision of a geoip source. Reopen is not built for this class (10.2.1 item 9): the revision
// row cannot go while its geoip_versions rows still name it, and a rejected month is replaced by the next one.
func (c *Catalog) decideGeoip(ctx context.Context, kind string, id, by uuid.UUID) (string, error) {
	if c.geoip == nil || (kind != ReqAccept && kind != ReqReject) {
		return errRevisionState, nil
	}
	if kind == ReqReject {
		return refusalOf(c.geoip.Reject(ctx, id, by))
	}
	res, err := c.geoip.Accept(ctx, id, by)
	if code, err := refusalOf(err); err != nil || code != "" {
		return code, err
	}
	if res.Outcome() == updates.OutcomeFailed {
		if res.Code() == updates.CodeFilesMissing {
			return errFilesMissing, nil
		}
		return errBuildFailed, nil // the revision is accepted and active; the signed bundle could not be published, and the next pass repeats it
	}
	return "", nil
}

// refusalOf turns the decider's answer of a revision in the wrong state into the code of the request, and passes any other error on as the
// machinery's.
func refusalOf(err error) (string, error) {
	if err == nil {
		return "", nil
	}
	if errors.Is(err, ErrRevisionState) {
		return errRevisionState, nil
	}
	return "", err
}
