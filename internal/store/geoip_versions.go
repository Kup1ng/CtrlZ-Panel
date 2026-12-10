package store

import (
	"errors"
	"time"

	"github.com/google/uuid"
)

// The rows of geoip_versions (migration 0121 adds the revision a version came from and the build epoch of its file, p6-catalog 3.2 item 10, 10.1). The
// worker is the one writer; the hub, the admin and the compiler read. A version is added inactive, and activating one makes it the only active row of its
// kind (the partial unique index geoip_versions_active_uq).

// GeoipVersion is a row of geoip_versions.
type GeoipVersion struct {
	ID         uuid.UUID
	Kind       string // country, asn or city
	Version    string
	SHA256     []byte
	Active     bool
	RevisionID uuid.UUID // the nil uuid: a row made before migration 0121
	BuildEpoch *time.Time
}

const qGeoipVersionAdd = `INSERT INTO ctrlz.geoip_versions (kind, version, sha256, revision_id, build_epoch) VALUES ($1, $2, $3, $4, $5) RETURNING id`

// GeoipVersionAdd records a built file, not yet active (worker). revision is the accepted DB-IP revision it came from, or the nil uuid.
func (g GlobalTx) GeoipVersionAdd(kind, version string, sha256 []byte, revision uuid.UUID, buildEpoch *time.Time) (uuid.UUID, error) {
	var id uuid.UUID
	err := g.tx.QueryRow(g.ctx, qGeoipVersionAdd, kind, version, sha256, nilUUID(revision), buildEpoch).Scan(&id)
	return id, sanitize(err)
}

const (
	qGeoipVersionExists     = `SELECT id FROM ctrlz.geoip_versions WHERE id = $1 AND kind = $2`
	qGeoipVersionDeactivate = `UPDATE ctrlz.geoip_versions SET active = false WHERE id = ANY (ARRAY(SELECT id FROM ctrlz.geoip_versions WHERE kind = $1 AND active` + orderedUpdate + `))`
	qGeoipVersionActivate   = `UPDATE ctrlz.geoip_versions SET active = true WHERE id = $1 AND kind = $2`
)

// ErrGeoipVersionGone is returned when the row to activate vanished after it was found and the active one was deactivated: the caller's transaction is
// to be rolled back, or no row of the kind stays active.
var ErrGeoipVersionGone = errors.New("store: the geoip version vanished while it was being activated")

// GeoipVersionActivate makes a version the active one of its kind and deactivates the one that was (worker). found is false for an id that does not
// exist or is of another kind, and then nothing has changed: the target is looked up before the active row is touched, so a caller that treats
// found=false as nothing to do and commits does not leave the kind with no active file.
func (g GlobalTx) GeoipVersionActivate(id uuid.UUID, kind string) (bool, error) {
	var seen uuid.UUID
	ok, err := notFound(g.tx.QueryRow(g.ctx, qGeoipVersionExists, id, kind).Scan(&seen))
	if err != nil || !ok {
		return false, err
	}
	if _, err := g.tx.Exec(g.ctx, qGeoipVersionDeactivate, kind); err != nil {
		return false, sanitize(err)
	}
	tag, err := g.tx.Exec(g.ctx, qGeoipVersionActivate, id, kind)
	if err != nil {
		return false, sanitize(err)
	}
	if tag.RowsAffected() != 1 {
		return false, ErrGeoipVersionGone
	}
	return true, nil
}

const qGeoipVersionActive = `SELECT id, kind, version, sha256, active, revision_id, build_epoch FROM ctrlz.geoip_versions WHERE active ORDER BY kind`

// GeoipVersionsActive lists the active version of each kind (hub, admin, worker).
func (g GlobalTx) GeoipVersionsActive() ([]GeoipVersion, error) {
	rows, err := g.tx.Query(g.ctx, qGeoipVersionActive)
	if err != nil {
		return nil, sanitize(err)
	}
	defer rows.Close()
	var out []GeoipVersion
	for rows.Next() {
		var v GeoipVersion
		var rev *uuid.UUID
		if err := rows.Scan(&v.ID, &v.Kind, &v.Version, &v.SHA256, &v.Active, &rev, &v.BuildEpoch); err != nil {
			return nil, sanitize(err)
		}
		if rev != nil {
			v.RevisionID = *rev
		}
		out = append(out, v)
	}
	return out, sanitize(rows.Err())
}
