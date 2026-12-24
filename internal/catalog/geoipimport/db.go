package geoipimport

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/geoip"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// Tx is what the importer needs of one global transaction. store.GlobalTx has exactly these methods, so the worker's login passes its own
// transaction in (PG) and a test passes an in-memory one; nothing here widens what the worker role may do, the grants of migration 0121 are
// the boundary (the worker writes geoip_versions and the catalogue's revisions and sources, the admin only reads them).
type Tx interface {
	CatalogSourceEnsure(id, class string) error
	CatalogSourceGet(id string) (store.CatalogSource, bool, error)
	CatalogSourceChecked(id, state string, failures int32, lastError, etag *string, success bool, contentAt *time.Time) error
	CatalogRevisionInsert(store.CatalogRevisionNew) (uuid.UUID, error)
	CatalogRevisionGet(id uuid.UUID) (store.CatalogRevision, bool, error)
	CatalogRevisionsOf(source string, limit int) ([]store.CatalogRevision, error)
	CatalogRevisionSetState(id uuid.UUID, state string, reasons []string, by uuid.UUID) (bool, error)
	CatalogPublicSourceSet(id, version string) error
	GeoipVersionAdd(kind, version string, sha256 []byte, revision uuid.UUID, buildEpoch *time.Time) (uuid.UUID, error)
	GeoipVersionActivate(id uuid.UUID, kind string) (bool, error)
	GeoipVersionsActive() ([]store.GeoipVersion, error)
	GeoipVersionsOfRevision(revision uuid.UUID) ([]store.GeoipVersion, error)
	GeoipVersionList() ([]store.GeoipVersion, error)
	GeoipVersionDelete(id uuid.UUID) (bool, error)
}

// DB runs a function in one global transaction. The function may run more than once (a serialization failure retries it), so it must not
// leave state of its own behind: every closure below assigns its results afresh.
type DB interface {
	Do(ctx context.Context, fn func(Tx) error) error
	// Snapshot is Do at one snapshot of the database: every read in fn sees the same committed state. A step that reads two tables and
	// decides by their join (sweepRows, the rollback's row reads) needs it, because under read committed an import that commits between
	// two of its statements shows the rows of a revision the first read never named.
	Snapshot(ctx context.Context, fn func(Tx) error) error
}

// PG is the DB over the worker's store.
type PG struct{ S *store.Store }

var _ DB = PG{}

// Do runs fn in one global transaction.
func (p PG) Do(ctx context.Context, fn func(Tx) error) error {
	return p.S.WithGlobal(ctx, store.TxOpts{}, func(g store.GlobalTx) error { return fn(g) })
}

// snapshotTries bounds the runs of a Snapshot function: a repeatable-read transaction that meets a concurrent update of a row it also
// writes fails with a serialization failure (ErrRetry), and the function is run again on a fresh snapshot.
const snapshotTries = 3

// Snapshot runs fn in one repeatable-read global transaction, again on a serialization failure up to snapshotTries times.
func (p PG) Snapshot(ctx context.Context, fn func(Tx) error) error {
	var err error
	for range snapshotTries {
		err = p.S.WithGlobal(ctx, store.TxOpts{Isolation: store.RepeatableRead}, func(g store.GlobalTx) error { return fn(g) })
		if !errors.Is(err, store.ErrRetry) {
			return err
		}
	}
	return err
}

// row is a geoip_versions row in the importer's terms: the kind as the geoip package names it and the hash as bytes.
type row struct {
	id       uuid.UUID
	kind     geoip.Kind
	version  string
	sha      []byte
	active   bool
	revision uuid.UUID
	epoch    *time.Time
}

// kinds in the order of the three files of the registry's URLs (city, asn, country: 5.4).
// A function, not a variable, so no caller can reorder the order that the registry's URLs are read in.
func kinds() []geoip.Kind { return []geoip.Kind{geoip.KindCity, geoip.KindASN, geoip.KindCountry} }

// rowKind maps the lower-case kind of the table to the geoip package's.
func rowKind(s string) (geoip.Kind, bool) {
	for _, k := range kinds() {
		if strings.EqualFold(string(k), s) {
			return k, true
		}
	}
	return "", false
}

// tableKind is the kind as geoip_versions writes it (a CHECK holds it to three lower-case words).
func tableKind(k geoip.Kind) string { return strings.ToLower(string(k)) }

func toRows(in []store.GeoipVersion) []row {
	out := make([]row, 0, len(in))
	for _, v := range in {
		if k, ok := rowKind(v.Kind); ok {
			out = append(out, row{id: v.ID, kind: k, version: v.Version, sha: v.SHA256, active: v.Active, revision: v.RevisionID, epoch: v.BuildEpoch})
		}
	}
	return out
}

// setOf returns the three rows, one a kind, when the list holds exactly such a set, else nil.
func setOf(rows []row) map[geoip.Kind]row {
	m := map[geoip.Kind]row{}
	for _, r := range rows {
		if _, dup := m[r.kind]; dup {
			return nil
		}
		m[r.kind] = r
	}
	if len(m) != len(kinds()) {
		return nil
	}
	return m
}
