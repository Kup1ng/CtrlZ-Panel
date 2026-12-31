package adminapi

import (
	"context"
	"net/netip"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/auth/audit"
	"github.com/Kup1ng/CtrlZ-Panel/internal/geoip"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// catalogTx is what the catalogue routes (p6-catalog 15.1) use of one global transaction. As opsTx does, it is a seam so that the handler tests run
// on a fake store with no database; store.GlobalTx satisfies it as it is. It lists the methods the routes call and no more. The admin holds no
// write on a content table, so the writes here are only the three the grants give it: the switch of a source, a row of catalog_overrides and a row
// of catalog_requests.
type catalogTx interface {
	audit.Sink
	Context() context.Context

	CatalogSources() ([]store.CatalogSource, error)
	CatalogSourceGet(id string) (store.CatalogSource, bool, error)
	CatalogSourceSetEnabled(id string, enabled bool) (bool, error)
	CatalogSourceStats() ([]store.CatalogSourceStat, error)
	CatalogRevisionGet(id uuid.UUID) (store.CatalogRevision, bool, error)
	CatalogRevisionsOf(source string, limit int) ([]store.CatalogRevision, error)
	CatalogRevisionInState(source, state string) (store.CatalogRevision, bool, error)

	CatalogRequestQueue(kind string, params, paramsSHA256 []byte, by uuid.UUID) (uuid.UUID, bool, error)
	CatalogRequestGet(id uuid.UUID) (store.CatalogRequest, bool, error)
	CatalogRequestOpenOf(kinds []string, revision string) (uuid.UUID, bool, error)

	CatalogVersionGet(version int64) (store.CatalogVersion, bool, error)
	CatalogVersionHeads(limit int) ([]store.CatalogVersion, error)
	CatalogVersionsBefore(before int64, limit int) ([]store.CatalogVersion, error)
	CatalogVersionInState(state string) (store.CatalogVersion, bool, error)
	CatalogNodeVersions() ([]store.CatalogNodeVersion, error)

	CatalogAdminFilters() ([]store.CatalogAdminFilter, error)
	CatalogCategoriesAll() ([]store.CategoryRow, error)
	CatalogAdminServices(q, category, state, flag, after string, limit int) ([]store.CatalogAdminService, error)
	CatalogAdminServiceGet(slug string) (store.CatalogAdminService, bool, error)
	CatalogAdminDomains(slug string) ([]store.CatalogAdminDomain, error)
	CatalogAdminList(list, q, origin, after string, limit int) ([]store.CatalogAdminListRow, error)

	CatalogNoRedirectCovers(name string) (bool, error)
	CatalogListHas(list, pattern string) (bool, error)
	CatalogListRow(list, pattern string) (scope, origin string, found bool, err error)
	CatalogDenylistCovers(name string) (bool, error)
	CatalogCoveredService(pattern, scope string) (string, bool, error)
	CatalogNoRedirectScope(pattern string) (string, bool, error)
	CatalogIranianDomain(pattern string) (bool, error)
	CatalogDomainOwners(pattern string) ([]string, error)
	CatalogSizes() (store.CatalogSizes, error)

	CatalogOverrides() ([]store.CatalogOverride, error)
	CatalogOverrideGet(target, key string) (store.CatalogOverride, bool, error)
	CatalogOverrideByID(id uuid.UUID) (store.CatalogOverride, bool, error)
	CatalogOverrideAdd(target, key, op string, value []byte, note *string, by uuid.UUID) (uuid.UUID, bool, error)
	CatalogOverrideDelete(id uuid.UUID) (bool, error)

	CatalogGeoipFiles() ([]store.CatalogGeoipFile, error)
	UpdateStatusAll() ([]store.UpdateClass, error)
}

// catalogStore runs fn in one global transaction of the admin role.
type catalogStore interface {
	WithCatalog(ctx context.Context, readOnly bool, fn func(catalogTx) error) error
}

// pgCatalog is the real catalogStore: the admin's store.
type pgCatalog struct{ st *store.Store }

func (p pgCatalog) WithCatalog(ctx context.Context, readOnly bool, fn func(catalogTx) error) error {
	return p.st.WithGlobal(ctx, store.TxOpts{ReadOnly: readOnly}, func(g store.GlobalTx) error { return fn(g) })
}

// catalog is the store the catalogue routes use: the test's fake when one is set, else the admin's store.
func (d Deps) catalog() catalogStore {
	if d.catalogStore != nil {
		return d.catalogStore
	}
	return pgCatalog{st: d.Store}
}

// catalogWrite runs fn in one write transaction and maps the domain errors as the operations routes do.
func (s *Server) catalogWrite(ctx context.Context, fn func(catalogTx) error) error {
	return opsError(s.d.catalog().WithCatalog(ctx, false, fn))
}

// catalogWriteAuditLast is catalogWrite for a route that writes rows after its first audit event, such as an edit that then queues a build. The
// entries are appended when fn has returned, because the append takes the audit chain's lock and that lock is the last one a transaction may take
// (rank 90): held while the request row is inserted, it deadlocks with `:rebuild`, which inserts the row first and appends after.
func (s *Server) catalogWriteAuditLast(ctx context.Context, fn func(catalogTx) error) error {
	return s.catalogWrite(ctx, func(g catalogTx) error {
		held := &auditHeld{catalogTx: g}
		if err := fn(held); err != nil {
			return err
		}
		for _, e := range held.entries {
			if _, err := g.AuditAppend(e); err != nil {
				return err
			}
		}
		return nil
	})
}

// auditHeld keeps a transaction's audit entries, in their order, for catalogWriteAuditLast. The id it answers is not one: no caller of the
// catalogue routes reads it.
type auditHeld struct {
	catalogTx
	entries []store.AuditEntry
}

func (h *auditHeld) AuditAppend(e store.AuditEntry) (int64, error) {
	h.entries = append(h.entries, e)
	return 0, nil
}

// catalogRead is catalogWrite for a read-only transaction.
func (s *Server) catalogRead(ctx context.Context, fn func(catalogTx) error) error {
	return opsError(s.d.catalog().WithCatalog(ctx, true, fn))
}

// GeoIPReader is the part of the GeoIP service the lookup route uses. *geoip.Service is the real one; the admin app is given it when the files
// are mounted (p6-catalog 10.3.1 item 4), and a process with no directory answers the lookup with service_unavailable.
type GeoIPReader interface {
	Lookup(p netip.Prefix) geoip.Info
	NetworkName(asn uint32) string
	Size(k geoip.Kind) int64
}
