package adminapi

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/auth/audit"
	"github.com/Kup1ng/CtrlZ-Panel/internal/httpx"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// opsTx is what the P6 operations routes (p6-ops 10.1) use of one global transaction. It is a seam so that the handler tests run on a fake
// store with no database: store.GlobalTx satisfies it as it is, and a fake in the tests satisfies it with maps. It lists the methods the routes
// call and no more, so a new use of the store shows here first. The routes are admin-only and none of these tables has a tenant, so the seam
// does not widen anything a tenant could reach (the tenant store is another type and cannot be passed here).
type opsTx interface {
	audit.Sink
	Context() context.Context

	UpdateStatusAll() ([]store.UpdateClass, error)
	UpdateStatusEnable(class string, enabled bool) (bool, error)

	BundleRequestCreate(r store.BundleRequest) (uuid.UUID, error)
	BundleByID(id uuid.UUID) (store.Bundle, error)
	BundlesPage(kind string, before uuid.UUID, limit int) ([]store.Bundle, error)
	BundleGet(kind string, version int64) (store.Bundle, error)
	BundlesOfKind(kind string, limit int) ([]store.Bundle, error)
	BundlesLive() ([]store.Bundle, error)
	// What the Updates page says of a rollback that did not go back (6.2 item 5).
	BundleRollbacksNewest() ([]store.BundleRequest, error)
	BundleRollbacksPending(kind string) (int, error)
	CatalogReleasedSince(trigger string, at time.Time) (bool, error)

	BundleUploadStart(admin uuid.UUID, size int64, sha256 []byte) (uuid.UUID, error)
	BundleUploadGetOf(admin, id uuid.UUID) (store.BundleUpload, error)
	BundleUploadLatestOf(admin uuid.UUID) (store.BundleUpload, bool, error)
	BundleUploadChunk(admin, id uuid.UUID, chunk int) (bool, error)
	BundleUploadReceived(admin, id uuid.UUID) (bool, error)
	BundleUploadDelete(admin, id uuid.UUID) (bool, error)

	NodeGet(id uuid.UUID) (store.NodeRow, bool, error)
	NodeFormLock(id uuid.UUID) (store.NodeForm, bool, error)
	NodesPage(after uuid.UUID, limit int) ([]store.NodeRow, error)
	NodeBundleWantSet(node uuid.UUID, kind string, version int64, by uuid.UUID) error
	NodeBundleWantsOf(node uuid.UUID) ([]store.NodeBundleWant, error)

	AcmeSettingsGet() (store.AcmeSettings, error)
	AcmeSettingsSet(enabled bool, ca string, autoPanel, autoAdmin bool) error
	AcmeAccountsAdmin() ([]store.AcmeAccount, error)
	AcmeAccountAccept(ca, termsURL string, admin uuid.UUID, at time.Time) (bool, error)
	AcmeAccountSetEAB(ca, kid string, sealedHMAC []byte) (bool, error)
	AcmeAccountRequestDeactivate(ca string, at time.Time) (bool, error)
	AcmeOrdersPage(before uuid.UUID, limit int) ([]store.AcmeOrder, error)
	AcmeOrderAcks(orders []uuid.UUID) ([]store.OrderAck, error)
	AcmeOrderQueue(kind, purpose string, names []string, requestedBy uuid.UUID) (uuid.UUID, error)
	DomainGet() (store.DomainSettings, error)
	DomainLock() (store.DomainSettings, error)
	DomainPin(kind string, id *uuid.UUID, at time.Time) error

	CertsPage(before uuid.UUID, limit int) ([]store.CertRow, error)
	CertsActive(kind string) ([]store.CertRow, error)
	CertByID(id uuid.UUID) (store.CertRow, error)
	RevocationRequest(cert uuid.UUID, reason string, by uuid.UUID) error
	RevocationsFor(ids []uuid.UUID) (map[uuid.UUID]store.Revocation, error)

	OpsStatusGet() (at, now time.Time, detail []byte, found bool, err error)
	OpsLastGood() ([]store.OpsGood, error)

	// The upgrade page (p7-admin-ops 10.9 item 11).
	OpsNewestPanelRun() (store.OpsUpgradeRun, bool, error)
	OpsNewestJudgedPanelRun(to string) (store.OpsUpgradeRun, bool, error)
	NodeUpgradeRows() ([]store.NodeUpgradeRow, error)
	SchemaMinCode() (min int64, found bool, err error)
}

// opsStore runs fn in one global transaction of the admin role.
type opsStore interface {
	WithOps(ctx context.Context, readOnly bool, fn func(opsTx) error) error
}

// pgOps is the real opsStore: the admin's store.
type pgOps struct{ st *store.Store }

func (p pgOps) WithOps(ctx context.Context, readOnly bool, fn func(opsTx) error) error {
	return p.st.WithGlobal(ctx, store.TxOpts{ReadOnly: readOnly}, func(g store.GlobalTx) error { return fn(g) })
}

// ops runs fn in one write transaction and maps the domain errors fn returned, as global does for the older routes.
func (s *Server) ops(ctx context.Context, fn func(opsTx) error) error {
	return opsError(s.d.ops().WithOps(ctx, false, fn))
}

// opsError is adminError plus the one mapping the P6 routes share: a store read that found no row is 404, so a route says "read it" and not
// "read it and check". The routes that must tell a missing row from a state refusal check first and return their own code.
func opsError(err error) error {
	if errors.Is(err, store.ErrNotFound) {
		return httpx.NotFound()
	}
	return adminError(err)
}

// opsRead is ops for a read-only transaction.
func (s *Server) opsRead(ctx context.Context, fn func(opsTx) error) error {
	return opsError(s.d.ops().WithOps(ctx, true, fn))
}

// ops is the store the P6 routes use: the test's fake when one is set, else the admin's store.
func (d Deps) ops() opsStore {
	if d.opsStore != nil {
		return d.opsStore
	}
	return pgOps{st: d.Store}
}

// EABSealer seals an EAB HMAC to the public half of acme_key. acme.PublicSealer is the one real implementation; a test passes its own.
type EABSealer interface {
	Seal(plaintext []byte) ([]byte, error)
}
