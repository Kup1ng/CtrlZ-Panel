package adminapi

import (
	"context"
	"encoding/json"
	"slices"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// fakeOps is an in-memory opsStore for the handler tests of p6-ops 10.1: no database, so the tests run under -short. It implements the methods the
// routes call and embeds the interface for the rest, so a route that starts to use another method fails a test with a nil dereference and not
// with a silent zero. It does not roll back: a test that expects a refusal asserts that the state did not move.
type fakeOps struct {
	opsTx // methods not listed below panic

	mu  sync.Mutex
	ctx context.Context

	audits    []store.AuditEntry
	classes   []store.UpdateClass
	requests  []store.BundleRequest
	bundles   []store.Bundle
	versions  []store.CatalogVersion
	uploads   []store.BundleUpload
	nodes     map[uuid.UUID]store.NodeRow
	wants     map[uuid.UUID][]store.NodeBundleWant
	settings  store.AcmeSettings
	accounts  []store.AcmeAccount
	eabKid    map[string]string
	eabSealed map[string][]byte
	orders    []store.AcmeOrder
	acks      []store.OrderAck
	domain    store.DomainSettings
	certs     []store.CertRow
	revs      map[uuid.UUID]store.Revocation
	orderOpen bool
	// The rows of the backup page (P7 9.11): ops_status as the host wrote it, the database's own clock, and the newest good run of each kind.
	opsStatusAt, opsNow time.Time
	opsStatus           []byte
	opsGood             []store.OpsGood
	// The upgrade page (P7 C3): the newest panel run, the node rows and the live floor of schema_compat.
	panelRun    *store.OpsUpgradeRun
	judgedRun   *store.OpsUpgradeRun // the newest run with a judgement of the way back, answered when its "to" is the one asked
	nodeRows    []store.NodeUpgradeRow
	minCode     int64
	minCodeNone bool
	// commitErr is what the commit of a transaction answers after its function succeeded: a context that was cancelled or a restart of Postgres. The
	// fake keeps what the function wrote, so a test that sets it asserts on the files, which a rollback could not undo.
	commitErr error
}

func newFakeOps() *fakeOps {
	f := &fakeOps{nodes: map[uuid.UUID]store.NodeRow{}, wants: map[uuid.UUID][]store.NodeBundleWant{}, revs: map[uuid.UUID]store.Revocation{},
		eabKid: map[string]string{}, eabSealed: map[string][]byte{}}
	for _, c := range []string{"filters", "services", "geoip", "dnsroot", "xray", "unbound", "node", "panel", "os", "certificate"} {
		f.classes = append(f.classes, store.UpdateClass{Class: c, State: "never", Enabled: true, Online: c == "filters"})
	}
	f.settings = store.AcmeSettings{CA: "letsencrypt"}
	for _, ca := range []string{"letsencrypt", "letsencrypt_staging", "zerossl"} {
		f.accounts = append(f.accounts, store.AcmeAccount{CA: ca, State: "new"})
	}
	return f
}

func (f *fakeOps) WithOps(ctx context.Context, _ bool, fn func(opsTx) error) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.ctx = ctx
	if err := fn(f); err != nil {
		return err
	}
	return f.commitErr
}

func (f *fakeOps) Context() context.Context { return f.ctx }

func (f *fakeOps) AuditAppend(e store.AuditEntry) (int64, error) {
	f.audits = append(f.audits, e)
	return int64(len(f.audits)), nil
}

func (f *fakeOps) OpsStatusGet() (time.Time, time.Time, []byte, bool, error) {
	if f.opsStatus == nil {
		return time.Time{}, f.opsNow, nil, false, nil
	}
	return f.opsStatusAt, f.opsNow, slices.Clone(f.opsStatus), true, nil
}

func (f *fakeOps) OpsLastGood() ([]store.OpsGood, error) { return slices.Clone(f.opsGood), nil }

func (f *fakeOps) OpsNewestPanelRun() (store.OpsUpgradeRun, bool, error) {
	if f.panelRun == nil {
		return store.OpsUpgradeRun{}, false, nil
	}
	return *f.panelRun, true, nil
}

func (f *fakeOps) OpsNewestJudgedPanelRun(to string) (store.OpsUpgradeRun, bool, error) {
	if f.judgedRun == nil || parseUpgradeDetail(f.judgedRun.Detail).str("to") != to {
		return store.OpsUpgradeRun{}, false, nil
	}
	return *f.judgedRun, true, nil
}

func (f *fakeOps) NodeUpgradeRows() ([]store.NodeUpgradeRow, error) {
	return slices.Clone(f.nodeRows), nil
}

func (f *fakeOps) SchemaMinCode() (int64, bool, error) { return f.minCode, !f.minCodeNone, nil }

func (f *fakeOps) UpdateStatusAll() ([]store.UpdateClass, error) { return slices.Clone(f.classes), nil }

func (f *fakeOps) UpdateStatusEnable(class string, enabled bool) (bool, error) {
	for i := range f.classes {
		if f.classes[i].Class == class {
			f.classes[i].Enabled = enabled
			return true, nil
		}
	}
	return false, nil
}

func (f *fakeOps) BundleRequestCreate(r store.BundleRequest) (uuid.UUID, error) {
	r.ID = uuid.New()
	f.requests = append(f.requests, r)
	return r.ID, nil
}

// BundleRollbacksNewest is one row a kind, the last one asked, as the database's DISTINCT ON picks it.
func (f *fakeOps) BundleRollbacksNewest() ([]store.BundleRequest, error) {
	newest := map[string]store.BundleRequest{}
	for _, r := range f.requests {
		if r.Action == "rollback" {
			newest[r.Kind] = r
		}
	}
	out := []store.BundleRequest{}
	for _, r := range newest {
		out = append(out, r)
	}
	return out, nil
}

func (f *fakeOps) BundleRollbacksPending(kind string) (int, error) {
	n := 0
	for _, r := range f.requests {
		if r.Action == "rollback" && r.Kind == kind && (r.DoneAt == nil || r.ResultCode == store.RollbackRunning) {
			n++
		}
	}
	return n, nil
}

func (f *fakeOps) CatalogPairRestoredSince(at time.Time) (bool, error) {
	return slices.ContainsFunc(f.versions, func(v store.CatalogVersion) bool {
		var in struct {
			Pair bool `json:"pair"`
		}
		_ = json.Unmarshal(v.Inputs, &in)
		return v.Trigger == "restore" && in.Pair && v.State != "failed" && v.ReleasedAt != nil && v.ReleasedAt.After(at)
	}), nil
}

func (f *fakeOps) BundleByID(id uuid.UUID) (store.Bundle, error) {
	for _, b := range f.bundles {
		if b.ID == id {
			return b, nil
		}
	}
	return store.Bundle{}, store.ErrNotFound
}

func (f *fakeOps) BundlesPage(kind string, before uuid.UUID, limit int) ([]store.Bundle, error) {
	var out []store.Bundle
	for _, b := range f.bundles {
		if kind == "" || b.Kind == kind {
			out = append(out, b)
		}
	}
	return out[:min(len(out), limit)], nil
}

func (f *fakeOps) BundleGet(kind string, version int64) (store.Bundle, error) {
	for _, b := range f.bundles {
		if b.Kind == kind && b.Version == version {
			return b, nil
		}
	}
	return store.Bundle{}, store.ErrNotFound
}

func (f *fakeOps) BundlesOfKind(kind string, limit int) ([]store.Bundle, error) {
	var out []store.Bundle
	for _, b := range f.bundles {
		if b.Kind == kind {
			out = append(out, b)
		}
	}
	slices.SortFunc(out, func(a, b store.Bundle) int { return int(b.Version - a.Version) })
	return out[:min(len(out), limit)], nil
}

func (f *fakeOps) BundleUploadStart(admin uuid.UUID, size int64, sha []byte) (uuid.UUID, error) {
	for _, u := range f.uploads {
		if u.AdminID == admin && u.State == "open" {
			return uuid.Nil, store.ErrUploadOpen
		}
	}
	u := store.BundleUpload{ID: uuid.New(), AdminID: admin, SizeBytes: size, SHA256: sha, State: "open", CreatedAt: time.Now()}
	f.uploads = append(f.uploads, u)
	return u.ID, nil
}

func (f *fakeOps) BundleUploadGetOf(admin, id uuid.UUID) (store.BundleUpload, error) {
	for _, u := range f.uploads {
		if u.ID == id && u.AdminID == admin {
			return u, nil
		}
	}
	return store.BundleUpload{}, store.ErrNotFound
}

func (f *fakeOps) BundleUploadLatestOf(admin uuid.UUID) (store.BundleUpload, bool, error) {
	for i := len(f.uploads) - 1; i >= 0; i-- {
		if f.uploads[i].AdminID == admin {
			return f.uploads[i], true, nil
		}
	}
	return store.BundleUpload{}, false, nil
}

func (f *fakeOps) BundleUploadChunk(admin, id uuid.UUID, chunk int) (bool, error) {
	for i := range f.uploads {
		u := &f.uploads[i]
		if u.ID == id && u.AdminID == admin && u.State == "open" && u.NextChunk == chunk {
			u.NextChunk++
			return true, nil
		}
	}
	return false, nil
}

func (f *fakeOps) BundleUploadReceived(admin, id uuid.UUID) (bool, error) {
	for i := range f.uploads {
		if u := &f.uploads[i]; u.ID == id && u.AdminID == admin && u.State == "open" {
			u.State = "received"
			return true, nil
		}
	}
	return false, nil
}

func (f *fakeOps) BundleUploadDelete(admin, id uuid.UUID) (bool, error) {
	for i, u := range f.uploads {
		if u.ID == id && u.AdminID == admin && u.State != "received" {
			f.uploads = slices.Delete(f.uploads, i, i+1)
			return true, nil
		}
	}
	return false, nil
}

func (f *fakeOps) NodeGet(id uuid.UUID) (store.NodeRow, bool, error) {
	n, ok := f.nodes[id]
	return n, ok, nil
}

func (f *fakeOps) NodeFormLock(id uuid.UUID) (store.NodeForm, bool, error) {
	n, ok := f.nodes[id]
	return store.NodeForm{ID: n.ID, Name: n.Name, Status: n.Status}, ok, nil
}

func (f *fakeOps) NodesPage(uuid.UUID, int) ([]store.NodeRow, error) {
	var out []store.NodeRow
	for _, n := range f.nodes {
		out = append(out, n)
	}
	slices.SortFunc(out, func(a, b store.NodeRow) int { return a.Slot - b.Slot })
	return out, nil
}

func (f *fakeOps) NodeBundleWantSet(node uuid.UUID, kind string, version int64, by uuid.UUID) error {
	ws := f.wants[node]
	ws = slices.DeleteFunc(ws, func(w store.NodeBundleWant) bool { return w.Kind == kind })
	f.wants[node] = append(ws, store.NodeBundleWant{NodeID: node, Kind: kind, Version: version, CreatedBy: by})
	return nil
}

func (f *fakeOps) NodeBundleWantsOf(node uuid.UUID) ([]store.NodeBundleWant, error) {
	return slices.Clone(f.wants[node]), nil
}

func (f *fakeOps) AcmeSettingsGet() (store.AcmeSettings, error) { return f.settings, nil }

func (f *fakeOps) AcmeSettingsSet(enabled bool, ca string, autoPanel, autoAdmin bool) error {
	f.settings.Enabled, f.settings.CA, f.settings.AutoPanel, f.settings.AutoAdmin = enabled, ca, autoPanel, autoAdmin
	return nil
}

func (f *fakeOps) AcmeAccountsAdmin() ([]store.AcmeAccount, error) {
	out := slices.Clone(f.accounts)
	for i := range out {
		out[i].EABKid = f.eabKid[out[i].CA]
	}
	return out, nil
}

func (f *fakeOps) AcmeAccountAccept(ca, termsURL string, admin uuid.UUID, at time.Time) (bool, error) {
	for i := range f.accounts {
		if a := &f.accounts[i]; a.CA == ca && a.TermsURL == termsURL {
			a.AcceptedTermsURL, a.AcceptedBy, a.AcceptedAt = termsURL, admin, &at
			return true, nil
		}
	}
	return false, nil
}

func (f *fakeOps) AcmeAccountSetEAB(ca, kid string, sealed []byte) (bool, error) {
	f.eabKid[ca], f.eabSealed[ca] = kid, sealed
	return true, nil
}

func (f *fakeOps) AcmeAccountRequestDeactivate(ca string, at time.Time) (bool, error) {
	for i := range f.accounts {
		if f.accounts[i].CA == ca {
			f.accounts[i].DeactivateRequestedAt = &at
			return true, nil
		}
	}
	return false, nil
}

func (f *fakeOps) AcmeOrdersPage(before uuid.UUID, limit int) ([]store.AcmeOrder, error) {
	return slices.Clone(f.orders[:min(len(f.orders), limit)]), nil
}

func (f *fakeOps) AcmeOrderAcks(orders []uuid.UUID) ([]store.OrderAck, error) {
	var out []store.OrderAck
	for _, a := range f.acks {
		if slices.Contains(orders, a.OrderID) {
			out = append(out, a)
		}
	}
	return out, nil
}

func (f *fakeOps) AcmeOrderQueue(kind, purpose string, names []string, by uuid.UUID) (uuid.UUID, error) {
	if f.orderOpen {
		return uuid.Nil, store.ErrAcmeOrderOpen
	}
	o := store.AcmeOrder{ID: uuid.New(), Kind: kind, Purpose: purpose, Names: names, State: "queued", RequestedBy: by, CreatedAt: time.Now()}
	f.orders = append(f.orders, o)
	return o.ID, nil
}

func (f *fakeOps) DomainGet() (store.DomainSettings, error)  { return f.domain, nil }
func (f *fakeOps) DomainLock() (store.DomainSettings, error) { return f.domain, nil }

func (f *fakeOps) DomainPin(kind string, id *uuid.UUID, at time.Time) error {
	switch kind {
	case "panel":
		f.domain.PinnedPanelCertID, f.domain.PinnedPanelAt = id, &at
	case "admin":
		f.domain.PinnedAdminCertID, f.domain.PinnedAdminAt = id, &at
	}
	return nil
}

func (f *fakeOps) CertsPage(uuid.UUID, int) ([]store.CertRow, error) {
	return slices.Clone(f.certs), nil
}

func (f *fakeOps) CertsActive(kind string) ([]store.CertRow, error) {
	var out []store.CertRow
	for _, c := range f.certs {
		if c.Kind == kind && c.State == "active" {
			out = append(out, c)
		}
	}
	return out, nil
}

func (f *fakeOps) CertByID(id uuid.UUID) (store.CertRow, error) {
	for _, c := range f.certs {
		if c.ID == id {
			return c, nil
		}
	}
	return store.CertRow{}, store.ErrNotFound
}

func (f *fakeOps) RevocationRequest(cert uuid.UUID, reason string, by uuid.UUID) error {
	if _, has := f.revs[cert]; has {
		return store.ErrRevocationExists
	}
	f.revs[cert] = store.Revocation{CertificateID: cert, Reason: reason, RequestedBy: by}
	return nil
}

func (f *fakeOps) RevocationsFor(ids []uuid.UUID) (map[uuid.UUID]store.Revocation, error) {
	out := map[uuid.UUID]store.Revocation{}
	for _, id := range ids {
		if r, has := f.revs[id]; has {
			out[id] = r
		}
	}
	return out, nil
}

var _ opsStore = (*fakeOps)(nil)

func (f *fakeOps) BundlesLive() ([]store.Bundle, error) {
	var out []store.Bundle
	for _, b := range f.bundles {
		if b.State == "active" || b.State == "previous" {
			out = append(out, b)
		}
	}
	return out, nil
}
