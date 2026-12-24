package adminapi

import (
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/adminapi/gen"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// webCertRig is an ops rig at the real time, with a public root of its own, so that rows carry real chains.
func webCertRig(t *testing.T) (*opsRig, func(kind, source string, life time.Duration, names ...string) uuid.UUID) {
	t.Helper()
	r := newOpsRig(t)
	r.now = time.Now()
	ca := newTestCA(t)
	r.s.d.certRoots = ca.pool
	return r, func(kind, source string, life time.Duration, names ...string) uuid.UUID {
		chain, _ := ca.leaf(t, life, names...)
		id := uuid.New()
		r.f.certs = append(r.f.certs, store.CertRow{ID: id, Kind: kind, Source: source, State: "active", ChainPEM: chain, NotAfter: r.now.Add(life)})
		return id
	}
}

// The owner's choice (p6-ops 5.11 item 3). Catches: an answer that ignores the choice (the longer issued row), a choice taken for a
// row the apply step would not use (issued, another kind, another host, in revocation, retired), a repeat that writes, and a way
// back that writes something with no choice to clear.
func TestServeAnUploadedCertificateAndGoBack(t *testing.T) {
	r, add := webCertRig(t)
	issued := add("panel", "issued", 80*24*time.Hour, "panel.example.test", "verify.example.test")
	uploaded := add("panel", "uploaded", 30*24*time.Hour, "panel.example.test")
	other := add("panel", "uploaded", 30*24*time.Hour, "elsewhere.example.test")
	revoked := add("panel", "uploaded", 30*24*time.Hour, "panel.example.test")
	r.f.revs[revoked] = store.Revocation{CertificateID: revoked}
	wild := add("wildcard", "uploaded", 30*24*time.Hour, "dns.example.test", "*.dns.example.test", "*.verify.dns.example.test")
	gone := add("panel", "uploaded", 30*24*time.Hour, "panel.example.test")
	r.f.certs[len(r.f.certs)-1].State = "retired"
	serve := func(id uuid.UUID) *opsResp { return r.post("/certificates/"+id.String()+":serve", nil) }
	for _, id := range []uuid.UUID{issued, other, revoked, wild} {
		// The request and its answer in one expression: internal/lint counts a documented code only where it sees the path that is sent.
		r.post("/certificates/"+id.String()+":serve", nil).want(422, "cert_not_servable")
	}
	serve(gone).want(404, "not_found")
	serve(uuid.New()).want(404, "not_found")
	if r.f.domain.PinnedPanelCertID != nil || len(r.f.audits) != 0 {
		t.Fatalf("a refusal wrote: %v", r.auditActions())
	}

	var c gen.CertificateChoice
	serve(uploaded).want(200, "").into(&c)
	if c.Kind != "panel" || c.CertificateId == nil || *c.CertificateId != uploaded {
		t.Fatalf("choice = %+v", c)
	}
	if pin := r.f.domain.PinnedPanelCertID; pin == nil || *pin != uploaded || r.f.domain.PinnedAdminCertID != nil {
		t.Fatalf("pins = %v %v", pin, r.f.domain.PinnedAdminCertID)
	}
	serve(uploaded).want(200, "")
	if got := r.auditActions(); len(got) != 1 || got[0] != "certificate.serve" {
		t.Fatalf("audit = %v", got)
	}

	back := gen.CertificateAutomaticRequest{Kind: "panel"}
	r.post("/certificates:automatic", back).want(200, "").into(&c)
	if c.CertificateId == nil || *c.CertificateId != issued || r.f.domain.PinnedPanelCertID != nil {
		t.Fatalf("back = %+v, pin %v", c, r.f.domain.PinnedPanelCertID)
	}
	r.post("/certificates:automatic", back).want(200, "")
	if got := r.auditActions(); len(got) != 2 || got[1] != "certificate.automatic" {
		t.Fatalf("audit = %v", got)
	}
	r.post("/certificates:automatic", map[string]any{"kind": "wildcard"}).want(422, "validation_failed")
}

// In the last 72 hours of the chosen row a later one takes over, and the answer says so. Catches: the choice kept to the last second.
func TestAChoiceNearItsEndAnswersTheRowThatTakesOver(t *testing.T) {
	r, add := webCertRig(t)
	issued := add("admin", "issued", 80*24*time.Hour, "admin.example.test")
	short := add("admin", "uploaded", 48*time.Hour, "admin.example.test")
	var c gen.CertificateChoice
	r.post("/certificates/"+short.String()+":serve", nil).want(200, "").into(&c)
	if c.CertificateId == nil || *c.CertificateId != issued {
		t.Fatalf("choice = %+v", c)
	}
}
