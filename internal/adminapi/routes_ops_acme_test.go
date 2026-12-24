package adminapi

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/adminapi/gen"
	"github.com/Kup1ng/CtrlZ-Panel/internal/certcheck"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

type fakeSealer struct{}

func (fakeSealer) Seal(p []byte) ([]byte, error) { return append([]byte("sealed:"), p...), nil }

func setAccount(r *opsRig, ca, state, kid, terms string) {
	for i := range r.f.accounts {
		if r.f.accounts[i].CA == ca {
			r.f.accounts[i].State, r.f.accounts[i].KidURL, r.f.accounts[i].TermsURL = state, kid, terms
		}
	}
}

// see records a sighting as the worker writes it: the time, and the present names and account it was made for.
func see(r *opsRig, kind certcheck.Kind, host, kid string, at *time.Time) {
	subject := certcheck.CAASubject(kind, host, kid)
	if kind == certcheck.Admin {
		r.f.settings.CAAAdminSeenAt, r.f.settings.CAAAdminSeenFor = at, subject
		return
	}
	r.f.settings.CAAPanelSeenAt, r.f.settings.CAAPanelSeenFor = at, subject
}

func putSettings(enabled bool, ca string, panel, admin bool) gen.AcmeSettingsPut {
	return gen.AcmeSettingsPut{Enabled: enabled, Ca: gen.AcmeCaName(ca), AutoPanel: panel, AutoAdmin: admin}
}

func TestOpsAcmeSettingsShowCaaOnceTheAccountIsReadyAndCnameOnceSeen(t *testing.T) {
	r := newOpsRig(t)
	r.f.domain.DNSZone = "dns.example.test"
	var v gen.AcmeSettingsView
	r.get("/settings/acme").want(200, "").into(&v)
	if len(v.Accounts) != 3 || len(v.Hosts) != 2 || len(v.Hosts[0].Caa) != 0 || v.Hosts[0].Cname != nil {
		t.Fatalf("view = %+v", v)
	}
	setAccount(r, "letsencrypt", "ready", "https://acme.example/acct/1", "")
	seen := r.now.Add(-time.Hour)
	see(r, certcheck.Panel, "panel.example.test", "https://acme.example/acct/1", &seen)
	r.get("/settings/acme").want(200, "").into(&v)
	panel, admin := v.Hosts[0], v.Hosts[1]
	if panel.Kind != "panel" || len(panel.Caa) != 2 || !strings.Contains(panel.Caa[0], "accounturi=https://acme.example/acct/1") || panel.Caa[1] != `CAA 0 issuewild ";"` {
		t.Fatalf("panel host = %+v", panel)
	}
	if panel.Cname == nil || panel.Cname.Name != "_acme-challenge.panel.example.test" || panel.Cname.Target != "_acme-challenge.dns.example.test." {
		t.Fatalf("cname = %+v", panel.Cname)
	}
	if admin.Cname != nil {
		t.Fatalf("the admin host shows a CNAME before its CAA was seen: %+v", admin)
	}
	// The panel certificate names the claim host too, which needs its own records; the admin certificate names its host alone.
	if panel.AlsoHosts == nil || !slices.Equal(*panel.AlsoHosts, []string{"verify.example.test"}) || admin.AlsoHosts != nil {
		t.Fatalf("also_hosts = %v and %v", panel.AlsoHosts, admin.AlsoHosts)
	}
}

// S42-2-1: a fresh sighting of other names than the host has now, or of another account, is no sighting, on the page, at the switch
// and at :issue. The host changes in the admin's own transaction, so this holds before the worker has looked again.
func TestOpsAcmeSightingCountsOnlyForThePresentHostAndAccount(t *testing.T) {
	const kid = "https://acme.example/acct/1"
	for name, change := range map[string]func(r *opsRig){
		"the panel and admin hosts change": func(r *opsRig) { r.f.domain.PanelHost, r.f.domain.AdminHost = "panel.other.test", "admin.other.test" },
		"a new account":                    func(r *opsRig) { setAccount(r, "letsencrypt", "ready", kid+"9", "") },
		"a sighting with nothing stored beside it": func(r *opsRig) {
			r.f.settings.CAAPanelSeenFor, r.f.settings.CAAAdminSeenFor = "", ""
		},
	} {
		t.Run(name, func(t *testing.T) {
			r := newOpsRig(t)
			r.f.domain.DNSZone = "dns.example.test"
			setAccount(r, "letsencrypt", "ready", kid, "")
			fresh := r.now.Add(-time.Hour)
			see(r, certcheck.Panel, "panel.example.test", kid, &fresh)
			see(r, certcheck.Admin, "admin.example.test", kid, &fresh)
			var before gen.AcmeSettingsView
			r.get("/settings/acme").want(200, "").into(&before)
			for _, h := range before.Hosts {
				if h.CaaSeenAt == nil || h.Cname == nil {
					t.Fatalf("not seen before the change: %+v", h)
				}
			}

			change(r)
			var after gen.AcmeSettingsView
			r.get("/settings/acme").want(200, "").into(&after)
			if len(after.Hosts) != 2 {
				t.Fatalf("hosts = %+v", after.Hosts)
			}
			for _, h := range after.Hosts {
				if h.CaaSeenAt != nil || h.Cname != nil {
					t.Errorf("the old sighting still counts on the page: %+v", h)
				}
			}
			r.put("/settings/acme", putSettings(true, "letsencrypt", true, false)).want(409, "caa_not_seen")
			r.put("/settings/acme", putSettings(true, "letsencrypt", false, true)).want(409, "caa_not_seen")
			r.f.settings.Enabled, r.f.settings.AutoPanel, r.f.settings.AutoAdmin = true, true, true
			for _, kind := range []gen.CertificateKindName{"panel", "admin"} {
				r.post("/certificates:issue", gen.IssueRequest{Kind: kind, Purpose: "issue"}).want(409, "caa_not_seen")
			}
			if len(r.f.orders) != 0 || len(r.f.audits) != 0 {
				t.Fatalf("a refusal wrote: %v", r.auditActions())
			}
		})
	}
}

func TestOpsPutAcmeSettingsRules(t *testing.T) {
	r := newOpsRig(t)
	r.s.d.EABSealer = fakeSealer{}
	r.put("/settings/acme", putSettings(true, "zerossl", true, false)).want(422, "caa_ca")
	r.put("/settings/acme", putSettings(true, "zerossl", false, false)).want(422, "acme_eab_needed")
	r.put("/settings/acme", putSettings(true, "letsencrypt", true, false)).want(409, "caa_not_seen")
	const kid = "https://acme.example/acct/1"
	setAccount(r, "letsencrypt", "ready", kid, "")
	old := r.now.Add(-48 * time.Hour)
	see(r, certcheck.Panel, "panel.example.test", kid, &old)
	r.put("/settings/acme", putSettings(true, "letsencrypt", true, false)).want(409, "caa_not_seen")
	if len(r.f.audits) != 0 || r.f.settings.Enabled {
		t.Fatal("a refusal wrote")
	}
	fresh := r.now.Add(-time.Hour)
	see(r, certcheck.Panel, "panel.example.test", kid, &fresh)
	r.put("/settings/acme", putSettings(true, "letsencrypt", true, false)).want(200, "")
	if !r.f.settings.Enabled || !r.f.settings.AutoPanel {
		t.Fatalf("settings = %+v", r.f.settings)
	}
	// A repeat writes nothing; an EAB value is sealed and never audited.
	r.put("/settings/acme", putSettings(true, "letsencrypt", true, false)).want(200, "")
	if len(r.f.audits) != 1 {
		t.Fatalf("audit = %v, want one row for the one change", r.auditActions())
	}
	req := putSettings(true, "zerossl", false, false)
	req.Eab = &gen.AcmeEab{Kid: "kid-123", Hmac: "SECRETHMACVALUE"}
	r.put("/settings/acme", req).want(200, "")
	if string(r.f.eabSealed["zerossl"]) != "sealed:SECRETHMACVALUE" || r.f.eabKid["zerossl"] != "kid-123" {
		t.Fatalf("eab = %q %q", r.f.eabKid["zerossl"], r.f.eabSealed["zerossl"])
	}
	for _, a := range r.f.audits {
		if strings.Contains(string(a.Params), "SECRET") || strings.Contains(string(a.Params), "kid-123") {
			t.Fatalf("an audit row holds an EAB value: %s", a.Params)
		}
	}
	var v gen.AcmeSettingsView
	r.get("/settings/acme").want(200, "").into(&v)
	for _, a := range v.Accounts {
		if a.Ca == "zerossl" && !a.EabSet {
			t.Fatal("eab_set is false after an EAB write")
		}
	}
	// With the stored key id the next ZeroSSL save needs no new secret.
	r.put("/settings/acme", putSettings(false, "zerossl", false, false)).want(200, "")
}

func TestOpsAcmeAcceptTermsAndDeactivate(t *testing.T) {
	r := newOpsRig(t)
	setAccount(r, "letsencrypt", "terms", "", "https://ca.example/terms/v2")
	r.post("/acme/accounts/letsencrypt:accept-terms", gen.AcceptTermsRequest{TermsUrl: "https://ca.example/terms/v1"}).want(409, "terms_changed")
	if len(r.f.audits) != 0 {
		t.Fatal("a refused accept wrote")
	}
	var v gen.AcmeAccountView
	r.post("/acme/accounts/letsencrypt:accept-terms", gen.AcceptTermsRequest{TermsUrl: "https://ca.example/terms/v2"}).want(200, "").into(&v)
	if !v.Accepted {
		t.Fatalf("view = %+v", v)
	}
	r.post("/acme/accounts/letsencrypt:deactivate", nil).want(409, "acme_not_ready")
	setAccount(r, "letsencrypt", "ready", "https://acme.example/acct/1", "https://ca.example/terms/v2")
	r.post("/acme/accounts/letsencrypt:deactivate", nil).want(202, "").into(&v)
	if !v.DeactivateRequested {
		t.Fatalf("view = %+v", v)
	}
	if a := r.auditActions(); len(a) != 2 || a[0] != "acme.terms_accepted" || a[1] != "acme.account_deactivate" {
		t.Fatalf("audit = %v", a)
	}
}

func TestOpsListAcmeOrdersShowsAcksPerNode(t *testing.T) {
	r := newOpsRig(t)
	o := store.AcmeOrder{ID: uuid.New(), Kind: "wildcard", Purpose: "issue", Names: []string{"a.test"}, State: "waiting_node", CreatedAt: r.now, MissingNodes: []uuid.UUID{uuid.New()}}
	r.f.orders = []store.AcmeOrder{o}
	n := uuid.New()
	seen := r.now
	r.f.acks = []store.OrderAck{{OrderID: o.ID, NodeID: n, Name: "node-1", AckedAt: r.now, SeenAt: &seen}, {OrderID: uuid.New(), NodeID: uuid.New(), Name: "other"}}
	var page gen.AcmeOrderPage
	r.get("/acme/orders").want(200, "").into(&page)
	if len(page.Items) != 1 || len(page.Items[0].Nodes) != 1 || page.Items[0].Nodes[0].Name != "node-1" || page.Items[0].Nodes[0].SeenAt == nil || page.Items[0].MissingNodes == nil {
		t.Fatalf("page = %+v", page)
	}
}

func TestOpsIssueCertificateGate(t *testing.T) {
	r := newOpsRig(t)
	issue := func(kind, purpose string, zone *string) gen.IssueRequest {
		return gen.IssueRequest{Kind: gen.CertificateKindName(kind), Purpose: gen.IssueRequestPurpose(purpose), Zone: zone}
	}
	zone := "dns.example.test"
	r.post("/certificates:issue", issue("panel", "test", nil)).want(422, "test_wildcard_only")
	r.post("/certificates:issue", issue("wildcard", "issue", nil)).want(409, "acme_not_ready") // switch off, account new
	setAccount(r, "letsencrypt", "ready", "https://acme.example/acct/1", "")
	r.post("/certificates:issue", issue("wildcard", "issue", nil)).want(409, "acme_not_ready") // account ready, switch off
	r.f.settings.Enabled = true
	r.post("/certificates:issue", issue("wildcard", "issue", nil)).want(409, "domain_not_set")
	r.f.domain.DNSZone = "dns.example.test"
	other := "other.example.test"
	r.post("/certificates:issue", issue("wildcard", "issue", &other)).want(409, "zone_not_live")
	r.post("/certificates:issue", issue("panel", "issue", nil)).want(409, "auto_off")
	r.f.settings.AutoPanel = true
	r.post("/certificates:issue", issue("panel", "issue", nil)).want(409, "caa_not_seen")
	old := r.now.Add(-30 * time.Hour)
	see(r, certcheck.Panel, "panel.example.test", "https://acme.example/acct/1", &old)
	r.post("/certificates:issue", issue("panel", "issue", nil)).want(409, "caa_not_seen")
	if len(r.f.orders) != 0 || len(r.f.audits) != 0 {
		t.Fatalf("a refusal queued an order: %v", r.auditActions())
	}
	fresh := r.now.Add(-time.Hour)
	see(r, certcheck.Panel, "panel.example.test", "https://acme.example/acct/1", &fresh)
	r.post("/certificates:issue", issue("panel", "issue", nil)).want(202, "")
	if o := r.f.orders[0]; o.Kind != "panel" || !slices.Equal(o.Names, []string{"panel.example.test", "verify.example.test"}) {
		t.Fatalf("order = %+v", o)
	}
	r.post("/certificates:issue", issue("wildcard", "issue", &zone)).want(202, "")
	if o := r.f.orders[1]; len(o.Names) != 3 || o.Names[0] != zone || o.Names[1] != "*."+zone || o.Names[2] != "*.verify."+zone {
		t.Fatalf("order = %+v", o)
	}
	r.f.orderOpen = true
	r.post("/certificates:issue", issue("wildcard", "issue", &zone)).want(409, "order_open")
	// A test order needs only the staging account, and not the switch.
	r.f.orderOpen = false
	r.f.settings.Enabled = false
	r.post("/certificates:issue", issue("wildcard", "test", nil)).want(409, "acme_not_ready")
	setAccount(r, "letsencrypt_staging", "ready", "https://staging.example/acct/1", "")
	r.post("/certificates:issue", issue("wildcard", "test", nil)).want(202, "")
	if got := r.auditActions(); len(got) != 3 || got[0] != "acme.issue" {
		t.Fatalf("audit = %v", got)
	}
}

func certRow(kind, source, state string) store.CertRow {
	return store.CertRow{ID: uuid.New(), Kind: kind, Source: source, State: state, NotBefore: time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC), NotAfter: time.Date(2027, 1, 30, 0, 0, 0, 0, time.UTC)}
}

func TestOpsRevokeCertificate(t *testing.T) {
	r := newOpsRig(t)
	issued, up, up2 := certRow("wildcard", "issued", "active"), certRow("wildcard", "uploaded", "active"), certRow("wildcard", "uploaded", "active")
	panel, admin := certRow("panel", "uploaded", "active"), certRow("admin", "issued", "active")
	retired, ca := certRow("wildcard", "issued", "retired"), certRow("node_ca", "issued", "active")
	r.f.certs = []store.CertRow{issued, up, up2, panel, admin, retired, ca}
	body := gen.RevokeRequest{Reason: "superseded"}
	r.post("/certificates/"+uuid.NewString()+":revoke", body).want(404, "not_found")
	r.post("/certificates/"+retired.ID.String()+":revoke", body).want(404, "not_found")
	r.post("/certificates/"+ca.ID.String()+":revoke", body).want(404, "not_found")
	r.post("/certificates/"+up.ID.String()+":revoke", body).want(422, "revoke_uploaded")
	if len(r.f.revs) != 0 || len(r.f.audits) != 0 {
		t.Fatal("a refusal wrote")
	}
	var acc gen.RevokeAccepted
	r.post("/certificates/"+issued.ID.String()+":revoke", body).want(202, "").into(&acc)
	if len(acc.Ids) != 1 || acc.Ids[0] != issued.ID {
		t.Fatalf("ids = %v", acc.Ids)
	}
	r.post("/certificates/"+issued.ID.String()+":revoke", gen.RevokeRequest{Reason: "key_compromise"}).want(409, "revoke_open")
	// key_compromise takes every active wildcard row of the holder, uploaded ones too, and skips the one already in revocation.
	r.post("/certificates/"+up.ID.String()+":revoke", gen.RevokeRequest{Reason: "key_compromise"}).want(202, "").into(&acc)
	if len(acc.Ids) != 2 || len(r.f.revs) != 3 {
		t.Fatalf("ids = %v, revocations = %d", acc.Ids, len(r.f.revs))
	}
	if _, has := r.f.revs[retired.ID]; has {
		t.Fatal("a retired row was revoked")
	}
	// The panel and admin rows are one holder.
	r.post("/certificates/"+panel.ID.String()+":revoke", gen.RevokeRequest{Reason: "key_compromise"}).want(202, "").into(&acc)
	if len(acc.Ids) != 2 {
		t.Fatalf("ids = %v", acc.Ids)
	}
	if a := r.auditActions(); len(a) != 3 || a[2] != "certificate.revoke" {
		t.Fatalf("audit = %v", a)
	}
}

func TestOpsListCertificatesCarriesTheCaRenewalPointAndRevocation(t *testing.T) {
	r := newOpsRig(t)
	issued := certRow("wildcard", "issued", "active")
	issued.ACMECA = "letsencrypt"
	ari := issued.NotBefore.Add(10 * 24 * time.Hour)
	issued.AriStart = &ari
	up := certRow("panel", "uploaded", "active")
	up.ACMECA = "letsencrypt" // never shown for an uploaded row
	r.f.certs = []store.CertRow{issued, up}
	r.f.revs[issued.ID] = store.Revocation{CertificateID: issued.ID, Reason: "superseded", ErrorCode: "acme_unreachable"}
	var page gen.CertificatePage
	r.get("/certificates").want(200, "").into(&page)
	i, u := page.Items[0], page.Items[1]
	if i.Ca == nil || *i.Ca != "letsencrypt" || i.RenewAt == nil || !i.RenewAt.Equal(ari) || i.Revocation == nil || i.Revocation.Reason != "superseded" || *i.Revocation.ErrorCode != "acme_unreachable" {
		t.Fatalf("issued = %+v", i)
	}
	if u.Ca != nil || u.RenewAt != nil || u.Revocation != nil {
		t.Fatalf("uploaded = %+v", u)
	}
}

// O13-r1-11: the compromise runbook (5.2) deactivates a registered account whose terms are waiting for a new acceptance too; only an account that
// was never registered, or whose key is lost, has nothing to deactivate.
//
// Fails if: the route refuses every state but ready.
func TestOpsDeactivateReachesATermsAccountButNotALostOne(t *testing.T) {
	r := newOpsRig(t)
	setAccount(r, "letsencrypt", "terms", "https://acme.example/acct/1", "https://ca.example/terms/v2")
	r.post("/acme/accounts/letsencrypt:deactivate", nil).want(202, "")
	if r.f.accounts[0].DeactivateRequestedAt == nil {
		t.Fatal("the request was not recorded")
	}
	setAccount(r, "zerossl", "failed", "https://acme.example/acct/9", "")
	r.f.accounts[2].ErrorCode = "acme_account_lost"
	r.post("/acme/accounts/zerossl:deactivate", nil).want(409, "acme_not_ready")
	setAccount(r, "letsencrypt_staging", "new", "", "")
	r.post("/acme/accounts/letsencrypt_staging:deactivate", nil).want(409, "acme_not_ready")
}

// O13-r1-1: from the request to deactivate the account is no longer ready for the gate, though its state stays `ready` until the worker has
// finished at the CA (5.2, 5.4). An order queued now would run after a new account is registered.
//
// Fails if: IssueCertificate judges the account by its state alone.
func TestOpsIssueIsRefusedWhileADeactivationIsPending(t *testing.T) {
	r := newOpsRig(t)
	setAccount(r, "letsencrypt", "ready", "https://acme.example/acct/1", "")
	setAccount(r, "letsencrypt_staging", "ready", "https://staging.example/acct/1", "")
	r.f.settings.Enabled = true
	r.f.domain.DNSZone = "dns.example.test"
	r.post("/acme/accounts/letsencrypt:deactivate", nil).want(202, "")
	r.post("/acme/accounts/letsencrypt_staging:deactivate", nil).want(202, "")
	before := len(r.f.orders)
	r.post("/certificates:issue", gen.IssueRequest{Kind: "wildcard", Purpose: "issue"}).want(409, "acme_not_ready")
	r.post("/certificates:issue", gen.IssueRequest{Kind: "wildcard", Purpose: "test"}).want(409, "acme_not_ready")
	if len(r.f.orders) != before {
		t.Fatal("a refused issue queued an order")
	}
}
