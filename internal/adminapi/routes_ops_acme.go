package adminapi

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/adminapi/gen"
	"github.com/Kup1ng/CtrlZ-Panel/internal/auth/audit"
	"github.com/Kup1ng/CtrlZ-Panel/internal/certcheck"
	"github.com/Kup1ng/CtrlZ-Panel/internal/httpx"
	"github.com/Kup1ng/CtrlZ-Panel/internal/nodeadmin"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// The ACME and certificate routes of p6-ops 10.1 (5.1 to 5.6). The admin has no route out: PUT and the accept and deactivate routes write a
// switch or a request, and the worker (O3) reads it and talks to the CA.

// caaFreshness is how long a sighting of the CAA set counts for an automatic switch (5.6, "a caa_*_seen_at of the last 24 hours").
const caaFreshness = 24 * time.Hour

// sighted says which of the worker's sightings of a web kind are of what is meant now: the CAA times count only while they were made for the names of
// the host meant now and the letsencrypt account's address, the CNAME times and marks only for those names and the zone (5.6). The host changes in the
// admin's own transaction, ahead of the worker's next look, so it is judged here and not by the worker alone.
func (s *Server) sighted(kind certcheck.Kind, st store.AcmeSettings, accts []store.AcmeAccount, d store.DomainSettings) (caa, cname bool) {
	host := s.hostForChoice(kind, d)
	le, _ := accountOf(accts, "letsencrypt")
	caaFor, cnameFor := st.CAAPanelSeenFor, st.CNAMEPanelSeenFor
	if kind == certcheck.Admin {
		caaFor, cnameFor = st.CAAAdminSeenFor, st.CNAMEAdminSeenFor
	}
	return certcheck.Counts(caaFor, certcheck.CAASubject(kind, host, le.KidURL)), certcheck.Counts(cnameFor, certcheck.CNAMESubject(kind, host, d.DNSZone))
}

// caaFresh says the CAA set of every host of a web kind was seen within caaFreshness, for the names and the account meant now. The panel's certificate
// names the claim host too, so both count.
func (s *Server) caaFresh(kind certcheck.Kind, st store.AcmeSettings, accts []store.AcmeAccount, d store.DomainSettings, now time.Time) bool {
	fresh := func(at *time.Time) bool { return at != nil && now.Sub(*at) <= caaFreshness }
	if caa, _ := s.sighted(kind, st, accts, d); !caa {
		return false
	}
	if kind == certcheck.Admin {
		return fresh(st.CAAAdminSeenAt)
	}
	return fresh(st.CAAPanelSeenAt) && fresh(st.CAAClaimSeenAt)
}

func acmeAccountView(a store.AcmeAccount) gen.AcmeAccountView {
	v := gen.AcmeAccountView{
		Ca: gen.AcmeAccountCa(a.CA), State: gen.AcmeAccountViewState(a.State), EabSet: a.EABKid != "",
		Accepted: a.AcceptedTermsURL != "" && a.AcceptedTermsURL == a.TermsURL, DeactivateRequested: a.DeactivateRequestedAt != nil,
	}
	if a.KidURL != "" {
		v.KidUrl = ptr(a.KidURL)
	}
	if a.TermsURL != "" {
		v.TermsUrl = ptr(a.TermsURL)
	}
	if a.ErrorCode != "" {
		v.ErrorCode = ptr(a.ErrorCode)
	}
	return v
}

// caaRecords are the two records the admin adds once at each of the panel and admin hosts (5.6 step 1), in the text of the spec.
func caaRecords(kidURL string) []string {
	return []string{
		`CAA 0 issue "letsencrypt.org; validationmethods=dns-01; accounturi=` + kidURL + `"`,
		`CAA 0 issuewild ";"`,
	}
}

// acmeSettingsView is the settings, the three accounts, and per public host (panel, claim, admin) the CAA records (once the letsencrypt account is
// ready), the CNAME (only after the worker saw the CAA set, 5.6 step 2) and when the worker saw each.
func (s *Server) acmeSettingsView(g opsTx) (gen.AcmeSettingsView, error) {
	st, err := g.AcmeSettingsGet()
	if err != nil {
		return gen.AcmeSettingsView{}, err
	}
	accts, err := g.AcmeAccountsAdmin()
	if err != nil {
		return gen.AcmeSettingsView{}, err
	}
	d, err := g.DomainGet()
	if err != nil {
		return gen.AcmeSettingsView{}, err
	}
	out := gen.AcmeSettingsView{
		Enabled: st.Enabled, Ca: gen.AcmeCaName(st.CA), AutoPanel: st.AutoPanel, AutoAdmin: st.AutoAdmin,
		Accounts: []gen.AcmeAccountView{}, Hosts: []gen.AcmeHostView{},
	}
	kid := ""
	for _, a := range accts {
		out.Accounts = append(out.Accounts, acmeAccountView(a))
		if a.CA == "letsencrypt" && a.State == "ready" {
			kid = a.KidURL
		}
	}
	panel, admin := s.hostForChoice(certcheck.Panel, d), s.hostForChoice(certcheck.Admin, d)
	claim := ""
	if panel != "" {
		claim = certcheck.ClaimHost(panel)
	}
	for _, h := range []struct {
		view                   gen.AcmeHostViewKind
		kind                   certcheck.Kind
		host                   string
		caaSeenAt, cnameSeenAt *time.Time
		cnameOther             bool
	}{
		{gen.AcmeHostViewKindPanel, certcheck.Panel, panel, st.CAAPanelSeenAt, st.CNAMEPanelSeenAt, st.CNAMEPanelOther},
		{gen.AcmeHostViewKindClaim, certcheck.Panel, claim, st.CAAClaimSeenAt, st.CNAMEClaimSeenAt, st.CNAMEClaimOther},
		{gen.AcmeHostViewKindAdmin, certcheck.Admin, admin, st.CAAAdminSeenAt, st.CNAMEAdminSeenAt, st.CNAMEAdminOther},
	} {
		if h.host == "" {
			continue
		}
		v := gen.AcmeHostView{Kind: h.view, Host: h.host, Caa: []string{}}
		if kid != "" {
			v.Caa = caaRecords(kid)
		}
		// Sightings of other names, another account or another zone are read as none (p6-ops 5.6, 5.11 item 2).
		caa, cname := s.sighted(h.kind, st, accts, d)
		if caa {
			v.CaaSeenAt = timePtr(h.caaSeenAt)
		}
		if cname {
			v.CnameSeenAt = timePtr(h.cnameSeenAt)
			// Said whether or not the CNAME is shown: a stray one is the danger exactly when the CAA set is not there.
			if h.cnameOther {
				v.CnameOther = &h.cnameOther
			}
		}
		if caa || cname {
			v.CheckedAt = timePtr(st.DNSCheckedAt)
		}
		// The CNAME is shown only once the CAA set stands (5.6): the other order leaves a moment in which a node could get a
		// certificate of this host. Without a trailing dot: the page shows the value to be copied.
		if v.CaaSeenAt != nil && d.DNSZone != "" {
			v.Cname = &gen.AcmeCnameView{Name: "_acme-challenge." + h.host, Target: "_acme-challenge." + d.DNSZone}
		}
		out.Hosts = append(out.Hosts, v)
	}
	return out, nil
}

// GetAcmeSettings is GET /settings/acme.
func (s *Server) GetAcmeSettings(ctx context.Context, _ gen.GetAcmeSettingsRequestObject) (gen.GetAcmeSettingsResponseObject, error) {
	var out gen.AcmeSettingsView
	err := s.opsRead(ctx, func(g opsTx) error {
		var err error
		out, err = s.acmeSettingsView(g)
		return err
	})
	if err != nil {
		return nil, err
	}
	return gen.GetAcmeSettings200JSONResponse(out), nil
}

// PutAcmeSettings is PUT /settings/acme. The EAB secret is sealed to the public half of acme_key before it is written and is never read back.
// A request that repeats the stored values and gives no EAB writes nothing and no audit row.
func (s *Server) PutAcmeSettings(ctx context.Context, req gen.PutAcmeSettingsRequestObject) (gen.PutAcmeSettingsResponseObject, error) {
	if req.Body == nil {
		return nil, httpx.BadRequest()
	}
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	b := req.Body
	ca, ok := audit.ParseAcmeCA(string(b.Ca))
	if !ok || ca == audit.AcmeStaging {
		return nil, errValidation("ca", "invalid")
	}
	if (b.AutoPanel || b.AutoAdmin) && ca != audit.AcmeLetsEncrypt {
		return nil, httpx.New(http.StatusUnprocessableEntity, httpx.CodeCAACA)
	}
	var sealed []byte
	if b.Eab != nil {
		if s.d.EABSealer == nil {
			return nil, httpx.Unavailable()
		}
		if sealed, err = s.d.EABSealer.Seal([]byte(b.Eab.Hmac)); err != nil {
			return nil, errors.New("acme settings: the EAB value cannot be sealed")
		}
	}
	var out gen.AcmeSettingsView
	err = s.ops(ctx, func(g opsTx) error {
		cur, err := g.AcmeSettingsGet()
		if err != nil {
			return err
		}
		accts, err := g.AcmeAccountsAdmin()
		if err != nil {
			return err
		}
		if b.Enabled && ca == audit.AcmeZeroSSL && b.Eab == nil {
			if !slices.ContainsFunc(accts, func(a store.AcmeAccount) bool { return a.CA == string(ca) && a.EABKid != "" }) {
				return httpx.New(http.StatusUnprocessableEntity, httpx.CodeACMEEABNeeded)
			}
		}
		now := s.now()
		d, err := g.DomainGet()
		if err != nil {
			return err
		}
		// A switch turned on needs a fresh sighting of the CAA set of each of its hosts; one that is already on keeps working while
		// the sighting ages.
		for _, sw := range []struct {
			want, was bool
			kind      certcheck.Kind
		}{{b.AutoPanel, cur.AutoPanel, certcheck.Panel}, {b.AutoAdmin, cur.AutoAdmin, certcheck.Admin}} {
			if sw.want && !sw.was && !s.caaFresh(sw.kind, cur, accts, d, now) {
				return errConflict(httpx.CodeCAANotSeen)
			}
		}
		same := cur.Enabled == b.Enabled && cur.CA == string(ca) && cur.AutoPanel == b.AutoPanel && cur.AutoAdmin == b.AutoAdmin
		if !same {
			if err := g.AcmeSettingsSet(b.Enabled, string(ca), b.AutoPanel, b.AutoAdmin); err != nil {
				return err
			}
		}
		if b.Eab != nil {
			if ok, err := g.AcmeAccountSetEAB(string(ca), b.Eab.Kid, sealed); err != nil || !ok {
				return orNotFound(err, ok)
			}
		}
		if !same || b.Eab != nil {
			ev := audit.AcmeSettingsChange{FromEnabled: cur.Enabled, ToEnabled: b.Enabled, CA: ca, AutoPanel: b.AutoPanel, AutoAdmin: b.AutoAdmin, EABChanged: b.Eab != nil}
			if _, err := audit.Admin(g, now, p.AdminID, httpx.ClientIPFrom(g.Context()), ev); err != nil {
				return err
			}
		}
		out, err = s.acmeSettingsView(g)
		return err
	})
	if err != nil {
		return nil, err
	}
	return gen.PutAcmeSettings200JSONResponse(out), nil
}

// accountOf finds one CA's account among the three.
func accountOf(accts []store.AcmeAccount, ca string) (store.AcmeAccount, bool) {
	for _, a := range accts {
		if a.CA == ca {
			return a, true
		}
	}
	return store.AcmeAccount{}, false
}

// accountReadyForGate is the account half of the issue gate (5.2, 5.4): `ready`, and with no request to deactivate. The state stays `ready`
// until the worker has finished at the CA, so the request is what keeps an order from queuing behind a stolen key.
func accountReadyForGate(a store.AcmeAccount) bool {
	return a.State == "ready" && a.DeactivateRequestedAt == nil
}

// acmeAccountLostCode is the error_code the worker sets on an account whose key is no longer the CA's (5.2); the admin does not import the
// worker's package for one word.
const acmeAccountLostCode = "acme_account_lost"

// accountDeactivatable says whether there is an account at the CA to deactivate: one that was registered (kid_url held) and not lost. A
// `terms` account is registered and its key may be stolen, so it is the case the compromise runbook most needs to reach (5.2).
func accountDeactivatable(a store.AcmeAccount) bool {
	return a.KidURL != "" && !(a.State == "failed" && a.ErrorCode == acmeAccountLostCode)
}

// AcceptAcmeTerms is POST /acme/accounts/{ca}:accept-terms. The accept is refused when the link differs from the stored one: the page showed a
// link and a link that changed since is not what was read (5.2).
func (s *Server) AcceptAcmeTerms(ctx context.Context, req gen.AcceptAcmeTermsRequestObject) (gen.AcceptAcmeTermsResponseObject, error) {
	if req.Body == nil {
		return nil, httpx.BadRequest()
	}
	ca, ok := audit.ParseAcmeCA(string(req.Ca))
	if !ok {
		return nil, httpx.NotFound()
	}
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	var out gen.AcmeAccountView
	err = s.ops(ctx, func(g opsTx) error {
		ok, err := g.AcmeAccountAccept(string(ca), req.Body.TermsUrl, p.AdminID, s.now())
		if err != nil {
			return err
		}
		if !ok {
			return errConflict(httpx.CodeTermsChanged)
		}
		if _, err := audit.Admin(g, s.now(), p.AdminID, httpx.ClientIPFrom(g.Context()), audit.AcmeTermsAccepted{CA: ca}); err != nil {
			return err
		}
		accts, err := g.AcmeAccountsAdmin()
		if err != nil {
			return err
		}
		a, found := accountOf(accts, string(ca))
		if !found {
			return httpx.NotFound()
		}
		out = acmeAccountView(a)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return gen.AcceptAcmeTerms200JSONResponse(out), nil
}

// DeactivateAcmeAccount is POST /acme/accounts/{ca}:deactivate: the request the worker acts on. An account that was never registered, or whose key
// was lost, has nothing to deactivate (acme_not_ready).
func (s *Server) DeactivateAcmeAccount(ctx context.Context, req gen.DeactivateAcmeAccountRequestObject) (gen.DeactivateAcmeAccountResponseObject, error) {
	ca, ok := audit.ParseAcmeCA(string(req.Ca))
	if !ok {
		return nil, httpx.NotFound()
	}
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	var out gen.AcmeAccountView
	err = s.ops(ctx, func(g opsTx) error {
		accts, err := g.AcmeAccountsAdmin()
		if err != nil {
			return err
		}
		a, found := accountOf(accts, string(ca))
		if !found || !accountDeactivatable(a) {
			return errConflict(httpx.CodeACMENotReady)
		}
		if ok, err := g.AcmeAccountRequestDeactivate(string(ca), s.now()); err != nil || !ok {
			return orNotFound(err, ok)
		}
		if _, err := audit.Admin(g, s.now(), p.AdminID, httpx.ClientIPFrom(g.Context()), audit.AcmeAccountDeactivate{CA: ca}); err != nil {
			return err
		}
		if accts, err = g.AcmeAccountsAdmin(); err != nil {
			return err
		}
		a, _ = accountOf(accts, string(ca))
		out = acmeAccountView(a)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return gen.DeactivateAcmeAccount202JSONResponse(out), nil
}

// ListAcmeOrders is GET /acme/orders: newest first, each with the nodes that acked its TXT records and saw them (5.3).
func (s *Server) ListAcmeOrders(ctx context.Context, req gen.ListAcmeOrdersRequestObject) (gen.ListAcmeOrdersResponseObject, error) {
	before, err := uuidCursor(req.Params.Cursor)
	if err != nil {
		return nil, err
	}
	limit := pageLimit(req.Params.Limit)
	out := gen.AcmeOrderPage{Items: []gen.AcmeOrderRow{}}
	err = s.opsRead(ctx, func(g opsTx) error {
		rows, err := g.AcmeOrdersPage(before, limit+1)
		if err != nil {
			return err
		}
		if len(rows) > limit {
			rows = rows[:limit]
			out.NextCursor = ptr(encodeKey(rows[len(rows)-1].ID.String()))
		}
		ids := make([]uuid.UUID, len(rows))
		for i, o := range rows {
			ids[i] = o.ID
		}
		acks, err := g.AcmeOrderAcks(ids)
		if err != nil {
			return err
		}
		for _, o := range rows {
			names := o.Names
			if names == nil {
				names = []string{}
			}
			r := gen.AcmeOrderRow{
				Id: o.ID, Kind: gen.CertificateKindName(o.Kind), Purpose: gen.AcmeOrderRowPurpose(o.Purpose), State: gen.AcmeOrderRowState(o.State),
				Names: names, CreatedAt: o.CreatedAt.UTC(), FinishedAt: timePtr(o.FinishedAt), NextTryAt: timePtr(o.NextTryAt), Nodes: []gen.AcmeOrderNode{},
			}
			if o.CA != "" {
				r.Ca = ptr(gen.AcmeAccountCa(o.CA))
			}
			if o.ErrorCode != "" {
				r.ErrorCode = ptr(o.ErrorCode)
			}
			if o.ErrorDetail != "" {
				r.ErrorDetail = ptr(o.ErrorDetail)
			}
			if len(o.MissingNodes) > 0 {
				m := slices.Clone(o.MissingNodes)
				r.MissingNodes = &m
			}
			for _, a := range acks {
				if a.OrderID == o.ID {
					r.Nodes = append(r.Nodes, gen.AcmeOrderNode{NodeId: a.NodeID, Name: a.Name, AckedAt: timePtr(&a.AckedAt), SeenAt: timePtr(a.SeenAt)})
				}
			}
			out.Items = append(out.Items, r)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return gen.ListAcmeOrders200JSONResponse(out), nil
}

// IssueCertificate is POST /certificates:issue: a queued order the worker takes. A `test` order is for a wildcard and runs against the staging CA
// whatever CA is chosen, so it needs only the staging account (5.2, 5.3 gate).
func (s *Server) IssueCertificate(ctx context.Context, req gen.IssueCertificateRequestObject) (gen.IssueCertificateResponseObject, error) {
	if req.Body == nil {
		return nil, httpx.BadRequest()
	}
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	kind, ok := certcheck.ParseKind(string(req.Body.Kind))
	if !ok {
		return nil, errValidation("kind", "invalid")
	}
	auditKind, _ := audit.ParseCertKind(string(kind))
	purpose, ok := audit.ParseOrderPurpose(string(req.Body.Purpose))
	if !ok {
		return nil, errValidation("purpose", "invalid")
	}
	if purpose == audit.PurposeTest && kind != certcheck.Wildcard {
		return nil, httpx.New(http.StatusUnprocessableEntity, httpx.CodeTestWildcardOnly)
	}
	if req.Body.Zone != nil && kind != certcheck.Wildcard {
		return nil, errValidation("zone", "wildcard_only")
	}
	var id uuid.UUID
	err = s.ops(ctx, func(g opsTx) error {
		st, err := g.AcmeSettingsGet()
		if err != nil {
			return err
		}
		accts, err := g.AcmeAccountsAdmin()
		if err != nil {
			return err
		}
		// The gate of 5.3: an issue order needs the switch and the chosen CA's account ready; a test needs only the staging account.
		gateCA := st.CA
		if purpose == audit.PurposeTest {
			gateCA = string(audit.AcmeStaging)
		}
		if a, found := accountOf(accts, gateCA); !found || !accountReadyForGate(a) || (purpose == audit.PurposeIssue && !st.Enabled) {
			return errConflict(httpx.CodeACMENotReady)
		}
		d, err := g.DomainGet()
		if err != nil {
			return err
		}
		var names []string
		if kind == certcheck.Wildcard {
			live := nodeadmin.DomainState{DNSZone: d.DNSZone, PrevDNSZone: d.PrevDNSZone, TransitionUntil: d.TransitionUntil}.LiveZones(s.now())
			if len(live) == 0 {
				return errConflict(httpx.CodeDomainNotSet)
			}
			zone := d.DNSZone
			if req.Body.Zone != nil {
				zone = strings.ToLower(*req.Body.Zone)
			}
			if !slices.Contains(live, zone) {
				return errConflict(httpx.CodeZoneNotLive)
			}
			names = certcheck.ZoneNames(zone)
		} else {
			host := s.hostForChoice(kind, d)
			if host == "" {
				return errConflict(httpx.CodeDomainNotSet)
			}
			auto := st.AutoPanel
			if kind == certcheck.Admin {
				auto = st.AutoAdmin
			}
			if !auto {
				return errConflict(httpx.CodeAutoOff)
			}
			if !s.caaFresh(kind, st, accts, d, s.now()) {
				return errConflict(httpx.CodeCAANotSeen)
			}
			names = certcheck.HostNames(kind, host)
		}
		if id, err = g.AcmeOrderQueue(string(kind), string(purpose), names, p.AdminID); err != nil {
			if errors.Is(err, store.ErrAcmeOrderOpen) {
				return errConflict(httpx.CodeOrderOpen)
			}
			return err
		}
		_, err = audit.Admin(g, s.now(), p.AdminID, httpx.ClientIPFrom(g.Context()), audit.AcmeIssue{Order: id, Kind: auditKind, Purpose: purpose})
		return err
	})
	if err != nil {
		return nil, err
	}
	return gen.IssueCertificate202JSONResponse(gen.IssueAccepted{OrderId: id}), nil
}

// RevokeCertificate is POST /certificates/{id}:revoke. superseded and cessation take the one row, and only an issued one; key_compromise takes every
// active row the same holder had, issued or uploaded (5.5): all wildcard rows, or all panel and admin rows. A row already in revocation is
// not asked twice: the chosen row in revocation is revoke_open, any other such row is left as it is.
func (s *Server) RevokeCertificate(ctx context.Context, req gen.RevokeCertificateRequestObject) (gen.RevokeCertificateResponseObject, error) {
	if req.Body == nil {
		return nil, httpx.BadRequest()
	}
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	reason, ok := audit.ParseRevokeReason(string(req.Body.Reason))
	if !ok {
		return nil, errValidation("reason", "invalid")
	}
	var taken []uuid.UUID
	err = s.ops(ctx, func(g opsTx) error {
		row, err := g.CertByID(req.Id)
		if err != nil {
			return err
		}
		if row.State != "active" || (row.Kind != "wildcard" && row.Kind != "panel" && row.Kind != "admin") {
			return httpx.NotFound()
		}
		if reason != audit.ReasonKeyCompromise && row.Source == "uploaded" {
			return httpx.New(http.StatusUnprocessableEntity, httpx.CodeRevokeUploaded)
		}
		targets := []uuid.UUID{row.ID}
		if reason == audit.ReasonKeyCompromise {
			kinds := []string{"wildcard"}
			if row.Kind != "wildcard" {
				kinds = []string{"panel", "admin"}
			}
			for _, k := range kinds {
				rows, err := g.CertsActive(k)
				if err != nil {
					return err
				}
				for _, r := range rows {
					if r.ID != row.ID {
						targets = append(targets, r.ID)
					}
				}
			}
		}
		open, err := g.RevocationsFor(targets)
		if err != nil {
			return err
		}
		if _, has := open[row.ID]; has {
			return errConflict(httpx.CodeRevokeOpen)
		}
		for _, id := range targets {
			if _, has := open[id]; has {
				continue
			}
			if err := g.RevocationRequest(id, string(reason), p.AdminID); err != nil {
				if errors.Is(err, store.ErrRevocationExists) {
					return errConflict(httpx.CodeRevokeOpen)
				}
				return err
			}
			taken = append(taken, id)
		}
		_, err = audit.Admin(g, s.now(), p.AdminID, httpx.ClientIPFrom(g.Context()), audit.CertificateRevoke{Certificate: row.ID, Reason: reason, Rows: len(taken)})
		return err
	})
	if err != nil {
		return nil, err
	}
	return gen.RevokeCertificate202JSONResponse(gen.RevokeAccepted{Ids: taken}), nil
}

// renewAt is the point the worker renews an issued row at: half of its lifetime, or the CA's ARI start when that is earlier (5.4). The worker's own
// function is unexported in internal/acme and takes the same two inputs; the page repeats the two lines so that its column cannot disagree with
// the rule it shows.
func renewAt(notBefore, notAfter time.Time, ari *time.Time) time.Time {
	p := notBefore.Add(notAfter.Sub(notBefore) / 2)
	if ari != nil && ari.Before(p) {
		return *ari
	}
	return p
}
