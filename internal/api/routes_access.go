package api

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/google/uuid"
	openapi_types "github.com/oapi-codegen/runtime/types"

	"github.com/Kup1ng/CtrlZ-Panel/internal/api/gen"
	"github.com/Kup1ng/CtrlZ-Panel/internal/auth/audit"
	"github.com/Kup1ng/CtrlZ-Panel/internal/claimlink"
	"github.com/Kup1ng/CtrlZ-Panel/internal/endpoints"
	"github.com/Kup1ng/CtrlZ-Panel/internal/httpx"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
	"github.com/Kup1ng/CtrlZ-Shared/netclass"
)

// The access routes of an Endpoint: Dynamic DNS hosts, Authorized IPs and Plain DNS claims (docs/specs/p3-endpoints.md 4, 5,
// 9.2). A handler decodes and calls internal/endpoints; nothing here writes a table.

// ---------------------------------------------------------------------------
// Conversions.

func authorizedOut(r store.AuthorizedRow) gen.AuthorizedIP {
	return gen.AuthorizedIP{Id: openapi_types.UUID(r.ID), Cidr: r.CIDR.String(), Source: gen.AuthorizedIPSource(r.Source), CleanupOptIn: r.CleanupOptIn,
		City: r.City, Isp: r.ISP, LastSeenAt: r.LastSeenAt, CreatedAt: r.CreatedAt, IsCurrent: r.IsCurrent}
}

func authorizedListOut(rows []store.AuthorizedRow) []gen.AuthorizedIP {
	out := make([]gen.AuthorizedIP, 0, len(rows))
	for _, r := range rows {
		out = append(out, authorizedOut(r))
	}
	return out
}

func ddnsOut(h store.DDNSHostRow) gen.DdnsHost {
	ips := h.LastIPs
	if ips == nil {
		ips = []string{}
	}
	return gen.DdnsHost{Id: openapi_types.UUID(h.ID), Hostname: h.Hostname, LastResolvedAt: h.LastResolvedAt, LastIps: ips, LastError: h.LastError}
}

func claimOut(c store.ClaimRow, city, isp *string) gen.IPClaim {
	out := gen.IPClaim{Id: openapi_types.UUID(c.ID), Cidr: c.CIDR.String(), State: gen.IPClaimState(c.State), Source: gen.IPClaimSource(c.Source),
		CreatedAt: c.CreatedAt, ProvenAt: c.ProvenAt, LastSeenAt: c.LastSeenAt, AutoDelete: c.AutoDelete, City: city, Isp: isp}
	return out
}

// ---------------------------------------------------------------------------
// DDNS hosts.

// ListDdnsHosts is GET /endpoints/{id}/ddns-hosts.
func (s *Server) ListDdnsHosts(ctx context.Context, req gen.ListDdnsHostsRequestObject) (gen.ListDdnsHostsResponseObject, error) {
	pr, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	out := gen.ListDdnsHosts200JSONResponse{Hosts: []gen.DdnsHost{}}
	err = s.readTenant(ctx, pr.TenantID, func(tx store.Tx) error {
		if _, ok, err := tx.EndpointGetPlain(uuid.UUID(req.Id)); err != nil {
			return err
		} else if !ok {
			return httpx.NotFound()
		}
		rows, err := tx.DDNSHostList(uuid.UUID(req.Id))
		for _, h := range rows {
			out.Hosts = append(out.Hosts, ddnsOut(h))
		}
		return err
	})
	return out, err
}

// CreateDdnsHost is POST /endpoints/{id}/ddns-hosts.
func (s *Server) CreateDdnsHost(ctx context.Context, req gen.CreateDdnsHostRequestObject) (gen.CreateDdnsHostResponseObject, error) {
	if req.Body == nil {
		return nil, httpx.BadRequest()
	}
	pr, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	h, err := s.ep.CreateDDNSHost(ctx, s.d.Store, pr.TenantID, epWrite(), uuid.UUID(req.Id), req.Body.Hostname)
	if err != nil {
		return nil, profileError(err)
	}
	return gen.CreateDdnsHost201JSONResponse(ddnsOut(h)), nil
}

// DeleteDdnsHost is POST /endpoints/{id}/ddns-hosts/{hid}:delete.
func (s *Server) DeleteDdnsHost(ctx context.Context, req gen.DeleteDdnsHostRequestObject) (gen.DeleteDdnsHostResponseObject, error) {
	if req.Body == nil {
		return nil, httpx.BadRequest()
	}
	pr, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	a, err := s.endpointAuth(ctx, pr, req.Body.LockPasswords)
	if err != nil {
		return nil, err
	}
	if err := s.ep.DeleteDDNSHost(ctx, s.d.Store, pr.TenantID, epWrite(), a, uuid.UUID(req.Id), uuid.UUID(req.Hid), httpx.ClientIPFrom(ctx)); err != nil {
		return nil, profileError(err)
	}
	return gen.DeleteDdnsHost204Response{}, nil
}

// ---------------------------------------------------------------------------
// Authorized IPs.

// ListAuthorizedIps is GET /endpoints/{id}/authorized-ips.
func (s *Server) ListAuthorizedIps(ctx context.Context, req gen.ListAuthorizedIpsRequestObject) (gen.ListAuthorizedIpsResponseObject, error) {
	pr, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	cur, err := decodeOwnedCursor(req.Params.Cursor, pr.TenantID)
	if err != nil {
		return nil, err
	}
	f := store.AuthorizedFilter{Endpoint: uuid.UUID(req.Id), Q: str(req.Params.Q), Current: httpx.ClientIPFrom(ctx), Limit: pageLimit(req.Params.Limit) + 1,
		HasAfter: !cur.At.IsZero(), AfterAt: cur.At, AfterID: cur.ID}
	out := gen.ListAuthorizedIps200JSONResponse{Items: []gen.AuthorizedIP{}}
	err = s.snapshotTx(ctx, pr.TenantID, func(tx store.Tx) error {
		if _, ok, err := tx.EndpointGetPlain(f.Endpoint); err != nil {
			return err
		} else if !ok {
			return httpx.NotFound()
		}
		rows, err := tx.AuthorizedList(f)
		if err != nil {
			return err
		}
		if len(rows) > f.Limit-1 {
			rows = rows[:f.Limit-1]
			c := encodeCursor(pr.TenantID, rows[len(rows)-1].CreatedAt, rows[len(rows)-1].ID)
			out.NextCursor = &c
		}
		out.Items = authorizedListOut(s.placeAuthorized(rows))
		return nil
	})
	return out, err
}

// AddAuthorizedIps is POST /endpoints/{id}/authorized-ips.
func (s *Server) AddAuthorizedIps(ctx context.Context, req gen.AddAuthorizedIpsRequestObject) (gen.AddAuthorizedIpsResponseObject, error) {
	if req.Body == nil {
		return nil, httpx.BadRequest()
	}
	pr, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	rows, err := s.ep.AddAuthorized(ctx, s.d.Store, pr.TenantID, epWrite(), uuid.UUID(req.Id), req.Body.Cidrs, httpx.ClientIPFrom(ctx))
	if err != nil {
		return nil, profileError(err)
	}
	return gen.AddAuthorizedIps201JSONResponse{Items: authorizedListOut(s.placeAuthorized(rows))}, nil
}

// PatchAuthorizedIp is PATCH /endpoints/{id}/authorized-ips/{aid}.
func (s *Server) PatchAuthorizedIp(ctx context.Context, req gen.PatchAuthorizedIpRequestObject) (gen.PatchAuthorizedIpResponseObject, error) {
	if req.Body == nil {
		return nil, httpx.BadRequest()
	}
	pr, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	a, err := s.endpointAuth(ctx, pr, req.Body.LockPasswords)
	if err != nil {
		return nil, err
	}
	row, err := s.ep.SetCleanupOptIn(ctx, s.d.Store, pr.TenantID, epWrite(), a, uuid.UUID(req.Id), uuid.UUID(req.Aid), req.Body.CleanupOptIn, httpx.ClientIPFrom(ctx))
	if err != nil {
		return nil, profileError(err)
	}
	return gen.PatchAuthorizedIp200JSONResponse(authorizedOut(s.placeAuthorized([]store.AuthorizedRow{row})[0])), nil
}

// DeleteAuthorizedIps is POST /endpoints/{id}/authorized-ips:delete.
func (s *Server) DeleteAuthorizedIps(ctx context.Context, req gen.DeleteAuthorizedIpsRequestObject) (gen.DeleteAuthorizedIpsResponseObject, error) {
	if req.Body == nil {
		return nil, httpx.BadRequest()
	}
	pr, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	a, err := s.endpointAuth(ctx, pr, req.Body.LockPasswords)
	if err != nil {
		return nil, err
	}
	if err := s.ep.DeleteAuthorized(ctx, s.d.Store, pr.TenantID, epWrite(), a, uuid.UUID(req.Id), uuidList(&req.Body.Ids), httpx.ClientIPFrom(ctx)); err != nil {
		return nil, profileError(err)
	}
	return gen.DeleteAuthorizedIps204Response{}, nil
}

// ---------------------------------------------------------------------------
// Plain DNS claims.

// ListIpClaims is GET /endpoints/{id}/ip-claims.
func (s *Server) ListIpClaims(ctx context.Context, req gen.ListIpClaimsRequestObject) (gen.ListIpClaimsResponseObject, error) {
	pr, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	out := gen.ListIpClaims200JSONResponse{Claims: []gen.IPClaim{}}
	err = s.readTenant(ctx, pr.TenantID, func(tx store.Tx) error {
		out.Claims = out.Claims[:0]
		if _, ok, err := tx.EndpointGetPlain(uuid.UUID(req.Id)); err != nil {
			return err
		} else if !ok {
			return httpx.NotFound()
		}
		rows, err := tx.ClaimList(uuid.UUID(req.Id))
		for _, c := range rows {
			city, isp := s.placeOf(c.CIDR)
			out.Claims = append(out.Claims, claimOut(c, city, isp))
		}
		return err
	})
	return out, err
}

// SetIpClaimAutoDelete is PATCH /endpoints/{id}/ip-claims/{claim_id}: the toggle beside an address (owner answer 73).
func (s *Server) SetIpClaimAutoDelete(ctx context.Context, req gen.SetIpClaimAutoDeleteRequestObject) (gen.SetIpClaimAutoDeleteResponseObject, error) {
	if req.Body == nil {
		return nil, httpx.BadRequest()
	}
	pr, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	c, err := s.ep.SetAutoDelete(ctx, s.d.Store, pr.TenantID, epWrite(), uuid.UUID(req.Id), uuid.UUID(req.ClaimId), req.Body.AutoDelete)
	if err != nil {
		return nil, profileError(err)
	}
	city, isp := s.placeOf(c.CIDR)
	return gen.SetIpClaimAutoDelete200JSONResponse(claimOut(c, city, isp)), nil
}

// claimLinkURL is the address of a link: https://<claim host>/c/<value> (P3 7.5). The host is the claim host and never the panel
// host, so a person who opens it from a dual-stack network reaches the IPv4 name.
func (s *Server) claimLinkURL(value string) string {
	return "https://" + s.d.ClaimHost + "/c/" + value
}

func (s *Server) claimLinkOut(l endpoints.LinkOut) gen.ClaimLink {
	if !l.Has() {
		return gen.ClaimLink{}
	}
	at := l.CreatedAt
	if s.d.ClaimHost == "" {
		// No claim host, no URL: a link on the panel host would be a name the route does not answer on.
		return gen.ClaimLink{CreatedAt: &at}
	}
	u := s.claimLinkURL(l.Value.Reveal())
	return gen.ClaimLink{Url: &u, CreatedAt: &at}
}

// GetClaimLink is GET /endpoints/{id}/claim-link: the one route that returns the value.
func (s *Server) GetClaimLink(ctx context.Context, req gen.GetClaimLinkRequestObject) (gen.GetClaimLinkResponseObject, error) {
	pr, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	l, err := s.ep.GetClaimLink(ctx, s.d.Store, pr.TenantID, uuid.UUID(req.Id))
	if err != nil {
		return nil, profileError(err)
	}
	return gen.GetClaimLink200JSONResponse(s.claimLinkOut(l)), nil
}

// RotateClaimLink is POST /endpoints/{id}/claim-link:rotate: the first link, or a new one that ends the old at once. Claims stay.
func (s *Server) RotateClaimLink(ctx context.Context, req gen.RotateClaimLinkRequestObject) (gen.RotateClaimLinkResponseObject, error) {
	pr, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	l, err := s.ep.RotateClaimLink(ctx, s.d.Store, pr.TenantID, epWrite(), uuid.UUID(req.Id), func(tx store.Tx) error {
		return audit.Tenant(tx, pr.UserID, httpx.ClientIPFrom(tx.Context()), audit.ClaimLinkRotate{EndpointID: uuid.UUID(req.Id)})
	})
	if err != nil {
		return nil, profileError(err)
	}
	return gen.RotateClaimLink200JSONResponse(s.claimLinkOut(l)), nil
}

// PressClaimLink is POST /public/claim-link (P3 7.5). The pipeline has already judged the host, the transport and the cross-site
// headers (httpx.ClaimGate), screened the tag and charged claim-link-value on the value's hash (linkKey). What is left is the source,
// the lookup, and the two presses.
func (s *Server) PressClaimLink(ctx context.Context, req gen.PressClaimLinkRequestObject) (gen.PressClaimLinkResponseObject, error) {
	if s.d.ClaimHost == "" {
		// No claim host: the route is not served, so the panel host never answers a press without the checks of the claim gate.
		return nil, httpx.NotFound()
	}
	if req.Body == nil {
		return nil, httpx.NotFound()
	}
	_, canonical, ok := s.claimLinks.Screen(req.Body.Link)
	if !ok {
		return nil, httpx.NotFound()
	}
	// Step 3: an IPv6 source, or one of a class other than public, can never claim; the same 422 for every value tells a caller nothing
	// of which values are live.
	src := httpx.ClientIPFrom(ctx).Unmap()
	switch {
	case !src.IsValid():
		return nil, httpx.NotFound()
	case !src.Is4():
		return nil, httpx.New(http.StatusUnprocessableEntity, httpx.CodeValidationFailed).WithFields(httpx.FieldError{Name: "/source", Code: endpoints.CodeUnsupportedFamily})
	case !netclass.IsPublic(src):
		return nil, httpx.New(http.StatusUnprocessableEntity, httpx.CodeValidationFailed).WithFields(httpx.FieldError{Name: "/source", Code: endpoints.CodeReservedRange})
	}
	info, found, err := s.ep.ClaimLinkLookup(ctx, s.d.Store, canonical)
	if err != nil {
		return nil, err
	}
	if !found {
		httpx.MarkLinkDead(ctx)
		return nil, httpx.NotFound()
	}
	if info.TenantStatus != "active" {
		return nil, httpx.NotFound()
	}
	confirm := req.Body.Confirm != nil && bool(*req.Body.Confirm)
	if confirm && httpx.FromBrowser(ctx) {
		// A browser is believed on a confirmation only after a pause since a first press of this link from this address: a double click on a
		// link a stranger sent would otherwise confirm before the account code could be compared (P3 7.5 Two presses). A confirmation
		// that is too early, or has no ticket, is answered as a first press, which writes nothing.
		confirm = false
		if req.Body.Ticket != nil {
			age, genuine := s.claimLinks.PressTicketAge(*req.Body.Ticket, canonical, src, s.now())
			confirm = genuine && age >= claimlink.PressMinAge && age <= claimlink.PressMaxAge
		}
	}
	if !confirm {
		// The first press writes nothing: the account code and the address, for the page to show before the second, and the ticket the
		// second hands back.
		tk := s.claimLinks.PressTicket(canonical, src, s.now())
		return gen.PressClaimLink200JSONResponse{AccountCode: &info.AccountCode, Address: src.String(), Ticket: &tk}, nil
	}
	// Step 7: how fast a leaked link, or two accounts behind one address, can move the claims of one Endpoint. Both budgets bound the
	// rows a press WRITES, so a press that writes none gives its units back below: a router's scheduled script line is a confirmed press
	// every few minutes and almost every one ends already_linked, and charging those would use up the hour of the tenant (or of a few leaked
	// links of it) and refuse the one press that moves an address (A-r2-2, A-r2-6).
	epKey := info.EndpointID.String()
	if ok, err := s.claimEndpoint.AllowKey(ctx, epKey); err != nil {
		return nil, err
	} else if !ok {
		return nil, httpx.New(http.StatusTooManyRequests, httpx.CodeRateLimited).WithRetry(time.Minute)
	}
	if ok, err := s.claimTenant.Allow(ctx, info.TenantID); err != nil {
		s.claimEndpoint.RefundKey(ctx, epKey)
		return nil, err
	} else if !ok {
		// The tenant's budget refused: the Endpoint's unit was not spent on a press that happened.
		s.claimEndpoint.RefundKey(ctx, epKey)
		return nil, httpx.New(http.StatusTooManyRequests, httpx.CodeRateLimited).WithRetry(time.Minute)
	}
	out, err := s.ep.PressClaimLink(ctx, s.d.Store, epWrite(), info, canonical, src)
	if err != nil || out.Outcome != "linked" {
		s.claimEndpoint.RefundKey(ctx, epKey)
		s.claimTenant.Refund(ctx, info.TenantID)
	}
	if err != nil {
		var e *endpoints.Error
		if errors.As(err, &e) && e.Kind == endpoints.KindNotFound {
			httpx.MarkLinkDead(ctx)
		}
		return nil, profileError(err)
	}
	legacy := []string{}
	for _, a := range out.Legacy {
		if a.IsValid() {
			legacy = append(legacy, a.String())
		}
	}
	oc := gen.ClaimLinkAnswerOutcome(out.Outcome)
	return gen.PressClaimLink200JSONResponse{Address: out.Address.String(), Outcome: &oc, Legacy: &legacy}, nil
}

// ReleaseIpClaim is POST /endpoints/{id}/ip-claims/{claim_id}:release.
func (s *Server) ReleaseIpClaim(ctx context.Context, req gen.ReleaseIpClaimRequestObject) (gen.ReleaseIpClaimResponseObject, error) {
	if req.Body == nil {
		return nil, httpx.BadRequest()
	}
	pr, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	a, err := s.endpointAuth(ctx, pr, req.Body.LockPasswords)
	if err != nil {
		return nil, err
	}
	record := func(tx store.Tx) error {
		return audit.Tenant(tx, pr.UserID, httpx.ClientIPFrom(tx.Context()), audit.IPClaimRelease{EndpointID: uuid.UUID(req.Id), ClaimID: uuid.UUID(req.ClaimId)})
	}
	if err := s.ep.ReleaseClaim(ctx, s.d.Store, pr.TenantID, epWrite(), a, uuid.UUID(req.Id), uuid.UUID(req.ClaimId), record); err != nil {
		return nil, profileError(err)
	}
	return gen.ReleaseIpClaim204Response{}, nil
}
