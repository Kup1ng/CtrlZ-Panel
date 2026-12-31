package adminapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/adminapi/gen"
	"github.com/Kup1ng/CtrlZ-Panel/internal/auth/audit"
	"github.com/Kup1ng/CtrlZ-Panel/internal/auth/phone"
	"github.com/Kup1ng/CtrlZ-Panel/internal/httpx"
	"github.com/Kup1ng/CtrlZ-Panel/internal/secret"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// The routes of the admin console that act on one account (p7-admin-ops 5, package B2): the support page, suspension, an Endpoint hold, resets,
// a forced logout, deletion and its undo, and the removal of a profile lock.
//
// Every one runs in one WithTenant transaction on the tenant of the path, so a child id of another tenant (a user, an Endpoint, a profile)
// finds no row and answers 404. The order inside a transaction is the order of internal/lockrank: the definer function or the UPDATE, then
// MarkDirty, the notice, the row of tenant_admin_events, and the chained audit row last. A refusal is an error returned from the callback,
// which rolls the transaction back, so a refused act leaves no trace and writes no audit row (5.3).

// noteRuneLimit is the length of a note (schema AdminReasonRequest, and the CHECK of tenant_admin_events.note).
const noteRuneLimit = 300

// actReason checks the closed reason and the note of an act. The schema already holds both; this is the second check, at the point where they
// reach a table, and the one the typed audit event needs.
func actReason(reason gen.AdminReason, note *string) (audit.AdminReason, string, error) {
	r, ok := audit.ParseAdminReason(string(reason))
	if !ok {
		return "", "", errValidation("reason", "invalid")
	}
	n := deref(note)
	if utf8.RuneCountInString(n) > noteRuneLimit {
		return "", "", errValidation("note", "too_long")
	}
	return r, n, nil
}

// tenantTx runs fn as the admin on one tenant. A tenant that does not exist finds no row at its first statement, which is a 404.
func (s *Server) tenantTx(ctx context.Context, tenant uuid.UUID, fn func(store.Tx) error) error {
	return adminError(s.d.Store.WithTenant(ctx, tenant, store.TxOpts{}, fn))
}

// tenantRead is tenantTx for a GET: the support page is read in a read-only transaction, so a write added to the view later is refused by
// the database and not found in review (5.10).
func (s *Server) tenantRead(ctx context.Context, tenant uuid.UUID, fn func(store.Tx) error) error {
	return adminError(s.d.Store.WithTenant(ctx, tenant, store.TxOpts{ReadOnly: true}, fn))
}

// auditTenant writes the chained audit row of an act in the tenant's own transaction, so the act cannot commit without it.
func (s *Server) auditTenant(tx store.Tx, admin uuid.UUID, ev audit.AdminEvent) error {
	_, err := audit.Admin(audit.OnTenant(tx), s.now(), admin, httpx.ClientIPFrom(tx.Context()), ev)
	return err
}

// tenantStateOrNotFound is the answer of an act whose precondition on the status failed: no such tenant is 404, any other status is 409.
func tenantStateOrNotFound(tx store.Tx) error {
	_, ok, err := tx.AdminTenantStatus()
	if err != nil {
		return err
	}
	if !ok {
		return httpx.NotFound()
	}
	return httpx.New(http.StatusConflict, httpx.CodeTenantState)
}

// ---------------------------------------------------------------------------
// GET /tenants/{tenant_id}

// GetTenant is the support page of one account (5.1): facts and counts, no name of anything the tenant made but its locked profiles.
func (s *Server) GetTenant(ctx context.Context, req gen.GetTenantRequestObject) (gen.GetTenantResponseObject, error) {
	var view gen.TenantView
	err := s.tenantRead(ctx, uuid.UUID(req.TenantId), func(tx store.Tx) error {
		v, err := s.tenantView(tx)
		view = v
		return err
	})
	if err != nil {
		return nil, err
	}
	return gen.GetTenant200JSONResponse(view), nil
}

// tenantView reads the whole support page in the transaction of its caller, which is how an act answers with the state it left.
func (s *Server) tenantView(tx store.Tx) (gen.TenantView, error) {
	core, ok, err := tx.AdminTenantCoreRead()
	if err != nil {
		return gen.TenantView{}, err
	}
	if !ok {
		return gen.TenantView{}, httpx.NotFound()
	}
	limits, err := tx.AdminTenantLimits()
	if err != nil {
		return gen.TenantView{}, err
	}
	// api_tokens.expires_at is on the application clock, so the instant the count is taken at is ours (clocks.yaml, args).
	usage, err := tx.AdminTenantUsage(s.now())
	if err != nil {
		return gen.TenantView{}, err
	}
	sec, err := tx.AdminSecurityCounts()
	if err != nil {
		return gen.TenantView{}, err
	}
	eps, err := tx.AdminEndpoints()
	if err != nil {
		return gen.TenantView{}, err
	}
	claims, err := tx.AdminClaims()
	if err != nil {
		return gen.TenantView{}, err
	}
	locked, err := tx.AdminLockedProfiles()
	if err != nil {
		return gen.TenantView{}, err
	}
	feedback, err := tx.AdminOpenFeedback()
	if err != nil {
		return gen.TenantView{}, err
	}
	events, err := tx.AdminEvents()
	if err != nil {
		return gen.TenantView{}, err
	}

	v := gen.TenantView{
		// The page's acts are addressed by these two, so the answer names the account it is of.
		TenantId: core.TenantID, UserId: core.UserID,
		AdminHold: core.AdminHold, CreatedAt: core.CreatedAt.UTC(), LastLoginAt: utcPtr(core.LastLoginAt), Locale: gen.LocaleCode(core.Locale),
		DeleteUndoUntil: core.DeleteUndoUntil.UTC(), PhoneE164: core.Phone, PlanId: core.PlanID, PlanName: core.PlanName, Status: gen.TenantViewStatus(core.Status), OpenFeedback: feedback,
		Claims: []gen.AdminIpClaim{}, Endpoints: []gen.AdminEndpointRow{}, Events: []gen.TenantAdminEvent{}, LockedProfiles: []gen.LockedProfileRow{},
		Limits: make([]gen.LimitUsage, 0, len(store.LimitKeys())),
		Security: gen.TenantSecurityFacts{
			EnforcePasskey: core.Enforce, LivePasskeys: sec.LivePasskeys, LiveSessions: sec.LiveSessions, LiveApiTokens: usage["max_api_tokens"],
			OneTimePasswordExpiresAt: utcPtr(core.OneTimeExpiresAt), PasswordSet: usage["password_set"] > 0, TotpEnabled: core.TOTPOn,
		},
	}
	for i, key := range store.LimitKeys() {
		lu := gen.LimitUsage{Key: gen.PlanLimitKey(key), Limit: limits.Plan[i]}
		if o := limits.Overrides[i]; o != nil {
			lu.Limit, lu.Custom, v.HasOverrides = *o, true, true
		}
		if n, ok := usage[key]; ok { // the limits with nothing to count are absent from the usage
			lu.Used = &n
		}
		v.Limits = append(v.Limits, lu)
	}
	v.Entitlements = gen.TenantEntitlements{
		MaxProfiles: limits.Overrides[0], MaxEndpoints: limits.Overrides[1], MaxClientsPerEndpoint: limits.Overrides[2],
		MaxAuthorizedIps: limits.Overrides[3], MaxApiTokens: limits.Overrides[4], MaxRulesPerRequest: limits.Overrides[5],
		MaxRulesPerProfile: limits.Overrides[6], MaxWildcardsPerProfile: limits.Overrides[7], MaxRealtimeSessions: limits.Overrides[8],
		MaxPublishesPerHour: limits.Overrides[9], MaxIpClaims: limits.Overrides[10], MaxLogRowsPerDay: limits.Overrides[11],
	}
	for _, e := range eps {
		v.Endpoints = append(v.Endpoints, endpointRow(e))
	}
	for _, c := range claims {
		v.Claims = append(v.Claims, gen.AdminIpClaim{
			ApprovedByAdmin: c.ApprovedByAdmin, Cidr: c.CIDR, CreatedAt: c.CreatedAt.UTC(), EndpointId: c.EndpointID, Id: c.ID, Overlaps: c.Overlaps,
			ProvenAt: utcPtr(c.ProvenAt), Source: gen.AdminIpClaimSource(c.Source), State: gen.AdminIpClaimState(c.State), TenantId: core.TenantID,
			TenantPhoneE164: core.Phone,
		})
	}
	for _, p := range locked {
		v.LockedProfiles = append(v.LockedProfiles, gen.LockedProfileRow{Id: p.ID, Kind: gen.LockedProfileRowKind(p.Kind), LockedAt: p.LockedAt.UTC(), Name: p.Name})
	}
	for _, e := range events {
		ev := gen.TenantAdminEvent{Action: e.Action, At: e.At.UTC(), Id: e.ID, Reason: gen.AdminReason(e.Reason), AdminId: e.AdminID}
		if e.Note != "" {
			ev.Note = ptr(e.Note)
		}
		v.Events = append(v.Events, ev)
	}
	// A change of number that waits (5.12): the page shows it with its date and Cancel, and turns the resets off.
	if c, found, err := tx.AdminPhoneChangeOpen(core.UserID); err != nil {
		return gen.TenantView{}, err
	} else if found {
		v.PhoneChange = ptr(phoneChangeView(c))
	}
	// The steps of an erasure are shown while the account is ending, whoever began it.
	if core.Status == "deleting" {
		if er, found, err := tx.AdminTenantErasure(); err != nil {
			return gen.TenantView{}, err
		} else if found {
			v.Erasure = &gen.TenantErasureSteps{
				AnalyticsMaskedAt: utcPtr(er.AnalyticsMaskedAt), DoneAt: utcPtr(er.DoneAt), KeepAnalytics: er.KeepAnalytics, NodesClearedAt: utcPtr(er.NodesClearedAt),
				PurgedAt: utcPtr(er.PurgedAt), RequestedAt: er.RequestedAt.UTC(), RequestedBy: gen.TenantErasureStepsRequestedBy(er.RequestedBy), UndoUntil: utcPtr(er.UndoUntil),
			}
			if er.WasSuspended {
				v.Erasure.ReturnsSuspended = ptr(true)
			}
			if er.HadSuspendedClaim {
				v.Erasure.ClaimSuspensionsEnded = ptr(true)
			}
		}
	}
	return v, nil
}

func endpointRow(e store.AdminEndpoint) gen.AdminEndpointRow {
	return gen.AdminEndpointRow{
		AdminHold: e.AdminHold, AdminState: gen.AdminEndpointRowAdminState(e.AdminState), FirstQueryAt: utcPtr(e.FirstQueryAt), Id: e.ID,
		LastQueryAt: utcPtr(e.LastQueryAt), Type: e.Type,
	}
}

// utcPtr is a time in UTC, or nil.
func utcPtr(t *time.Time) *time.Time {
	if t == nil {
		return nil
	}
	u := t.UTC()
	return &u
}

// ---------------------------------------------------------------------------
// Suspend and activate (5.2)

// SuspendTenant is POST /tenants/{tenant_id}:suspend. stop_dns defaults to true.
func (s *Server) SuspendTenant(ctx context.Context, req gen.SuspendTenantRequestObject) (gen.SuspendTenantResponseObject, error) {
	if req.Body == nil {
		return nil, httpx.BadRequest()
	}
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	reason, note, err := actReason(req.Body.Reason, req.Body.Note)
	if err != nil {
		return nil, err
	}
	stop := deref(req.Body.StopDns) || req.Body.StopDns == nil
	var view gen.TenantView
	err = s.tenantTx(ctx, uuid.UUID(req.TenantId), func(tx store.Tx) error {
		moved, err := tx.AdminSuspend(stop)
		if err != nil {
			return err
		}
		if !moved {
			return tenantStateOrNotFound(tx)
		}
		// The status and the hold change what every node compiles for the account (P3 3.2).
		if err := store.MarkDirty(tx, store.AggregateEndpointSet, tx.TenantID()); err != nil {
			return err
		}
		if err := tx.AdminEventAdd("tenant.suspend", string(reason), note, p.AdminID); err != nil {
			return err
		}
		if err := s.auditTenant(tx, p.AdminID, audit.TenantSuspend{Tenant: tx.TenantID(), Reason: reason, StopDNS: stop}); err != nil {
			return err
		}
		view, err = s.tenantView(tx)
		return err
	})
	if err != nil {
		return nil, err
	}
	return gen.SuspendTenant200JSONResponse(view), nil
}

// ActivateTenant is POST /tenants/{tenant_id}:activate. A restore that left numbers unsettled is refused first (9.7).
func (s *Server) ActivateTenant(ctx context.Context, req gen.ActivateTenantRequestObject) (gen.ActivateTenantResponseObject, error) {
	if req.Body == nil {
		return nil, httpx.BadRequest()
	}
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	reason, note, err := actReason(req.Body.Reason, req.Body.Note)
	if err != nil {
		return nil, err
	}
	var view gen.TenantView
	err = s.tenantTx(ctx, uuid.UUID(req.TenantId), func(tx store.Tx) error {
		status, ok, err := tx.AdminTenantStatus()
		if err != nil {
			return err
		}
		if !ok {
			return httpx.NotFound()
		}
		if status != "suspended" {
			return httpx.New(http.StatusConflict, httpx.CodeTenantState)
		}
		unsettled, err := tx.AdminPhonesUnsettled()
		if err != nil {
			return err
		}
		if unsettled {
			return httpx.New(http.StatusConflict, httpx.CodePhoneUnsettled)
		}
		moved, err := tx.AdminActivate()
		if errors.Is(err, store.ErrConstraint) {
			// The status trigger refused: numbers became unsettled between the read above and the update.
			return httpx.New(http.StatusConflict, httpx.CodePhoneUnsettled)
		}
		if err != nil {
			return err
		}
		if !moved {
			return tenantStateOrNotFound(tx)
		}
		if err := store.MarkDirty(tx, store.AggregateEndpointSet, tx.TenantID()); err != nil {
			return err
		}
		if err := tx.AdminEventAdd("tenant.activate", string(reason), note, p.AdminID); err != nil {
			return err
		}
		if err := s.auditTenant(tx, p.AdminID, audit.TenantActivate{Tenant: tx.TenantID(), Reason: reason}); err != nil {
			return err
		}
		view, err = s.tenantView(tx)
		return err
	})
	if err != nil {
		return nil, err
	}
	return gen.ActivateTenant200JSONResponse(view), nil
}

// SetEndpointHold is PUT /tenants/{tenant_id}/endpoints/{endpoint_id}/hold. The Endpoint is looked up under the tenant of the path.
func (s *Server) SetEndpointHold(ctx context.Context, req gen.SetEndpointHoldRequestObject) (gen.SetEndpointHoldResponseObject, error) {
	if req.Body == nil {
		return nil, httpx.BadRequest()
	}
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	reason, note, err := actReason(req.Body.Reason, req.Body.Note)
	if err != nil {
		return nil, err
	}
	endpoint := uuid.UUID(req.EndpointId)
	var row gen.AdminEndpointRow
	err = s.tenantTx(ctx, uuid.UUID(req.TenantId), func(tx store.Tx) error {
		e, ok, err := tx.AdminEndpointHold(endpoint, req.Body.Held)
		if err != nil {
			return err
		}
		if !ok {
			return httpx.NotFound()
		}
		if err := store.MarkDirty(tx, store.AggregateEndpointSet, tx.TenantID()); err != nil {
			return err
		}
		if err := tx.AdminEventAdd("endpoint.hold", string(reason), note, p.AdminID); err != nil {
			return err
		}
		if err := s.auditTenant(tx, p.AdminID, audit.EndpointHold{Tenant: tx.TenantID(), EndpointID: endpoint, Held: req.Body.Held, Reason: reason}); err != nil {
			return err
		}
		row = endpointRow(e)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return gen.SetEndpointHold200JSONResponse(row), nil
}

// ---------------------------------------------------------------------------
// Reset and forced logout (5.3, 5.4)

// ResetUser is POST /tenants/{tenant_id}/users/{user_id}:reset. The definer function does the whole reset and the bounds (3 item 6); the
// route hashes a password outside the transaction, calls it, and writes the rows that belong to the admin side.
func (s *Server) ResetUser(ctx context.Context, req gen.ResetUserRequestObject) (gen.ResetUserResponseObject, error) {
	if req.Body == nil {
		return nil, httpx.BadRequest()
	}
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	reason, note, err := actReason(req.Body.Reason, req.Body.Note)
	if err != nil {
		return nil, err
	}
	kind, ok := audit.ParseResetKind(string(req.Body.Kind))
	if !ok {
		return nil, errValidation("kind", "invalid")
	}
	// The password is made and hashed under the gate, before any connection is held (5.3). Only a password reset needs one.
	var pw, hash secret.String
	if kind == audit.ResetPassword {
		if pw, err = s.d.NewOneTime(); err != nil {
			return nil, err
		}
		if hash, err = s.hasher.Hash(ctx, pw); err != nil {
			return nil, adminError(err)
		}
	}
	tenant, user := uuid.UUID(req.TenantId), uuid.UUID(req.UserId)
	var res store.UserReset
	err = s.tenantTx(ctx, tenant, func(tx store.Tx) error {
		r, err := tx.AdminUserReset(user, string(kind), hash)
		if err != nil {
			return err
		}
		if err := resetRefusal(r, s.now()); err != nil {
			return err // a refusal rolls the transaction back and writes no row
		}
		if err := tx.AdminEventAdd("user.reset", string(reason), note, p.AdminID); err != nil {
			return err
		}
		res = r
		return s.auditTenant(tx, p.AdminID, audit.UserReset{
			Tenant: tenant, UserID: user, Kind: kind, Reason: reason, RevokedSessions: r.RevokedSessions, RevokedTokens: r.RevokedTokens,
		})
	})
	if err != nil {
		return nil, err
	}
	out := gen.UserResetResult{RevokedSessions: res.RevokedSessions, RevokedTokens: res.RevokedTokens}
	if kind == audit.ResetPassword {
		out.OneTimePassword = ptr(pw.Reveal()) // the one place the password is revealed
		out.ExpiresAt = utcPtr(res.ExpiresAt)
	}
	return gen.ResetUser200JSONResponse(out), nil
}

// resetRefusal turns the outcome of ctrlz_fn.admin_user_reset into the API's answer; nil for ok. too_soon carries the end of the wait as
// Retry-After, a hint for the page (the decision was the database's, on its own clock).
func resetRefusal(r store.UserReset, now time.Time) error {
	switch r.Outcome {
	case "ok":
		return nil
	case "not_found":
		return httpx.NotFound()
	case "too_soon":
		e := httpx.New(http.StatusConflict, httpx.CodeResetTooSoon)
		if r.RetryAt != nil {
			if d := r.RetryAt.Sub(now); d > 0 {
				e = e.WithRetry(d.Round(time.Second) + time.Second)
			}
		}
		return e
	case "daily_limit":
		return httpx.New(http.StatusConflict, httpx.CodeResetDailyLimit)
	case "use_reissue":
		return httpx.New(http.StatusConflict, httpx.CodeUseReissue)
	case "use_forgot_password":
		return httpx.New(http.StatusConflict, httpx.CodeUseForgotPassword)
	case "nothing_to_reset":
		return httpx.New(http.StatusConflict, httpx.CodeNothingToReset)
	case "sign_in_needed":
		return httpx.New(http.StatusConflict, httpx.CodeUserSignInNeeded)
	}
	// An outcome this code does not know is a deployment where the function moved ahead of the binary; refuse rather than guess.
	return httpx.Unavailable()
}

// LogoutUser is POST /tenants/{tenant_id}/users/{user_id}:logout (5.4). The order is the lock order: the user's row, the tickets, the
// sessions with their refresh tokens, then the API tokens.
func (s *Server) LogoutUser(ctx context.Context, req gen.LogoutUserRequestObject) (gen.LogoutUserResponseObject, error) {
	if req.Body == nil {
		return nil, httpx.BadRequest()
	}
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	reason, note, err := actReason(req.Body.Reason, req.Body.Note)
	if err != nil {
		return nil, err
	}
	tenant, user := uuid.UUID(req.TenantId), uuid.UUID(req.UserId)
	var out gen.RevokedCounts
	err = s.tenantTx(ctx, tenant, func(tx store.Tx) error {
		if _, ok, err := tx.OneTimePasswordLock(user); err != nil {
			return err
		} else if !ok {
			return httpx.NotFound()
		}
		if err := tx.TicketsRevoke(user); err != nil {
			return err
		}
		sessions, err := tx.RevokeUserSessions(user)
		if err != nil {
			return err
		}
		tokens := 0
		if req.Body.Tokens {
			if tokens, err = tx.AdminRevokeUserTokens(user); err != nil {
				return err
			}
		}
		if err := tx.AdminEventAdd("user.logout", string(reason), note, p.AdminID); err != nil {
			return err
		}
		out = gen.RevokedCounts{RevokedSessions: sessions, RevokedTokens: tokens}
		return s.auditTenant(tx, p.AdminID, audit.UserLogout{
			Tenant: tenant, UserID: user, Tokens: req.Body.Tokens, Reason: reason, RevokedSessions: sessions, RevokedTokens: tokens,
		})
	})
	if err != nil {
		return nil, err
	}
	return gen.LogoutUser200JSONResponse(out), nil
}

// ---------------------------------------------------------------------------
// Deletion and its undo (5.5)

// DeleteTenant is POST /tenants/{tenant_id}:delete. The number is compared after the normaliser and never stored or logged.
func (s *Server) DeleteTenant(ctx context.Context, req gen.DeleteTenantRequestObject) (gen.DeleteTenantResponseObject, error) {
	if req.Body == nil {
		return nil, httpx.BadRequest()
	}
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	reason, note, err := actReason(req.Body.Reason, req.Body.Note)
	if err != nil {
		return nil, err
	}
	typed, err := phone.Normalize(req.Body.Phone)
	if err != nil {
		return nil, errValidation("phone", "mismatch") // a number that is not one cannot be the account's
	}
	var out gen.AdminErasure
	err = s.tenantTx(ctx, uuid.UUID(req.TenantId), func(tx store.Tx) error {
		owner, ok, err := tx.AccountOwner()
		if err != nil {
			return err
		}
		if !ok {
			return httpx.NotFound()
		}
		if owner.Phone != typed {
			return errValidation("phone", "mismatch")
		}
		switch res, err := tx.AdminBeginDelete(!req.Body.KeepAnalytics); {
		case err != nil:
			return err
		case res == "ok":
		case res == "not_found":
			return httpx.NotFound()
		case res == "tenant_state":
			return httpx.New(http.StatusConflict, httpx.CodeTenantState)
		case res == "daily_limit":
			return httpx.New(http.StatusConflict, httpx.CodeDeleteDailyLimit)
		default:
			return httpx.Unavailable()
		}
		if err := tx.AdminEventAdd("tenant.delete", string(reason), note, p.AdminID); err != nil {
			return err
		}
		er, found, err := tx.AdminTenantErasure()
		if err != nil {
			return err
		}
		if !found {
			return httpx.Unavailable() // the function inserted it in this very transaction: its absence is a fault, not a state
		}
		out = erasureRow(er)
		return s.auditTenant(tx, p.AdminID, audit.TenantDelete{Tenant: tx.TenantID(), KeepAnalytics: req.Body.KeepAnalytics, Reason: reason})
	})
	if err != nil {
		return nil, err
	}
	return gen.DeleteTenant202JSONResponse(out), nil
}

// UndeleteTenant is POST /tenants/{tenant_id}:undelete.
func (s *Server) UndeleteTenant(ctx context.Context, req gen.UndeleteTenantRequestObject) (gen.UndeleteTenantResponseObject, error) {
	if req.Body == nil {
		return nil, httpx.BadRequest()
	}
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	reason, note, err := actReason(req.Body.Reason, req.Body.Note)
	if err != nil {
		return nil, err
	}
	var view gen.TenantView
	err = s.tenantTx(ctx, uuid.UUID(req.TenantId), func(tx store.Tx) error {
		switch res, err := tx.AdminUndoDelete(); {
		case errors.Is(err, store.ErrConstraint):
			// The status trigger refused `active`: a restore left a number of this account unsettled, which :activate refuses the same way.
			return httpx.New(http.StatusConflict, httpx.CodePhoneUnsettled)
		case err != nil:
			return err
		case res == "ok":
		case res == "not_found":
			return httpx.NotFound()
		case res == "not_undoable":
			// Past its grace, an erasure that has begun, or an account that is not ending: only 9.9 brings it back.
			return httpx.New(http.StatusConflict, httpx.CodeTenantState)
		default:
			return httpx.Unavailable()
		}
		if err := tx.AdminEventAdd("tenant.undelete", string(reason), note, p.AdminID); err != nil {
			return err
		}
		if err := s.auditTenant(tx, p.AdminID, audit.TenantUndelete{Tenant: tx.TenantID(), Reason: reason}); err != nil {
			return err
		}
		view, err = s.tenantView(tx)
		return err
	})
	if err != nil {
		return nil, err
	}
	return gen.UndeleteTenant200JSONResponse(view), nil
}

func erasureRow(e store.AdminErasure) gen.AdminErasure {
	return gen.AdminErasure{
		AnalyticsMaskedAt: utcPtr(e.AnalyticsMaskedAt), DoneAt: utcPtr(e.DoneAt), Id: e.ID, KeepAnalytics: e.KeepAnalytics, NodesClearedAt: utcPtr(e.NodesClearedAt),
		Overdue: e.Overdue, PurgedAt: utcPtr(e.PurgedAt), RequestedAt: e.RequestedAt.UTC(), RequestedBy: gen.AdminErasureRequestedBy(e.RequestedBy), TenantId: e.TenantID,
		UndoneAt: utcPtr(e.UndoneAt),
	}
}

// ListErasures is GET /erasures: random ids and times only, newest first.
func (s *Server) ListErasures(ctx context.Context, req gen.ListErasuresRequestObject) (gen.ListErasuresResponseObject, error) {
	before, err := uuidCursor(req.Params.Cursor)
	if err != nil {
		return nil, err
	}
	limit := pageLimit(req.Params.Limit)
	state := string(deref(req.Params.State))
	if state != "" && state != "open" && state != "done" {
		return nil, errValidation("state", "invalid")
	}
	out := gen.AdminErasurePage{Items: []gen.AdminErasure{}}
	err = s.readGlobal(ctx, func(g store.GlobalTx) error {
		rows, err := g.AdminErasuresPage(state, before, limit+1)
		if err != nil {
			return err
		}
		if len(rows) > limit {
			rows = rows[:limit]
			out.NextCursor = ptr(encodeKey(rows[len(rows)-1].ID.String()))
		}
		for _, r := range rows {
			out.Items = append(out.Items, erasureRow(r))
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return gen.ListErasures200JSONResponse(out), nil
}

// ---------------------------------------------------------------------------
// A profile's lock (5.7)

// UnlockProfile is POST /tenants/{tenant_id}/profiles/{profile_id}:unlock. One statement clears the five lock columns; a profile that is not
// locked is 409. No version moves and no outbox row is written: a lock has no effect on nodes (P2 7.3).
func (s *Server) UnlockProfile(ctx context.Context, req gen.UnlockProfileRequestObject) (gen.UnlockProfileResponseObject, error) {
	if req.Body == nil {
		return nil, httpx.BadRequest()
	}
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	reason, note, err := actReason(req.Body.Reason, req.Body.Note)
	if err != nil {
		return nil, err
	}
	profile := uuid.UUID(req.ProfileId)
	err = s.tenantTx(ctx, uuid.UUID(req.TenantId), func(tx store.Tx) error {
		name, ok, err := tx.AdminProfileUnlock(profile)
		if err != nil {
			return err
		}
		if !ok {
			exists, err := tx.AdminProfileExists(profile)
			if err != nil {
				return err
			}
			if !exists {
				return httpx.NotFound()
			}
			return httpx.New(http.StatusConflict, httpx.CodeConflict)
		}
		// The tenant's own trail: the name is theirs already, and the admin's note and reason are not in it.
		params, err := json.Marshal(map[string]string{"name": name})
		if err != nil {
			return err
		}
		if err := tx.AdminNotify("profile_unlocked_by_admin", "warning", params); err != nil {
			return err
		}
		if err := tx.AdminEventAdd("profile.unlock_admin", string(reason), note, p.AdminID); err != nil {
			return err
		}
		return s.auditTenant(tx, p.AdminID, audit.ProfileUnlockAdmin{Tenant: tx.TenantID(), ProfileID: profile, Reason: reason})
	})
	if err != nil {
		return nil, err
	}
	return gen.UnlockProfile204Response{}, nil
}
