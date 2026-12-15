package adminapi

import (
	"context"
	"errors"

	"github.com/google/uuid"
	openapi_types "github.com/oapi-codegen/runtime/types"

	"github.com/Kup1ng/CtrlZ-Panel/internal/adminapi/gen"
	"github.com/Kup1ng/CtrlZ-Panel/internal/auth/audit"
	"github.com/Kup1ng/CtrlZ-Panel/internal/httpx"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// Package B4: the plan and the own limits of one account (p7-admin-ops 7.2). Both routes act in one WithTenant transaction as ctrlz_admin on
// the tenant of the path, so tenant_isolation applies to every statement and a tenant id that is not there finds no row (404).

// adminReasonOf converts the contract's reason to the audit package's closed type.
func adminReasonOf(r gen.AdminReason) (audit.AdminReason, error) {
	reason, ok := audit.ParseAdminReason(string(r))
	if !ok {
		return "", httpx.BadRequest()
	}
	return reason, nil
}

// SetTenantPlan is PUT /tenants/{tenant_id}/plan. The whole account moves to another plan; the limits that follow the plan change with it.
func (s *Server) SetTenantPlan(ctx context.Context, req gen.SetTenantPlanRequestObject) (gen.SetTenantPlanResponseObject, error) {
	if req.Body == nil {
		return nil, httpx.BadRequest()
	}
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	reason, err := adminReasonOf(req.Body.Reason)
	if err != nil {
		return nil, err
	}
	tenant, plan := uuid.UUID(req.TenantId), uuid.UUID(req.Body.PlanId)
	note := deref(req.Body.Note)
	var out gen.TenantView
	err = adminError(s.d.Store.WithTenant(ctx, tenant, store.TxOpts{}, func(tx store.Tx) error {
		before, found, err := tx.AdminTenantPlan()
		if err != nil {
			return err
		}
		if !found {
			return httpx.NotFound()
		}
		// A plan that does not exist is a 404 for the plan id, said before anything is written.
		if ok, err := tx.AdminPlanExists(plan); err != nil {
			return err
		} else if !ok {
			return httpx.NotFound()
		}
		if before.PlanID != plan {
			moved, err := tx.AdminTenantPlanSet(plan)
			if errors.Is(err, store.ErrConstraint) {
				// The plan was deleted between the check and the write: the foreign key says what the check could not.
				return httpx.NotFound()
			}
			if err != nil {
				return err
			}
			if !moved {
				return httpx.NotFound()
			}
		}
		if err := tx.AdminEventAdd("tenant.plan_change", string(reason), note, p.AdminID); err != nil {
			return err
		}
		// Of the limits only max_clients_per_endpoint is compiled (the client_cap of P3 3.2), and the mark is written whether or not it moved in
		// this transaction's view: that view is not locked, so a plan edit or the other tenant route can commit between the read and the
		// write and the compiler may already have compiled the value in between. A mark commits with this transaction and the compile that
		// follows sees its result; for a cap that did not move it writes the same records, which emits nothing (P7B4-r1-5).
		if err := store.MarkDirty(tx, store.AggregateEndpointSet, tenant); err != nil {
			return err
		}
		if _, err := audit.Admin(audit.OnTenant(tx), s.now(), p.AdminID, httpx.ClientIPFrom(tx.Context()), audit.TenantPlanChange{
			Tenant: tenant, From: before.PlanID, To: plan, Reason: reason,
		}); err != nil {
			return err
		}
		out, err = s.tenantViewOf(tx)
		return err
	}))
	if err != nil {
		return nil, err
	}
	return gen.SetTenantPlan200JSONResponse(out), nil
}

// SetTenantEntitlements is PUT /tenants/{tenant_id}/entitlements: the whole row of the account's own limits, a null meaning the plan's value.
func (s *Server) SetTenantEntitlements(ctx context.Context, req gen.SetTenantEntitlementsRequestObject) (gen.SetTenantEntitlementsResponseObject, error) {
	if req.Body == nil {
		return nil, httpx.BadRequest()
	}
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	reason, err := adminReasonOf(req.Body.Reason)
	if err != nil {
		return nil, err
	}
	b := req.Body
	next := store.LimitOverrides{
		MaxProfiles: b.MaxProfiles, MaxEndpoints: b.MaxEndpoints, MaxClientsPerEndpoint: b.MaxClientsPerEndpoint, MaxAuthorizedIPs: b.MaxAuthorizedIps,
		MaxAPITokens: b.MaxApiTokens, MaxRulesPerRequest: b.MaxRulesPerRequest, MaxRulesPerProfile: b.MaxRulesPerProfile,
		MaxWildcardsPerProfile: b.MaxWildcardsPerProfile, MaxRealtimeSessions: b.MaxRealtimeSessions, MaxPublishesPerHour: b.MaxPublishesPerHour,
		MaxIPClaims: b.MaxIpClaims,
	}
	tenant := uuid.UUID(req.TenantId)
	note := deref(b.Note)
	var out gen.TenantView
	err = adminError(s.d.Store.WithTenant(ctx, tenant, store.TxOpts{}, func(tx store.Tx) error {
		before, found, err := tx.AdminTenantPlan()
		if err != nil {
			return err
		}
		if !found {
			return httpx.NotFound()
		}
		if err := tx.AdminEntitlementsSet(next); err != nil {
			return err
		}
		if err := tx.AdminEventAdd("tenant.caps_change", string(reason), note, p.AdminID); err != nil {
			return err
		}
		// Marked always, for the reason given in SetTenantPlan (P7B4-r1-3, r1-5).
		if err := store.MarkDirty(tx, store.AggregateEndpointSet, tenant); err != nil {
			return err
		}
		if _, err := audit.Admin(audit.OnTenant(tx), s.now(), p.AdminID, httpx.ClientIPFrom(tx.Context()), audit.TenantCapsChange{
			Tenant: tenant, Fields: capFieldsChanged(before.Own, next), Reason: reason,
		}); err != nil {
			return err
		}
		out, err = s.tenantViewOf(tx)
		return err
	}))
	if err != nil {
		return nil, err
	}
	return gen.SetTenantEntitlements200JSONResponse(out), nil
}

// capFieldsChanged names the own limits whose value now differs from the one before (a nil on either side is "the plan's"), in page order.
func capFieldsChanged(before, after store.LimitOverrides) []audit.PlanField {
	fields := [11]audit.PlanField{audit.PlanFieldProfiles, audit.PlanFieldEndpoints, audit.PlanFieldClientsPerEndpoint,
		audit.PlanFieldAuthorizedIPs, audit.PlanFieldAPITokens, audit.PlanFieldRulesPerRequest, audit.PlanFieldRulesPerProfile,
		audit.PlanFieldWildcardsPerProfile, audit.PlanFieldRealtimeSessions, audit.PlanFieldPublishesPerHour, audit.PlanFieldIPClaims}
	b, a := before.Array(), after.Array()
	out := []audit.PlanField{}
	for i := range fields {
		if (b[i] == nil) != (a[i] == nil) || (b[i] != nil && *b[i] != *a[i]) {
			out = append(out, fields[i])
		}
	}
	return out
}

// tenantViewOf is the seam of the support page's document (p7-admin-ops 5.1, 7.2). Package B2 owns TenantView and replaces this body with the
// whole of it (the Endpoints, the claims, the locked profiles, the security counts and the erasure steps). What is here is what the plan routes
// know: the account, its plan and own limits with the usage beside each, and the newest acts of admins on it. The lists that B2 fills are
// empty and the security counts zero, so a caller that needs them reads GET /tenants/{id}, which is B2's.
func (s *Server) tenantViewOf(tx store.Tx) (gen.TenantView, error) {
	core, found, err := tx.AdminTenantCoreRead()
	if err != nil {
		return gen.TenantView{}, err
	}
	if !found {
		return gen.TenantView{}, httpx.NotFound()
	}
	pl, found, err := tx.AdminTenantPlan()
	if err != nil {
		return gen.TenantView{}, err
	}
	if !found {
		return gen.TenantView{}, httpx.NotFound()
	}
	usage, err := tx.AdminTenantUsage(s.now())
	if err != nil {
		return gen.TenantView{}, err
	}
	events, err := tx.AdminEvents()
	if err != nil {
		return gen.TenantView{}, err
	}
	keys, eff, own := store.LimitOrder(), pl.Effective().Array(), pl.Own.Array()
	limits := make([]gen.LimitUsage, 0, len(keys))
	for i, k := range keys {
		lu := gen.LimitUsage{Key: gen.PlanLimitKey(k), Limit: eff[i], Custom: own[i] != nil}
		// max_rules_per_request has no count (7.4); the other ten show what the account holds.
		if u, ok := usage[k]; ok {
			lu.Used = ptr(u)
		}
		limits = append(limits, lu)
	}
	evs := make([]gen.TenantAdminEvent, 0, len(events))
	for _, e := range events {
		ev := gen.TenantAdminEvent{Id: openapi_types.UUID(e.ID), Action: e.Action, At: e.At.UTC(), Reason: gen.AdminReason(e.Reason)}
		if e.AdminID != nil {
			ev.AdminId = ptr(openapi_types.UUID(*e.AdminID))
		}
		if e.Note != "" {
			ev.Note = ptr(e.Note)
		}
		evs = append(evs, ev)
	}
	o := pl.Own
	return gen.TenantView{
		TenantId: openapi_types.UUID(core.TenantID), UserId: openapi_types.UUID(core.UserID), Status: gen.TenantViewStatus(core.Status),
		AdminHold: core.AdminHold, PhoneE164: core.Phone, Locale: gen.LocaleCode(core.Locale), CreatedAt: core.CreatedAt.UTC(),
		LastLoginAt: timePtr(core.LastLoginAt), PlanId: openapi_types.UUID(pl.PlanID), PlanName: pl.PlanName,
		HasOverrides: o.Any(), Limits: limits, Events: evs,
		Entitlements: gen.TenantEntitlements{
			MaxProfiles: o.MaxProfiles, MaxEndpoints: o.MaxEndpoints, MaxClientsPerEndpoint: o.MaxClientsPerEndpoint, MaxAuthorizedIps: o.MaxAuthorizedIPs,
			MaxApiTokens: o.MaxAPITokens, MaxRulesPerRequest: o.MaxRulesPerRequest, MaxRulesPerProfile: o.MaxRulesPerProfile,
			MaxWildcardsPerProfile: o.MaxWildcardsPerProfile, MaxRealtimeSessions: o.MaxRealtimeSessions, MaxPublishesPerHour: o.MaxPublishesPerHour,
			MaxIpClaims: o.MaxIPClaims,
		},
		Endpoints: []gen.AdminEndpointRow{}, Claims: []gen.AdminIpClaim{}, LockedProfiles: []gen.LockedProfileRow{},
		Security: gen.TenantSecurityFacts{
			EnforcePasskey: core.Enforce, TotpEnabled: core.TOTPOn, OneTimePasswordExpiresAt: timePtr(core.OneTimeExpiresAt),
			PasswordSet: usage["password_set"] > 0,
		},
	}, nil
}
