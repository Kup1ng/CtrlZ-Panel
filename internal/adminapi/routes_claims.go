package adminapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"

	"github.com/google/uuid"
	openapi_types "github.com/oapi-codegen/runtime/types"

	"github.com/Kup1ng/CtrlZ-Panel/internal/adminapi/gen"
	"github.com/Kup1ng/CtrlZ-Panel/internal/auth/audit"
	"github.com/Kup1ng/CtrlZ-Panel/internal/auth/session"
	"github.com/Kup1ng/CtrlZ-Panel/internal/httpx"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// IP claims in the admin console (p7-admin-ops 6, package B3).
//
// The model of claims is the one of D82 (p3-endpoints 4.6), which came after the text of section 6: a claim is `active` (proven by a press of
// the Endpoint's link, or a range support made), `suspended` or `released`, and the CHECKs of ip_claims refuse any other state. So a claim
// never waits for an approval, and the approve and unapprove routes have nothing to change: each answers 404 for a claim that is not the
// tenant's and 409 claim_state for one that is. A suspension is lifted to `released` and not to the old `pending_proof`, since the tenant
// proves the address again only by pressing its link (6.3 as built).

// claimRefusal is why one claim cannot take the move asked of it. It is an error so that the body of a transaction can end the transaction
// (a refused move writes nothing, notice and audit row included) and the caller still tell the two refusals apart.
type claimRefusal string

func (r claimRefusal) Error() string { return "adminapi: claim refused: " + string(r) }

const (
	refusedNotFound claimRefusal = "not_found"
	refusedState    claimRefusal = "claim_state"
)

// refusalError maps a refusal to the answer of a single-claim route; any other error goes on unchanged.
func refusalError(err error) error {
	var r claimRefusal
	if !errors.As(err, &r) {
		return err
	}
	if r == refusedNotFound {
		return httpx.NotFound()
	}
	return httpx.New(http.StatusConflict, httpx.CodeClaimState)
}

func claimOut(c store.AdminClaimRow) gen.AdminIpClaim {
	return gen.AdminIpClaim{
		Id: c.ID, TenantId: c.TenantID, TenantPhoneE164: c.Phone, EndpointId: c.EndpointID, Cidr: c.CIDR,
		State: gen.AdminIpClaimState(c.State), Source: gen.AdminIpClaimSource(c.Source), ProvenAt: timePtr(c.ProvenAt),
		ApprovedByAdmin: c.Approved, Overlaps: c.Overlaps, CreatedAt: c.CreatedAt.UTC(),
	}
}

// ListIpClaims is GET /ip-claims (6.1). A row holds no name and no query.
func (s *Server) ListIpClaims(ctx context.Context, req gen.ListIpClaimsRequestObject) (gen.ListIpClaimsResponseObject, error) {
	before, err := uuidCursor(req.Params.Cursor)
	if err != nil {
		return nil, err
	}
	view := "waiting"
	if req.Params.View != nil {
		view = string(*req.Params.View)
	}
	var tenant uuid.UUID
	if req.Params.TenantId != nil {
		tenant = uuid.UUID(*req.Params.TenantId)
	}
	limit := pageLimit(req.Params.Limit)
	out := gen.AdminIpClaimPage{Items: []gen.AdminIpClaim{}}
	// A filter on the nil UUID is a filter on a tenant that does not exist: an empty page, not the store's "no filter" (which lists every tenant).
	if req.Params.TenantId != nil && tenant == uuid.Nil {
		return gen.ListIpClaims200JSONResponse(out), nil
	}
	err = s.readGlobal(ctx, func(g store.GlobalTx) error {
		rows, err := g.AdminClaimsPage(view, tenant, before, limit+1)
		if err != nil {
			return err
		}
		if len(rows) > limit {
			rows = rows[:limit]
			out.NextCursor = ptr(encodeKey(rows[len(rows)-1].ID.String()))
		}
		for _, r := range rows {
			out.Items = append(out.Items, claimOut(r))
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return gen.ListIpClaims200JSONResponse(out), nil
}

// ApproveIpClaim is POST /tenants/{tenant_id}/ip-claims/{claim_id}:approve (6.2). See the note at the top: under D82 no claim can wait for an
// approval, so a claim of the tenant is claim_state and nothing is written, not an audit row, an event or a column.
func (s *Server) ApproveIpClaim(ctx context.Context, req gen.ApproveIpClaimRequestObject) (gen.ApproveIpClaimResponseObject, error) {
	if req.Body == nil {
		return nil, httpx.BadRequest()
	}
	if err := s.claimIsRefusedAlways(ctx, uuid.UUID(req.TenantId), uuid.UUID(req.ClaimId)); err != nil {
		return nil, err
	}
	return nil, httpx.New(http.StatusConflict, httpx.CodeClaimState)
}

// UnapproveIpClaim is POST /tenants/{tenant_id}/ip-claims/{claim_id}:unapprove (6.2), refused like ApproveIpClaim.
func (s *Server) UnapproveIpClaim(ctx context.Context, req gen.UnapproveIpClaimRequestObject) (gen.UnapproveIpClaimResponseObject, error) {
	if req.Body == nil {
		return nil, httpx.BadRequest()
	}
	if err := s.claimIsRefusedAlways(ctx, uuid.UUID(req.TenantId), uuid.UUID(req.ClaimId)); err != nil {
		return nil, err
	}
	return nil, httpx.New(http.StatusConflict, httpx.CodeClaimState)
}

// claimIsRefusedAlways is the tenant check of the two routes that cannot succeed: a claim that is not this tenant's is 404, as everywhere.
func (s *Server) claimIsRefusedAlways(ctx context.Context, tenant, claim uuid.UUID) error {
	if tenant == uuid.Nil { // passes the schema pattern, names no tenant (WithTenant refuses it with ErrNilTenant, which would be a 500)
		return httpx.NotFound()
	}
	err := s.d.Store.WithTenant(ctx, tenant, store.TxOpts{ReadOnly: true}, func(tx store.Tx) error {
		if _, ok, err := tx.AdminClaimGet(claim); err != nil {
			return err
		} else if !ok {
			return refusedNotFound
		}
		return nil
	})
	return adminError(refusalError(err))
}

// reasonOf is the audit form of a reason the schema already limited to the list.
func reasonOf(r gen.AdminReason) (audit.AdminReason, error) {
	v, ok := audit.ParseAdminReason(string(r))
	if !ok {
		return "", errValidation("/reason", "invalid")
	}
	return v, nil
}

// claimNotice writes the tenant's notice of an admin act on one of its claims. params are the address and, for a suspension, whether the
// free DNS answers that network now. It runs before the claim row is touched because notifications rank below ip_claims in the lock order
// (internal/lockrank), and it is undone with the rest when the move is refused.
func claimNotice(tx store.Tx, kind, severity string, params map[string]string) error {
	b, err := json.Marshal(params)
	if err != nil {
		return err
	}
	return tx.NotificationAdd(kind, severity, b)
}

// The notice kinds of 6.2 and 6.3 and their texts are in packages/i18n/messages/*/shell.json (notifications.kinds).
const (
	noticeClaimSuspended = "claim_suspended"
	noticeClaimLifted    = "claim_lifted"
)

// suspendClaim moves one claim to suspended in one transaction of the claim's tenant (6.3). Order of the statements, by the lock order: the
// notice (rank 440), the Endpoint's row, which every claim function takes first (p3 3.7), the claim, the event row, the mark of the outbox
// and the audit row last. A refusal is returned as a claimRefusal, which rolls the whole transaction back.
func (s *Server) suspendClaim(ctx context.Context, p session.AdminPrincipal, tenant, claim uuid.UUID, reason audit.AdminReason, note string) error {
	// The nil UUID passes the schema pattern but names no tenant; WithTenant would answer ErrNilTenant (a 500 here), so it is a claim that is not found.
	if tenant == uuid.Nil {
		return refusedNotFound
	}
	return s.d.Store.WithTenant(ctx, tenant, store.TxOpts{}, func(tx store.Tx) error {
		row, ok, err := tx.AdminClaimGet(claim)
		if err != nil {
			return err
		}
		if !ok {
			return refusedNotFound
		}
		if row.State != "active" {
			return refusedState
		}
		free, err := tx.FreeDNSEnabled()
		if err != nil {
			return err
		}
		freeWord := "no"
		if free {
			freeWord = "yes"
		}
		if err := claimNotice(tx, noticeClaimSuspended, "warning", map[string]string{"cidr": row.CIDR, "free_dns": freeWord}); err != nil {
			return err
		}
		if found, err := tx.EndpointsLock([]uuid.UUID{row.EndpointID}); err != nil {
			return err
		} else if len(found) != 1 {
			return refusedNotFound
		}
		if moved, err := tx.AdminClaimSuspend(claim); err != nil {
			return err
		} else if !moved {
			return refusedState
		}
		if err := tx.AdminEventAdd("claim.suspend", string(reason), note, p.AdminID); err != nil {
			return err
		}
		// The claim leaves the compiled set, so the nodes must be told; the hub sends the claim revocation from the diff (p4 5.5).
		if err := store.MarkDirty(tx, store.AggregateEndpointSet, tx.TenantID()); err != nil {
			return err
		}
		_, err = audit.Admin(audit.OnTenant(tx), s.now(), p.AdminID, httpx.ClientIPFrom(tx.Context()), audit.ClaimSuspend{Claim: claim, Tenant: tenant, Reason: reason})
		return err
	})
}

// SuspendIpClaims is POST /ip-claims:suspend (6.3): up to 200 claims, one transaction each, so a claim that cannot be suspended is named in the
// answer and does not stop the others. An error that is not a refusal (the database failed) ends the call; what was done stays done and a
// second call reports it as claim_state.
func (s *Server) SuspendIpClaims(ctx context.Context, req gen.SuspendIpClaimsRequestObject) (gen.SuspendIpClaimsResponseObject, error) {
	if req.Body == nil {
		return nil, httpx.BadRequest()
	}
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	reason, err := reasonOf(req.Body.Reason)
	if err != nil {
		return nil, err
	}
	note := deref(req.Body.Note)
	// Every transaction keeps the batch id WithTenant gives it, on purpose. The outbox mark is unique on (tenant, aggregate, batch), so two
	// claims of one tenant under one shared batch id write one row: if the compiler reads and deletes that row between the two commits, the
	// second suspension is never compiled and the nodes keep serving a claim the admin suspended in an incident. A mark of its own per claim
	// cannot be dropped. The nodes still do not get one entry per claim: the compiler packs the tenants of a pass into entries by size
	// (compiler pack), not by batch id.
	type result = struct {
		ClaimId  openapi_types.UUID                      `json:"claim_id"`
		Outcome  gen.SuspendIpClaimsResultResultsOutcome `json:"outcome"`
		TenantId openapi_types.UUID                      `json:"tenant_id"`
	}
	out := gen.SuspendIpClaimsResult{Results: make([]result, 0, len(req.Body.Items))}
	for _, it := range req.Body.Items {
		outcome := gen.SuspendIpClaimsResultResultsOutcomeSuspended
		err := s.suspendClaim(ctx, p, uuid.UUID(it.TenantId), uuid.UUID(it.ClaimId), reason, note)
		var r claimRefusal
		switch {
		case err == nil:
		case errors.As(err, &r) && r == refusedNotFound:
			outcome = gen.SuspendIpClaimsResultResultsOutcomeNotFound
		case errors.As(err, &r):
			outcome = gen.SuspendIpClaimsResultResultsOutcomeClaimState
		default:
			return nil, adminError(err)
		}
		out.Results = append(out.Results, result{ClaimId: it.ClaimId, TenantId: it.TenantId, Outcome: outcome})
	}
	return gen.SuspendIpClaims200JSONResponse(out), nil
}

// LiftIpClaim is POST /tenants/{tenant_id}/ip-claims/{claim_id}:lift (6.3). It ends the suspension by releasing the claim: the address may
// belong to another tenant by now, and only a new press of the Endpoint's link decides (never `active` from here). Nothing compiled
// changes, because a suspended claim was never compiled, so there is no mark.
func (s *Server) LiftIpClaim(ctx context.Context, req gen.LiftIpClaimRequestObject) (gen.LiftIpClaimResponseObject, error) {
	if req.Body == nil {
		return nil, httpx.BadRequest()
	}
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	reason, err := reasonOf(req.Body.Reason)
	if err != nil {
		return nil, err
	}
	note := deref(req.Body.Note)
	tenant, claim := uuid.UUID(req.TenantId), uuid.UUID(req.ClaimId)
	if tenant == uuid.Nil { // see suspendClaim
		return nil, httpx.NotFound()
	}
	var out store.AdminClaimRow
	err = s.d.Store.WithTenant(ctx, tenant, store.TxOpts{}, func(tx store.Tx) error {
		row, ok, err := tx.AdminClaimGet(claim)
		if err != nil {
			return err
		}
		if !ok {
			return refusedNotFound
		}
		if row.State != "suspended" {
			return refusedState
		}
		if err := claimNotice(tx, noticeClaimLifted, "info", map[string]string{"cidr": row.CIDR}); err != nil {
			return err
		}
		if found, err := tx.EndpointsLock([]uuid.UUID{row.EndpointID}); err != nil {
			return err
		} else if len(found) != 1 {
			return refusedNotFound
		}
		if moved, err := tx.AdminClaimLift(claim); err != nil {
			return err
		} else if !moved {
			return refusedState
		}
		if err := tx.AdminEventAdd("claim.lift", string(reason), note, p.AdminID); err != nil {
			return err
		}
		// The answer is read before the audit row, which ranks last: nothing is read after it.
		var found bool
		if out, found, err = tx.AdminClaimGet(claim); err != nil {
			return err
		} else if !found {
			return refusedNotFound
		}
		if _, err := audit.Admin(audit.OnTenant(tx), s.now(), p.AdminID, httpx.ClientIPFrom(tx.Context()), audit.ClaimLift{Claim: claim, Tenant: tenant, Reason: reason}); err != nil {
			return err
		}
		return nil
	})
	if err != nil {
		return nil, adminError(refusalError(err))
	}
	return gen.LiftIpClaim200JSONResponse(claimOut(out)), nil
}
