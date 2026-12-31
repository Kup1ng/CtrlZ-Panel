package adminapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"strconv"
	"time"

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
// The model of claims is the one of D82 (p3-endpoints 4.6), which came after the first text of section 6: a claim is `active` (proven by a press of
// the Endpoint link, or a range support made), `suspended` or `released`, and the CHECKs of ip_claims refuse any other state. So a claim
// never waits for an approval and the admin has no route that approves one (package B3X removed them). A suspension is lifted to `released` and
// not to the old `pending_proof`, since the tenant proves the address again only by pressing its link (6.3 as built).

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
	view := "all"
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
	noticeRangeDeleted   = "claim_range_deleted"
	// noticeRangeYielded is the kind a press writes for a released range (endpoints.NoticeRangeReleased), written here for what a new range
	// releases of an account that is being deleted.
	noticeRangeYielded = "claim_range_released"
)

// noticeReleased tells each account that is being deleted which of its addresses a new range released (p7-admin-ops 6.5): it can still
// be restored, and would otherwise find an address gone with no reason. It runs after the commit, in a transaction of the account told,
// because notifications rank before ip_claims in the lock order. A row names that account's own address and never the new holder. A
// failure is not retried or reported: the range is made, and the released claim is in the account's history.
func (s *Server) noticeReleased(ctx context.Context, released []store.ReleasedClaim) {
	bg := context.WithoutCancel(ctx)
	at := s.now().UTC()
	hour := strconv.FormatInt(at.Unix()/3600, 10)
	for _, c := range released {
		what := c.CIDR.String()
		if c.CIDR.IsSingleIP() {
			what = c.CIDR.Addr().String()
		}
		_ = s.d.Store.WithTenant(bg, c.Tenant, store.TxOpts{}, func(tx store.Tx) error {
			return tx.NotificationAddKeyed(noticeRangeYielded, "warning", map[string]string{
				"key": c.Endpoint.String() + ":" + hour + ":" + what, "endpoint_id": c.Endpoint.String(), "cidr": what, "at": at.Format(time.RFC3339),
			})
		})
	}
}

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

// DeleteIpClaimRange is POST /tenants/{tenant_id}/ip-claims/{claim_id}:delete (p7-admin-ops 6.4): support takes back a range it made. Without it the only
// way out was to suspend and then lift, which told the customer twice that they had been suspended and refused every press from inside the
// range in between. The claim goes to released in one transaction with the mark of the outbox, one neutral notice and the audit row.
func (s *Server) DeleteIpClaimRange(ctx context.Context, req gen.DeleteIpClaimRangeRequestObject) (gen.DeleteIpClaimRangeResponseObject, error) {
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
		if row.State != "active" || row.Source != "admin" {
			return refusedState
		}
		if err := claimNotice(tx, noticeRangeDeleted, "info", map[string]string{"cidr": row.CIDR}); err != nil {
			return err
		}
		if found, err := tx.EndpointsLock([]uuid.UUID{row.EndpointID}); err != nil {
			return err
		} else if len(found) != 1 {
			return refusedNotFound
		}
		if moved, err := tx.AdminClaimDeleteRange(claim); err != nil {
			return err
		} else if !moved {
			return refusedState
		}
		if err := tx.AdminEventAdd("claim.admin_delete", string(reason), note, p.AdminID); err != nil {
			return err
		}
		if err := store.MarkDirty(tx, store.AggregateEndpointSet, tx.TenantID()); err != nil {
			return err
		}
		// The answer is read before the audit row, which ranks last: nothing is read after it.
		var found bool
		if out, found, err = tx.AdminClaimGet(claim); err != nil {
			return err
		} else if !found {
			return refusedNotFound
		}
		_, err = audit.Admin(audit.OnTenant(tx), s.now(), p.AdminID, httpx.ClientIPFrom(tx.Context()), audit.ClaimAdminDelete{Claim: claim, Tenant: tenant, Reason: reason})
		return err
	})
	if err != nil {
		return nil, adminError(refusalError(err))
	}
	return gen.DeleteIpClaimRange200JSONResponse(claimOut(out)), nil
}

// rangeAddFunc is the store call the range route makes. It is a field of Server so that a test can stand between the route and the
// function (to clear the tenant setting, 6.5 "no row"); the default is the one real call, store.Tx.IPClaimAdminAdd.
type rangeAddFunc func(tx store.Tx, endpoint uuid.UUID, p netip.Prefix) (store.IPAdminAddResult, bool, error)

// parseRangePrefix reads the cidr of an admin range. It must be IPv4 and equal to its own masked form: a cidr with host bits would fail the
// `::cidr` cast inside Postgres as a 500, so it never gets there. The width and the reserved blocks are the function's to judge.
func parseRangePrefix(text string) (netip.Prefix, error) {
	p, err := netip.ParsePrefix(text)
	if err != nil || !p.Addr().Is4() || p != p.Masked() {
		return netip.Prefix{}, errValidation("cidr", "invalid")
	}
	return p, nil
}

// rangeOutcomeError is the answer of every outcome of ctrlz_fn.ip_claim_admin_add but `active`, which is nil (6.5 "Outcomes"). The body names
// no node and no other account: the page already shows the admin the nodes, and the envelope stays a code and fields.
func rangeOutcomeError(outcome string, p netip.Prefix) error {
	switch outcome {
	case "active":
		return nil
	case "not_found":
		return httpx.NotFound()
	case "unsupported":
		return errValidation("cidr", "unsupported_family")
	case "invalid_address":
		if p.Bits() < 24 || p.Bits() > 32 {
			return errValidation("cidr", "out_of_range")
		}
		return errValidation("cidr", "reserved_range")
	case "node_address":
		return httpx.New(http.StatusConflict, httpx.CodeIPUnavailable).WithFields(httpx.FieldError{Name: "cidr", Code: "node_address"})
	case "not_proven":
		return httpx.New(http.StatusConflict, httpx.CodeIPNotProven)
	case "unavailable":
		return httpx.New(http.StatusConflict, httpx.CodeIPUnavailable)
	case "quota_exceeded":
		return errValidation("max_ip_claims", "exceeded")
	}
	// invalid_batch cannot happen (WithTenant always gives a batch) and any other text is a function this code does not know: both are defects.
	return httpx.Internal()
}

// AddIpClaimRange is POST /tenants/{tenant_id}/endpoints/{endpoint_id}/ip-claims (6.5): the range support makes when a user asks for one
// (owner answer 67, D82). One transaction of the tenant in the path, in the lock order: the Endpoint's row, then the function (which takes the
// tenant's advisory lock and the node-address guard itself), the event row, the answer's read, and the audit row last. Any outcome but
// `active` ends the transaction with an error, so a refusal leaves no claim, mark, event or audit row.
func (s *Server) AddIpClaimRange(ctx context.Context, req gen.AddIpClaimRangeRequestObject) (gen.AddIpClaimRangeResponseObject, error) {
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
	tenant, eid := uuid.UUID(req.TenantId), uuid.UUID(req.EndpointId)
	if tenant == uuid.Nil { // see suspendClaim
		return nil, httpx.NotFound()
	}
	prefix, err := parseRangePrefix(req.Body.Cidr)
	if err != nil {
		return nil, err
	}
	add := s.rangeAdd
	if add == nil {
		add = store.Tx.IPClaimAdminAdd
	}
	var out store.AdminClaimRow
	var released []store.ReleasedClaim // of the try that committed
	run := func() error {
		return s.d.Store.WithTenant(ctx, tenant, store.TxOpts{}, func(tx store.Tx) error {
			// An account in erasure is read only (p7-admin-ops 5.1). A range would reserve address space against other tenants that the erased
			// account can neither see nor delete, and admin_begin_delete releases only suspended claims, so it would last until the purge. The
			// read takes no lock: a delete that begins after it is not stopped by this check.
			if status, ok, err := tx.AdminTenantStatus(); err != nil {
				return err
			} else if !ok {
				return httpx.NotFound()
			} else if status == "deleting" {
				return httpx.New(http.StatusConflict, httpx.CodeTenantState)
			}
			// The Endpoint's row first (P3 3.7 step 5). The predicate holds the tenant, so another tenant's Endpoint is not found and its row is
			// never locked or waited for; holding ours also keeps a concurrent Endpoint delete from racing the insert's foreign key.
			if found, err := tx.EndpointsLock([]uuid.UUID{eid}); err != nil {
				return err
			} else if len(found) != 1 {
				return httpx.NotFound()
			}
			res, ok, err := add(tx, eid, prefix)
			if err != nil {
				return err
			}
			if !ok {
				// No row means no tenant was set, which WithTenant always does: a defect, never a success (CLAIMOWN). The result is not read
				// first, so an outcome that came with a missing row cannot pass for an answer.
				return httpx.Internal()
			}
			if err := rangeOutcomeError(res.Outcome, prefix); err != nil {
				return err
			}
			released = res.Released
			if err := tx.AdminEventAdd("claim.admin_add", string(reason), note, p.AdminID); err != nil {
				return err
			}
			// The answer is read before the audit row, which ranks last: nothing is read after it.
			row, found, err := tx.AdminClaimGet(res.ClaimID)
			if err != nil {
				return err
			}
			if !found {
				return httpx.Internal()
			}
			out = row
			// The cidr and the note stay out of the row: it outlives the account's erasure and keeps ids and times only (p7-admin-ops 5.5).
			// It names what the range displaced, in this transaction, so the record does not depend on the notices below.
			_, err = audit.Admin(audit.OnTenant(tx), s.now(), p.AdminID, httpx.ClientIPFrom(tx.Context()),
				rangeAudit(res, tenant, eid, prefix.Bits(), reason))
			return err
		})
	}
	// A lost race is tried once more: the transaction is whole, so the failed try left nothing behind. An exclusion violation (ErrConflict)
	// that repeats means another account holds the address, and is answered as the address not being available, as the tenant's own press
	// does (pressRetried). A deadlock, a timeout or a full database (ErrRetry, ErrConnection) says nothing about the address, so it is not
	// turned into that answer: it goes on as it is and becomes the usual 503 with a retry hint.
	err = run()
	if errors.Is(err, store.ErrConflict) || errors.Is(err, store.ErrRetry) {
		err = run()
	}
	if errors.Is(err, store.ErrConflict) {
		err = httpx.New(http.StatusConflict, httpx.CodeIPUnavailable)
	}
	if err != nil {
		return nil, adminError(err)
	}
	s.noticeReleased(ctx, released)
	return gen.AddIpClaimRange201JSONResponse(claimOut(out)), nil
}

// rangeAudit is the audit event of a range that was made, with what it displaced.
func rangeAudit(res store.IPAdminAddResult, tenant, endpoint uuid.UUID, bits int, reason audit.AdminReason) audit.ClaimAdminAdd {
	ev := audit.ClaimAdminAdd{Claim: res.ClaimID, Tenant: tenant, Endpoint: endpoint, PrefixLen: bits, Reason: reason}
	for _, r := range res.Released {
		ev.ReleasedClaims = append(ev.ReleasedClaims, r.Claim)
		ev.ReleasedTenants = append(ev.ReleasedTenants, r.Tenant)
	}
	return ev
}
