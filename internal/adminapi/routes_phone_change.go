package adminapi

import (
	"context"
	"net/http"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/adminapi/gen"
	"github.com/Kup1ng/CtrlZ-Panel/internal/auth/audit"
	"github.com/Kup1ng/CtrlZ-Panel/internal/auth/phone"
	"github.com/Kup1ng/CtrlZ-Panel/internal/httpx"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// The change of the number of a user who lost the SIM (p7-admin-ops 5.12). Whoever sets the number of an account can take its login codes
// and Forgot Password, so these routes add only the administrator's side of the act: every rule that protects the person (the wait, the one
// open change, the refusals) is in the definer functions of migration 0212, which no route and no role can talk past.

// ChangeUserPhone is POST /tenants/{tenant_id}/users/{user_id}:change-phone. The pipeline has spent the step-up token made for this request.
func (s *Server) ChangeUserPhone(ctx context.Context, req gen.ChangeUserPhoneRequestObject) (gen.ChangeUserPhoneResponseObject, error) {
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
	number, err := phone.Normalize(req.Body.Phone)
	if err != nil {
		return nil, errInvalidPhone()
	}
	tenant, user := uuid.UUID(req.TenantId), uuid.UUID(req.UserId)

	// Whether another account holds the number is read across tenants, before the tenant's transaction, and answered inside it only when
	// nothing else refuses the act: the answer names no account and no more than POST /users says of a taken number. A number taken later,
	// during the wait, is stopped by the unique index at the change.
	var taken bool
	if err := s.d.Store.WithGlobal(ctx, store.TxOpts{ReadOnly: true}, func(g store.GlobalTx) (err error) {
		taken, err = g.PhoneHasOtherAccount(number, user)
		return err
	}); err != nil {
		return nil, adminError(err)
	}

	var change store.AdminPhoneChange
	err = s.tenantTx(ctx, tenant, func(tx store.Tx) error {
		a, err := tx.AdminPhoneChangeRequest(user, number)
		if err != nil {
			return err
		}
		if taken && (a.Outcome == "ok" || a.Outcome == "daily_limit") {
			// The error rolls back what the function wrote: the row, the notice, the message and the count.
			return httpx.New(http.StatusConflict, httpx.CodePhoneUnavailable)
		}
		if refusal := phoneChangeRefusal(a.Outcome); refusal != nil {
			return refusal
		}
		change = a.Change
		if err := tx.AdminEventAdd("user.phone_change_request", string(reason), note, p.AdminID); err != nil {
			return err
		}
		return s.auditTenant(tx, p.AdminID, audit.UserPhoneChangeRequest{
			Tenant: tenant, UserID: user, ChangeID: change.ID, NewMasked: audit.MaskPhone(number), Reason: reason,
		})
	})
	if err != nil {
		return nil, err
	}
	return gen.ChangeUserPhone201JSONResponse(phoneChangeView(change)), nil
}

// phoneChangeRefusal turns the outcome of ctrlz_fn.admin_phone_change_request into the API's answer; nil for ok.
func phoneChangeRefusal(outcome string) error {
	switch outcome {
	case "ok":
		return nil
	case "not_found":
		return httpx.NotFound()
	case "tenant_state":
		return httpx.New(http.StatusConflict, httpx.CodeTenantState)
	case "same_phone":
		return errValidation("phone", "same_phone")
	case "pending":
		return httpx.New(http.StatusConflict, httpx.CodeConflict)
	case "one_time":
		return httpx.New(http.StatusConflict, httpx.CodePasswordNotReplaced)
	case "sign_in_needed":
		return httpx.New(http.StatusConflict, httpx.CodeUserSignInNeeded)
	case "too_soon":
		return httpx.New(http.StatusConflict, httpx.CodeResetTooSoon)
	case "daily_limit":
		return httpx.New(http.StatusConflict, httpx.CodeResetDailyLimit)
	}
	// An outcome this code does not know is a deployment where the function moved ahead of the binary; refuse rather than guess.
	return httpx.Unavailable()
}

// CancelUserPhoneChange is POST /tenants/{tenant_id}/users/{user_id}:cancel-phone-change. Any administrator stops a change: it is the safe
// direction, so no step-up is asked.
func (s *Server) CancelUserPhoneChange(ctx context.Context, req gen.CancelUserPhoneChangeRequestObject) (gen.CancelUserPhoneChangeResponseObject, error) {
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
	err = s.tenantTx(ctx, tenant, func(tx store.Tx) error {
		id, ok, err := tx.AdminPhoneChangeCancel(user)
		if err != nil {
			return err
		}
		if !ok {
			return httpx.NotFound()
		}
		if err := tx.AdminEventAdd("user.phone_change_cancel", string(reason), note, p.AdminID); err != nil {
			return err
		}
		return s.auditTenant(tx, p.AdminID, audit.UserPhoneChangeCancel{Tenant: tenant, UserID: user, ChangeID: id, Reason: reason})
	})
	if err != nil {
		return nil, err
	}
	return gen.CancelUserPhoneChange204Response{}, nil
}

// phoneChangeView is a waiting change as the admin API shows it: the number masked.
func phoneChangeView(c store.AdminPhoneChange) gen.AdminPhoneChange {
	return gen.AdminPhoneChange{Id: c.ID, NewPhoneMasked: phone.Mask(c.NewPhone), RequestedAt: c.RequestedAt.UTC(), ApplyAfter: c.ApplyAfter.UTC()}
}
