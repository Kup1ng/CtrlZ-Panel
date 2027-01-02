package api

import (
	"context"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/api/gen"
	"github.com/Kup1ng/CtrlZ-Panel/internal/auth/audit"
	"github.com/Kup1ng/CtrlZ-Panel/internal/auth/phone"
	"github.com/Kup1ng/CtrlZ-Panel/internal/httpx"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// The person's side of an administrator's change of their number (p7-admin-ops 5.12): they see it in every session and can stop it.

// CancelAdminPhoneChange is DELETE /account/phone/admin-change. It asks for no reauthentication: a change an attacker talked an
// administrator into must be stoppable by whoever still holds a session, and stopping one costs the account nothing.
func (s *Server) CancelAdminPhoneChange(ctx context.Context, _ gen.CancelAdminPhoneChangeRequestObject) (gen.CancelAdminPhoneChangeResponseObject, error) {
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	err = s.d.Store.WithTenant(ctx, p.TenantID, store.TxOpts{}, func(tx store.Tx) error {
		id, ok, err := tx.AdminPhoneChangeCancelOwn(p.UserID)
		if err != nil {
			return err
		}
		if !ok {
			return httpx.NotFound()
		}
		if err := tx.NotificationAddKeyed("admin_phone_change_ended", "warning", map[string]string{"by": string(audit.PhoneCancelUser)}); err != nil {
			return err
		}
		return audit.Tenant(tx, p.UserID, httpx.ClientIPFrom(tx.Context()), audit.PhoneAdminCancel{ChangeID: id, By: audit.PhoneCancelUser})
	})
	if err != nil {
		return nil, apiError(err)
	}
	return gen.CancelAdminPhoneChange204Response{}, nil
}

// meAdminPhoneChange puts the waiting change of the user's number into GET /me, which every page reads: that is what shows it in every
// session, whatever the person has read of the notices.
func meAdminPhoneChange(tx store.Tx, user uuid.UUID, m *gen.Me) error {
	c, found, err := tx.AdminPhoneChangeOpen(user)
	if err != nil || !found {
		return err
	}
	m.PhoneChange = &struct {
		ApplyAfter     time.Time `json:"apply_after"`
		NewPhoneMasked string    `json:"new_phone_masked"`
		RequestedAt    time.Time `json:"requested_at"`
	}{ApplyAfter: c.ApplyAfter.UTC(), NewPhoneMasked: phone.Mask(c.NewPhone), RequestedAt: c.RequestedAt.UTC()}
	return nil
}
