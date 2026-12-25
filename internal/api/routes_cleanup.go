package api

import (
	"context"
	"slices"

	"github.com/Kup1ng/CtrlZ-Panel/internal/api/gen"
	"github.com/Kup1ng/CtrlZ-Panel/internal/auth/audit"
	"github.com/Kup1ng/CtrlZ-Panel/internal/httpx"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// cleanupOut is the wire form of the two settings.
func cleanupOut(c store.CleanupSettings) gen.CleanupSettings {
	return gen.CleanupSettings{ClientDays: c.ClientDays, IpDays: c.IPDays}
}

// checkCleanupDays refuses a number the CHECK of the column would: nil is off, and the rest is one of the five values.
func checkCleanupDays(field string, days *int) error {
	if days != nil && !slices.Contains(store.CleanupDayValues(), *days) {
		return errValidation(field, "invalid")
	}
	return nil
}

// daysOrOff is the audit form: a closed integer, 0 for off.
func daysOrOff(d *int) int {
	if d == nil {
		return 0
	}
	return *d
}

// SetCleanup is PUT /account/cleanup (P5 7.5, T-261, T-265). A session is enough, not a reauth: the setting only lets a daily job
// remove rows the hub has not seen for 30 days or more, and it lowers no protection of the account. Both values are replaced at
// once, so a page sends the one it did not change from its own copy, and a stale copy (another device changed it since) puts the
// old value back; a partial body that names only what changed is the fix, left for later (the backlog of C4).
func (s *Server) SetCleanup(ctx context.Context, req gen.SetCleanupRequestObject) (gen.SetCleanupResponseObject, error) {
	if req.Body == nil {
		return nil, httpx.BadRequest()
	}
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	if err := checkCleanupDays("client_days", req.Body.ClientDays); err != nil {
		return nil, err
	}
	if err := checkCleanupDays("ip_days", req.Body.IpDays); err != nil {
		return nil, err
	}
	want := store.CleanupSettings{ClientDays: req.Body.ClientDays, IPDays: req.Body.IpDays}
	ip := httpx.ClientIPFrom(ctx)
	err = s.inTenant(ctx, p.TenantID, func(tx store.Tx) error {
		// A repeat of the stored values is no change and leaves no row in the audit log.
		if changed, err := tx.SetCleanupSettings(want); err != nil || !changed {
			return err
		}
		return audit.Tenant(tx, p.UserID, ip, audit.CleanupSettings{ClientDays: daysOrOff(want.ClientDays), IPDays: daysOrOff(want.IPDays)})
	})
	if err != nil {
		return nil, err
	}
	return gen.SetCleanup200JSONResponse(cleanupOut(want)), nil
}
