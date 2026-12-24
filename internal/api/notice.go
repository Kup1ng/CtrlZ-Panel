package api

import (
	"context"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/auth/audit"
	"github.com/Kup1ng/CtrlZ-Panel/internal/caps"
	"github.com/Kup1ng/CtrlZ-Panel/internal/httpx"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// wantNoticeSMS says whether a security notice should also try to queue its SMS (question 19, spec 12.3). It is
// asked BEFORE the transaction: the cache may read the database, and the change must not hold row locks while
// it does. With no routed gateway nothing is queued and the change still goes through, the notice in the panel
// standing as the sign. A cache that cannot answer counts as "queue": a row waiting for a gateway is retried
// for an hour and ends failed, which costs less than a thief's change that nobody was told about.
func (s *Server) wantNoticeSMS(ctx context.Context) bool {
	cfg, err := s.cfg.Get(ctx)
	if err != nil {
		return true
	}
	return cfg.SMSAvailable
}

// noticeSMS queues the SMS of a security notice inside the transaction of the change it reports. It comes AFTER
// the audit row (the outbox ranks after the audit log, and the function counts that row). Its answer is not an
// error: a spent cap or a phone that was never verified queues nothing and the change stands.
func noticeSMS(tx store.Tx, user, notice uuid.UUID) error {
	_, err := tx.SecurityNoticeSMS(user, notice, caps.MaxNoticeSMS)
	return err
}

// leaveNotices is what one act of a user on their own credentials leaves behind, in the transaction of the change (spec 12.3 and
// 12.4): a security notice for each of kinds, then the audit rows of the act, then at most one SMS, that of the most important of those
// notices. The order of the three is the lock order (internal/lockrank): notifications, the audit log, the outbox. The SMS also comes
// last because the cap of a passkey or a set of codes counts the audit row this call writes.
//
// One act sends one message because two that arrive together say no more than the first, and each costs money and one of the day's
// messages of its kind. store.SecurityNoticeKinds is in order of importance, so the choice is its first member that this act wrote.
func leaveNotices(tx store.Tx, user uuid.UUID, sms bool, kinds []string, rows ...audit.TenantEvent) error {
	ids := make(map[string]uuid.UUID, len(kinds))
	for _, kind := range kinds {
		id, err := tx.SecurityNoticeAdd(kind)
		if err != nil {
			return err
		}
		ids[kind] = id
	}
	ip := httpx.ClientIPFrom(tx.Context())
	for _, ev := range rows {
		if err := audit.Tenant(tx, user, ip, ev); err != nil {
			return err
		}
	}
	if !sms {
		return nil
	}
	for _, kind := range store.SecurityNoticeKinds() {
		if id, ok := ids[kind]; ok {
			return noticeSMS(tx, user, id)
		}
	}
	return nil
}

// passwordChanged ends a change of the password, the first password of an account that had none included (D167 item 7). issued says
// the password that was replaced is one an administrator issued and that is still live: choosing one's own is then the set-up the
// administrator asked for, so it has its audit row and no notice. An expired one is not that set-up, and is told like any other.
func passwordChanged(tx store.Tx, user uuid.UUID, issued, sms bool) error {
	if issued {
		return audit.Tenant(tx, user, httpx.ClientIPFrom(tx.Context()), audit.PasswordChange{})
	}
	return leaveNotices(tx, user, sms, []string{"password_changed"}, audit.PasswordChange{})
}

// A set of recovery codes that takes the place of another is told like a change of a credential. Two routes make such a set, the
// regeneration and the confirm of a TOTP set-up of an account that had codes before (spec 12.3, D70), and a thief who passes either
// holds a set only they know. Replacing the codes does not move credential_gen, which is why a notice is the only sign. It is one
// kind and one audit row, once for one replaced set, whatever else the act writes: the cap of the SMS counts the row.
const noticeRecoveryCodes = "recovery_codes_regenerated"
