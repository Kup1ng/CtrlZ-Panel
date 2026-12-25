package store

import (
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// The change of a number an administrator asks for (p7-admin-ops 5.12). No login role writes admin_phone_changes: every write below is a
// definer function of ctrlz_scoped (migration 0212), so the 72 hour wait, the one open change of a user and the order of the locks are the
// database's and not this file's.

// AdminPhoneChange is a change of number. NewPhone is the number asked for: it is masked before it leaves a service.
type AdminPhoneChange struct {
	ID          uuid.UUID
	NewPhone    string
	RequestedAt time.Time
	// ApplyAfter is on the database clock and is shown to people; whether a change is due is worker_phone_change_apply's alone.
	ApplyAfter time.Time
}

const qAdminPhoneChangeOpen = `SELECT id, new_phone_e164, requested_at, apply_after FROM ctrlz.admin_phone_changes
WHERE tenant_id = $1 AND user_id = $2 AND ended_at IS NULL`

// AdminPhoneChangeOpen reads the waiting change of the user, for the person's own banner and the administrator's page. found is false when none
// waits.
func (t Tx) AdminPhoneChangeOpen(user uuid.UUID) (AdminPhoneChange, bool, error) {
	var c AdminPhoneChange
	err := t.tx.QueryRow(t.ctx, qAdminPhoneChangeOpen, t.tenant, user).Scan(&c.ID, &c.NewPhone, &c.RequestedAt, &c.ApplyAfter)
	ok, err := notFound(err)
	return c, ok, err
}

// AdminPhoneChangeAnswer is what admin_phone_change_request decided. Change is set when Outcome is "ok", without the number: the caller has it.
type AdminPhoneChangeAnswer struct {
	// Outcome is ok, not_found, tenant_state, same_phone, pending, one_time, sign_in_needed, too_soon or daily_limit. Every refusal leaves no row behind.
	Outcome string
	Change  AdminPhoneChange
}

const qAdminPhoneChangeRequest = `SELECT outcome, change_id, asked_at, due_at FROM ctrlz_fn.admin_phone_change_request($1, $2)`

// AdminPhoneChangeRequest asks for the number of a user of the transaction's tenant to become phone in 72 hours. On "ok" the function has
// written the notice to the person, the message to the present number, the tenant audit row, the day's count and the alert. It does not
// judge whether another account holds phone: GlobalTx.PhoneHasOtherAccount does, and the unique index does at the change.
func (t Tx) AdminPhoneChangeRequest(user uuid.UUID, phone string) (AdminPhoneChangeAnswer, error) {
	var a AdminPhoneChangeAnswer
	var id uuid.NullUUID
	var asked, due *time.Time
	if err := t.tx.QueryRow(t.ctx, qAdminPhoneChangeRequest, user, phone).Scan(&a.Outcome, &id, &asked, &due); err != nil {
		return AdminPhoneChangeAnswer{}, sanitize(err)
	}
	if id.Valid && asked != nil && due != nil {
		a.Change = AdminPhoneChange{ID: id.UUID, NewPhone: phone, RequestedAt: *asked, ApplyAfter: *due}
	}
	return a, nil
}

const qAdminPhoneChangeCancel = `SELECT ctrlz_fn.admin_phone_change_cancel($1)`

// AdminPhoneChangeCancel stops the waiting change of the user. ok is false when none waits.
func (t Tx) AdminPhoneChangeCancel(user uuid.UUID) (uuid.UUID, bool, error) {
	var id uuid.NullUUID
	if err := t.tx.QueryRow(t.ctx, qAdminPhoneChangeCancel, user).Scan(&id); err != nil {
		return uuid.Nil, false, sanitize(err)
	}
	return id.UUID, id.Valid, nil
}

const qAdminPhoneChangeCancelOwn = `SELECT ctrlz_fn.tenant_phone_change_cancel($1)`

// AdminPhoneChangeCancelOwn is the person stopping the change of their own number. ok is false when none waits. The caller writes the audit row
// and the notice in the same transaction.
func (t Tx) AdminPhoneChangeCancelOwn(user uuid.UUID) (uuid.UUID, bool, error) {
	var id uuid.NullUUID
	if err := t.tx.QueryRow(t.ctx, qAdminPhoneChangeCancelOwn, user).Scan(&id); err != nil {
		return uuid.Nil, false, sanitize(err)
	}
	return id.UUID, id.Valid, nil
}

const qPhoneHasOtherAccount = `SELECT EXISTS (SELECT 1 FROM ctrlz.users WHERE phone_e164 = $1 AND id <> $2)`

// PhoneHasOtherAccount says whether a user other than except holds the number, deleted accounts in their grace among them. It is asked so
// that a request for a number in use is refused at once; who holds it is not read.
func (g GlobalTx) PhoneHasOtherAccount(phone string, except uuid.UUID) (bool, error) {
	var b bool
	err := g.tx.QueryRow(g.ctx, qPhoneHasOtherAccount, phone, except).Scan(&b)
	return b, sanitize(err)
}

const qAdminPhoneChangesDue = `SELECT id FROM ctrlz.admin_phone_changes WHERE tenant_id = $1 AND ended_at IS NULL AND apply_after <= now()
ORDER BY id LIMIT $2`

// AdminPhoneChangesDue lists the waiting changes of the tenant whose time has come, for the worker.
func (t Tx) AdminPhoneChangesDue(limit int) ([]uuid.UUID, error) {
	return collectIDs(t.tx.Query(t.ctx, qAdminPhoneChangesDue, t.tenant, int32(limit)))
}

const qAdminPhoneChangeApply = `SELECT ctrlz_fn.worker_phone_change_apply($1, $2)`

// AdminPhoneChangeApply makes one change that is due: applied, unavailable (another account took the number), cancelled_system (the account is
// not active, or the change is from before the point of a restore), not_due or not_found. It runs in a transaction of its own. Whether the
// change is due is the database clock's; now is the application's time, against which alone the user's Enforce delay (enforce_lift_at) is read.
func (t Tx) AdminPhoneChangeApply(id uuid.UUID, now time.Time) (string, error) {
	var out string
	if err := t.tx.QueryRow(t.ctx, qAdminPhoneChangeApply, id, now).Scan(&out); err != nil {
		return "", sanitize(err)
	}
	return out, nil
}

// An ended change stays 30 days, as the record the tenant's audit page is read beside; the policy worker_old holds the same age.
const (
	qSweepAdminPhoneIDs = `SELECT id FROM ctrlz.admin_phone_changes WHERE tenant_id = $1 AND ended_at < now() - interval '30 days' ORDER BY id LIMIT $2`
	qSweepAdminPhone    = `DELETE FROM ctrlz.admin_phone_changes WHERE tenant_id = $1 AND id = $2 AND ended_at < now() - interval '30 days'`
)

// sweepAdminPhone is the TenantSweepAdminPhone step of SweepTenantBatch.
func (t Tx) sweepAdminPhone(limit int) (int64, error) {
	return sweepKeyed(
		func() (pgx.Rows, error) { return t.tx.Query(t.ctx, qSweepAdminPhoneIDs, t.tenant, int32(limit)) },
		func(id uuid.UUID) (pgconn.CommandTag, error) { return t.tx.Exec(t.ctx, qSweepAdminPhone, t.tenant, id) })
}
