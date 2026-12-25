package dbtest

import (
	"testing"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/worker/periodic"
)

// TestPhoneChangesAreMadeWhenDueAndOnlyThen runs the job of p7-admin-ops 5.12 as ctrlz_worker: tenant A's change is due and is made, tenant
// B's has a minute to go and waits, and a second pass does nothing. Catches: the job listing changes that are not due, one tenant's change
// applied in another's transaction, the job left without a way to read or apply, and a change applied twice.
func TestPhoneChangesAreMadeWhenDueAndOnlyThen(t *testing.T) {
	r := newRig(t)
	a, b := r.env.A, r.env.B
	const (
		newA = "+989128880031"
		newB = "+989128880032"
	)
	r.env.Exec(t, `DELETE FROM ctrlz.restore_phones`)
	plant := func(tenant, user uuid.UUID, number, due string) {
		r.env.Exec(t, `INSERT INTO ctrlz.admin_phone_changes (tenant_id, id, user_id, new_phone_e164, requested_at, apply_after)
			VALUES ($1, gen_random_uuid(), $2, $3, now() + $4::interval - interval '72 hours', now() + $4::interval)`, tenant, user, number, due)
	}
	plant(a.Tenant, a.User, newA, "-1 second")
	plant(b.Tenant, b.User, newB, "1 minute")

	has := func(user uuid.UUID, number string) bool {
		return r.count(`SELECT count(*) FROM ctrlz.users WHERE id = $1 AND phone_e164 = $2`, user, number) == 1
	}
	made := `SELECT count(*) FROM ctrlz.tenant_audit_log WHERE tenant_id = $1 AND action = 'phone.admin_change'`
	for pass := 1; pass <= 2; pass++ {
		r.run(periodic.JobPhones)
		if !has(a.User, newA) || !has(b.User, b.Phone) {
			t.Fatalf("pass %d: A was not moved to its new number, or B was moved early", pass)
		}
		if r.count(made, a.Tenant) != 1 || r.count(made, b.Tenant) != 0 {
			t.Fatalf("pass %d: the change was not audited once, for A alone", pass)
		}
	}
	if r.count(`SELECT count(*) FROM ctrlz.admin_phone_changes WHERE tenant_id = $1 AND ended_at IS NULL`, b.Tenant) != 1 {
		t.Fatal("B's change stopped waiting")
	}
}
