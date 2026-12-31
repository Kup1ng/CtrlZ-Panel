package api

import (
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

// TestAdminPhoneChangeSeenAndStoppedByThePerson is the person's side of p7-admin-ops 5.12: every session sees a waiting change in GET /me
// and any of them stops it, with no reauthentication, and only their own. Catches: the change left out of /me, the new number shown in
// full, a reauthentication asked of the person, a cancel that reaches another tenant's change, and a cancel that leaves no audit row.
func TestAdminPhoneChangeSeenAndStoppedByThePerson(t *testing.T) {
	f := newFrig(t, frigOpts{})
	A, B := f.env.A, f.env.B
	const (
		newA = "+989128880011"
		newB = "+989128880022"
	)
	plant := func(tenant, user uuid.UUID, number string) {
		f.env.Exec(t, `INSERT INTO ctrlz.admin_phone_changes (tenant_id, id, user_id, new_phone_e164, requested_at, apply_after)
			VALUES ($1, gen_random_uuid(), $2, $3, now(), now() + interval '72 hours')`, tenant, user, number)
	}
	plant(A.Tenant, A.User, newA)
	plant(B.Tenant, B.User, newB)

	type change struct {
		Masked      string    `json:"new_phone_masked"`
		RequestedAt time.Time `json:"requested_at"`
		ApplyAfter  time.Time `json:"apply_after"`
	}
	me := func(c *client) *change {
		t.Helper()
		var out struct {
			Change *change `json:"phone_change"`
		}
		r := c.get("/me").want(200, "")
		if strings.Contains(string(r.Body), "9128880011") || strings.Contains(string(r.Body), "9128880022") {
			t.Fatal("GET /me shows a new number in full")
		}
		r.json(&out)
		return out.Change
	}
	mine, second, theirs := f.client(), f.client(), f.client()
	mine.mustLogin(A.Phone, pwA)
	second.mustLogin(A.Phone, pwA)
	theirs.mustLogin(B.Phone, pwB)

	for _, c := range []*client{mine, second} {
		got := me(c)
		if got == nil || !strings.HasSuffix(got.Masked, "11") || got.ApplyAfter.Sub(got.RequestedAt) != 72*time.Hour {
			t.Fatalf("a session of A sees %+v", got)
		}
	}
	// Nobody without a session stops anything.
	f.client().do("DELETE", "/account/phone/admin-change", nil).want(401, "")

	// No reauthentication: the person who still has a session must be able to stop it.
	second.do("DELETE", "/account/phone/admin-change", nil).want(204, "")
	if me(mine) != nil {
		t.Fatal("the other session still sees the change")
	}
	if got := me(theirs); got == nil || !strings.HasSuffix(got.Masked, "22") {
		t.Fatalf("A's cancel moved B's change: B sees %+v", got)
	}
	ended := `SELECT count(*) FROM ctrlz.admin_phone_changes WHERE tenant_id = $1 AND outcome = 'cancelled_user'`
	if f.count(ended, A.Tenant) != 1 || f.count(ended, B.Tenant) != 0 {
		t.Fatal("the wrong rows ended")
	}
	audit := `SELECT count(*) FROM ctrlz.tenant_audit_log WHERE tenant_id = $1 AND action = 'phone.admin_cancel' AND params->>'by' = 'user'`
	if f.count(audit, A.Tenant) != 1 || f.count(audit, B.Tenant) != 0 {
		t.Fatal("a cancel leaves one audit row in its own tenant")
	}
	if f.count(`SELECT count(*) FROM ctrlz.notifications WHERE tenant_id = $1 AND kind = 'admin_phone_change_ended'`, A.Tenant) != 1 {
		t.Fatal("no notice of the cancel")
	}
	if f.count(`SELECT count(*) FROM ctrlz.users WHERE id = $1 AND phone_e164 = $2`, A.User, A.Phone) != 1 {
		t.Fatal("the number moved")
	}
	second.do("DELETE", "/account/phone/admin-change", nil).want(404, "not_found")
}
