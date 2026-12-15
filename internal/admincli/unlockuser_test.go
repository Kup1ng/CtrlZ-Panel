package admincli_test

import (
	"bytes"
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/admincli"
	"github.com/Kup1ng/CtrlZ-Panel/internal/auth/throttle"
	"github.com/Kup1ng/CtrlZ-Panel/internal/authtest"
	"github.com/Kup1ng/CtrlZ-Panel/internal/keyring"
	"github.com/Kup1ng/CtrlZ-Panel/internal/reqledger"
)

// TestUnlockUser is `ctrlz unlock-user TENANT` (p7-admin-ops 5.8): a locked-out account can log in again, the other tenant's lock-out is left
// alone, exactly one row goes to the account's own audit log, and a tenant without an owner or a malformed id changes nothing.
func TestUnlockUser(t *testing.T) {
	env := authtest.New(t, cluster)
	st := env.Tenant(t)
	ring, err := keyring.NewEphemeral(keyring.DomainAuthMAC, keyring.DomainAdminMAC)
	if err != nil {
		t.Fatal(err)
	}
	svc := throttle.NewUser(st.Auth(), ring)
	ctx := reqledger.With(context.Background())
	// The lock-out is the phone-only scope (login_phone, 20 an hour), which is what the command clears. Hits from one address stop at the
	// phone-and-network scope after five, which the command leaves (it ends by its window), so each hit comes from a network of its own.
	lock := func(phone string) {
		t.Helper()
		var tm *throttle.TooManyError
		for i := 0; i < 40; i++ {
			if err := svc.LoginHits(ctx, phone, netip.AddrFrom4([4]byte{203, 0, byte(i), 9})); errors.As(err, &tm) {
				return
			}
		}
		t.Fatal("the phone was never locked out")
	}
	locked := func(phone string) bool {
		var tm *throttle.TooManyError
		return errors.As(svc.LoginHits(ctx, phone, netip.MustParseAddr("198.51.100.77")), &tm)
	}
	lock(env.A.Phone)
	lock(env.B.Phone)
	if !locked(env.A.Phone) || !locked(env.B.Phone) {
		t.Fatal("both phones should be locked out before the command")
	}

	var out, errb bytes.Buffer
	run := func(args ...string) int {
		out.Reset()
		errb.Reset()
		return admincli.RunUnlockUser(env.Ctx, args, admincli.Env{
			Stdout: &out, Stderr: &errb,
			OpenUser: func(context.Context) (*admincli.UserTools, error) {
				return &admincli.UserTools{Store: st, Keys: ring}, nil
			},
		})
	}
	audits := func(tenant uuid.UUID) int {
		var n int
		env.Scan(t, `SELECT count(*) FROM ctrlz.audit_log WHERE tenant_id = $1 AND action = 'throttle.cleared'`, []any{tenant}, &n)
		return n
	}

	// Bad input: nothing moves, nothing is written.
	for _, args := range [][]string{{}, {"not-a-uuid"}, {env.A.Tenant.String(), "extra"}} {
		if code := run(args...); code == 0 {
			t.Fatalf("%v: exit 0", args)
		}
	}
	if code := run(uuid.NewString()); code == 0 || !strings.Contains(errb.String(), "no such account") {
		t.Fatalf("an unknown tenant: exit %d, %q", code, errb.String())
	}
	if !locked(env.A.Phone) || audits(env.A.Tenant) != 0 {
		t.Fatal("a refused command moved the lock-out or wrote a row")
	}

	if code := run(env.A.Tenant.String()); code != 0 || strings.TrimSpace(out.String()) != "unlocked" {
		t.Fatalf("unlock-user: exit %d, out %q, err %q", code, out.String(), errb.String())
	}
	if locked(env.A.Phone) {
		t.Fatal("the account is still locked out")
	}
	if !locked(env.B.Phone) {
		t.Fatal("the other tenant's lock-out was cleared")
	}
	if audits(env.A.Tenant) != 1 || audits(env.B.Tenant) != 0 {
		t.Fatalf("audit rows: A %d, B %d; want 1 and 0", audits(env.A.Tenant), audits(env.B.Tenant))
	}
	// The phone is in no output and in no audit row.
	if strings.Contains(out.String()+errb.String(), env.A.Phone) {
		t.Fatal("the phone reached the console output")
	}
	var leaked int
	env.Scan(t, `SELECT count(*) FROM ctrlz.audit_log WHERE params::text LIKE '%' || $1 || '%'`, []any{env.A.Phone[1:]}, &leaked)
	if leaked != 0 {
		t.Fatal("the phone reached the audit log")
	}
}
