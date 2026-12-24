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
		env.Scan(t, `SELECT count(*) FROM ctrlz.tenant_audit_log WHERE tenant_id = $1 AND action = 'throttle.cleared'`, []any{tenant}, &n)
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
	for _, table := range []string{"tenant_audit_log", "audit_log"} {
		var leaked int
		env.Scan(t, `SELECT count(*) FROM ctrlz.`+table+` WHERE params::text LIKE '%' || $1 || '%'`, []any{env.A.Phone[1:]}, &leaked)
		if leaked != 0 {
			t.Fatalf("the phone reached %s", table)
		}
	}
}

// TestUnlockUserClearsNothingWhenItsRowCannotBeWritten pins the order of spec 5.10: the throttle.cleared row is written first, and a row that
// cannot be written stops the command with the lock-out still in place. A trigger that refuses the row stands in for a lost connection or a
// full disk; a clear-then-audit order would lift the lock-out here and leave no trace of it.
func TestUnlockUserClearsNothingWhenItsRowCannotBeWritten(t *testing.T) {
	env := authtest.New(t, cluster)
	st := env.Tenant(t)
	ring, err := keyring.NewEphemeral(keyring.DomainAuthMAC, keyring.DomainAdminMAC)
	if err != nil {
		t.Fatal(err)
	}
	svc := throttle.NewUser(st.Auth(), ring)
	ctx := reqledger.With(context.Background())
	var tm *throttle.TooManyError
	locked := false
	for i := 0; i < 40 && !locked; i++ {
		locked = errors.As(svc.LoginHits(ctx, env.A.Phone, netip.AddrFrom4([4]byte{203, 0, byte(i), 9})), &tm)
	}
	if !locked {
		t.Fatal("the phone was never locked out")
	}
	stillLocked := func() bool {
		return errors.As(svc.LoginHits(ctx, env.A.Phone, netip.MustParseAddr("198.51.100.77")), &tm)
	}
	env.Exec(t, `CREATE FUNCTION ctrlz.refuse_cleared_row() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'row refused'; END $$`)
	env.Exec(t, `CREATE TRIGGER refuse_cleared_row BEFORE INSERT ON ctrlz.tenant_audit_log FOR EACH ROW WHEN (NEW.action = 'throttle.cleared') EXECUTE FUNCTION ctrlz.refuse_cleared_row()`)

	var out, errb bytes.Buffer
	code := admincli.RunUnlockUser(env.Ctx, []string{env.A.Tenant.String()}, admincli.Env{
		Stdout: &out, Stderr: &errb,
		OpenUser: func(context.Context) (*admincli.UserTools, error) {
			return &admincli.UserTools{Store: st, Keys: ring}, nil
		},
	})
	if code == 0 || strings.TrimSpace(out.String()) == "unlocked" {
		t.Fatalf("a row that could not be written still ended the command with success: exit %d, out %q", code, out.String())
	}
	if !stillLocked() {
		t.Fatal("the lock-out was cleared although its audit row could not be written")
	}
	var rows int
	env.Scan(t, `SELECT count(*) FROM ctrlz.tenant_audit_log WHERE action = 'throttle.cleared'`, nil, &rows)
	if rows != 0 {
		t.Fatalf("%d throttle.cleared rows after a refused write", rows)
	}
}
