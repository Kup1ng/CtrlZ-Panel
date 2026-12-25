package admincli_test

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/admincli"
	"github.com/Kup1ng/CtrlZ-Panel/internal/auth/totp"
	"github.com/Kup1ng/CtrlZ-Panel/internal/keyring"
	"github.com/Kup1ng/CtrlZ-Panel/internal/secret"
)

// `ctrlz rekey user_totp` on the host runs this tool and, when it fails or is killed, runs it again (p7-admin-ops 10.10.9). The
// rewrap is one transaction per tenant: a run that stops at the second tenant keeps the first, says how far it got with counts
// only, and the next run finishes the second without writing the first again. Mutations caught: one transaction over all
// tenants (nothing of the first is kept), a resume that rewrites what is already under the newest key, and a progress line that
// names a tenant.
func TestRekeyOfSeedsGoesOnAfterAStop(t *testing.T) {
	r := newRig(t)
	root := secret.NewBytes(bytes.Repeat([]byte{9}, 32))
	one, err := keyring.FromRoot(root, map[string][]uint16{keyring.DomainUserTOTP: {1}})
	if err != nil {
		t.Fatal(err)
	}
	both, err := keyring.FromRoot(root, map[string][]uint16{keyring.DomainUserTOTP: {1, 2}})
	if err != nil {
		t.Fatal(err)
	}
	two, err := keyring.FromRoot(root, map[string][]uint16{keyring.DomainUserTOTP: {2}})
	if err != nil {
		t.Fatal(err)
	}
	seed, err := totp.NewSecret()
	if err != nil {
		t.Fatal(err)
	}
	tenants := []struct{ tenant, user uuid.UUID }{{r.env.A.Tenant, r.env.A.User}, {r.env.B.Tenant, r.env.B.User}}
	// The tool walks the tenants in id order.
	if tenants[0].tenant.String() > tenants[1].tenant.String() {
		tenants[0], tenants[1] = tenants[1], tenants[0]
	}
	stored := func(tenant, user uuid.UUID) []byte {
		var c []byte
		r.env.Scan(t, `SELECT totp_secret_ct FROM ctrlz.users WHERE tenant_id = $1 AND id = $2`, []any{tenant, user}, &c)
		return c
	}
	for _, ids := range tenants {
		c, err := one.Seal(keyring.DomainUserTOTP, totp.UserAAD(ids.tenant, ids.user), seed.Reveal())
		if err != nil {
			t.Fatal(err)
		}
		r.env.Exec(t, `UPDATE ctrlz.users SET totp_secret_ct = $3, totp_enabled_at = now() WHERE tenant_id = $1 AND id = $2`, ids.tenant, ids.user, c)
	}
	later := tenants[1].tenant.String()
	r.env.Exec(t, `CREATE FUNCTION ctrlz.test_rekey_fault() RETURNS trigger LANGUAGE plpgsql AS $$
	BEGIN
	  IF OLD.tenant_id = '`+later+`' THEN
	    RAISE EXCEPTION 'injected fault';
	  END IF;
	  RETURN NEW;
	END $$`)
	r.env.Exec(t, `CREATE TRIGGER test_rekey_fault BEFORE UPDATE OF totp_secret_ct ON ctrlz.users
	  FOR EACH ROW EXECUTE FUNCTION ctrlz.test_rekey_fault()`)
	worker := r.env.Keytool(t)
	env := r.cliEnv(&r.out, &r.errb)
	env.OpenRekey = func(context.Context) (*admincli.RekeyTools, error) {
		return &admincli.RekeyTools{Store: worker, Keys: both}, nil
	}
	if code := admincli.RunRekey(r.env.Ctx, []string{"user_totp"}, env); code != 1 {
		t.Fatalf("a failing run exited %d: %q %q", code, r.out.String(), r.errb.String())
	}
	if _, err := two.Open(keyring.DomainUserTOTP, totp.UserAAD(tenants[0].tenant, tenants[0].user), stored(tenants[0].tenant, tenants[0].user)); err != nil {
		t.Errorf("the first tenant was not kept: %v", err)
	}
	if _, err := one.Open(keyring.DomainUserTOTP, totp.UserAAD(tenants[1].tenant, tenants[1].user), stored(tenants[1].tenant, tenants[1].user)); err != nil {
		t.Errorf("the second tenant was changed: %v", err)
	}
	first := stored(tenants[0].tenant, tenants[0].user)

	r.env.Exec(t, `DROP TRIGGER test_rekey_fault ON ctrlz.users`)
	r.out.Reset()
	r.errb.Reset()
	if code := admincli.RunRekey(r.env.Ctx, []string{"user_totp"}, env); code != 0 || !strings.Contains(r.out.String(), "1 rewritten, 1 already current") {
		t.Fatalf("the repeat: %d %q %q", code, r.out.String(), r.errb.String())
	}
	if !bytes.Equal(first, stored(tenants[0].tenant, tenants[0].user)) {
		t.Error("the first tenant was written again")
	}
	for _, ids := range tenants {
		got, err := two.Open(keyring.DomainUserTOTP, totp.UserAAD(ids.tenant, ids.user), stored(ids.tenant, ids.user))
		if err != nil || !bytes.Equal(got.Reveal(), seed.Reveal()) {
			t.Errorf("a seed does not open under key 2 alone: %v", err)
		}
	}
	said := r.out.String() + r.errb.String()
	if !strings.Contains(r.errb.String(), "tenants read") {
		t.Errorf("no progress was said: %q", r.errb.String())
	}
	for _, private := range []string{tenants[0].tenant.String(), tenants[1].tenant.String(), tenants[0].user.String(), tenants[1].user.String(), string(seed.Reveal())} {
		if strings.Contains(said, private) {
			t.Error("the output names a tenant, a user or a seed")
		}
	}
}
