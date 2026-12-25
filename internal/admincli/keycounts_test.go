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

// `ctrlz keys status` on the host asks these two commands whether the stored values open (p7-admin-ops 10.10.9). After a total
// loss the key made again has the number the old values name, so only an open tells them apart. Two tenants: the seed of one
// was sealed under the key in place, the other's under the lost root. Mutations caught: values counted by their number alone,
// a tenant left out of the walk, a write, and an output that names a tenant, a user or a seed.
func TestKeyCountsSayWhatOpens(t *testing.T) {
	r := newRig(t)
	now, err := keyring.FromRoot(secret.NewBytes(bytes.Repeat([]byte{9}, 32)), map[string][]uint16{keyring.DomainUserTOTP: {1}})
	if err != nil {
		t.Fatal(err)
	}
	gone, err := keyring.FromRoot(secret.NewBytes(bytes.Repeat([]byte{8}, 32)), map[string][]uint16{keyring.DomainUserTOTP: {1}})
	if err != nil {
		t.Fatal(err)
	}
	seed, err := totp.NewSecret()
	if err != nil {
		t.Fatal(err)
	}
	tenants := []struct {
		tenant, user uuid.UUID
		ring         *keyring.Ring
	}{{r.env.A.Tenant, r.env.A.User, now}, {r.env.B.Tenant, r.env.B.User, gone}}
	stored := func(tenant, user uuid.UUID) []byte {
		var c []byte
		r.env.Scan(t, `SELECT totp_secret_ct FROM ctrlz.users WHERE tenant_id = $1 AND id = $2`, []any{tenant, user}, &c)
		return c
	}
	var before [][]byte
	for _, ids := range tenants {
		c, err := ids.ring.Seal(keyring.DomainUserTOTP, totp.UserAAD(ids.tenant, ids.user), seed.Reveal())
		if err != nil {
			t.Fatal(err)
		}
		r.env.Exec(t, `UPDATE ctrlz.users SET totp_secret_ct = $3, totp_enabled_at = now() WHERE tenant_id = $1 AND id = $2`, ids.tenant, ids.user, c)
		before = append(before, stored(ids.tenant, ids.user))
	}
	worker := r.env.Keytool(t)
	env := r.cliEnv(&r.out, &r.errb)
	env.OpenRekey = func(context.Context) (*admincli.RekeyTools, error) {
		return &admincli.RekeyTools{Store: worker, Keys: now}, nil
	}
	if code := admincli.RunKeyCounts(r.env.Ctx, []string{"user_totp"}, env); code != 0 {
		t.Fatalf("exit %d: %q %q", code, r.out.String(), r.errb.String())
	}
	if want := "oc|users.totp_secret_ct|1|2|1\noc|end\n"; r.out.String() != want {
		t.Errorf("output %q, want %q", r.out.String(), want)
	}
	for i, ids := range tenants {
		if !bytes.Equal(before[i], stored(ids.tenant, ids.user)) {
			t.Error("a count changed a stored seed")
		}
	}
	for _, private := range []string{tenants[0].tenant.String(), tenants[1].tenant.String(), tenants[0].user.String(), tenants[1].user.String(), string(seed.Reveal())} {
		if strings.Contains(r.out.String()+r.errb.String(), private) {
			t.Error("the output names a tenant, a user or a seed")
		}
	}

	// The admin's own seed, and only for the domains the admin container opens.
	r.readyAdmin()
	if code := r.run("keys", "status", "admin_totp", "--counts"); code != 0 || r.out.String() != "oc|admin_users.totp_secret_ct|1|1|1\noc|end\n" {
		t.Errorf("admin counts: %d %q %q", code, r.out.String(), r.errb.String())
	}
	if code := r.run("keys", "status", "sms_cred", "--counts"); code != 0 || !strings.HasSuffix(r.out.String(), "oc|end\n") {
		t.Errorf("sms counts: %d %q %q", code, r.out.String(), r.errb.String())
	}
	if code := r.run("keys", "status", "user_totp", "--counts"); code != 2 {
		t.Errorf("user_totp counts in the admin tool: %d", code)
	}
}
