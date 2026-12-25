package api

import (
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/auth/passkey/passkeytest"
)

// TestPasskeyOriginFollowsTheServedHost (T-105): domain-apply moves the panel to a new host while
// webauthn_config.allowed_origins keeps the host of the last PUT /settings/webauthn. The ceremonies take the origin from the
// host that is served, so the passkey of each tenant signs in from the new origin, into its own account, with no save by the
// admin, and the old origin is refused.
// Mutation caught: passkey.NewProvider(cfg.Get) in server.go, which reads the stored origin, accepts the old origin and
// refuses the new one.
func TestPasskeyOriginFollowsTheServedHost(t *testing.T) {
	f := newFrig(t, frigOpts{passkey: true})
	A, B := f.env.A, f.env.B
	users := []struct {
		name, phone, pw string
		tenant, user    uuid.UUID
		key             *passkeytest.Authenticator
	}{
		{"A", A.Phone, pwA, A.Tenant, A.User, passkeytest.New(pkOrigin, pkRP)},
		{"B", B.Phone, pwB, B.Tenant, B.User, passkeytest.New(pkOrigin, pkRP)},
	}
	for _, u := range users {
		c := f.client()
		c.mustLogin(u.phone, u.pw)
		c.reauthPassword(u.pw).want(204, "")
		c.addPasskey(u.key).want(201, "")
	}

	// What domain-apply records: a host under the same RP ID. The stored origin is left as it was.
	const moved = "new." + host
	f.env.Exec(t, `UPDATE ctrlz.domain_settings SET applied_panel_host = $1`, moved)
	f.ck.add(31 * time.Second) // the public configuration is cached for 30 seconds

	on := func() *client {
		c := f.client()
		c.onHost = moved
		return c
	}
	for _, u := range users {
		u.key.Origin = pkOrigin
		on().passkeyLogin(u.key).want(401, "passkey_invalid")
		u.key.Origin = "https://" + moved
		c := on()
		c.passkeyLogin(u.key).want(200, "")
		if m := c.me(); m.User.ID != u.user || m.Tenant.ID != u.tenant {
			t.Fatalf("%s: the passkey from the new origin did not give its owner's session", u.name)
		}
	}
}
