package admincli_test

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/admincli"
	"github.com/Kup1ng/CtrlZ-Panel/internal/authtest"
	"github.com/Kup1ng/CtrlZ-Panel/internal/keyring"
)

// TestRotateEndpoint is `ctrlz rotate-endpoint TENANT ID...` (p3 8.1, p7-admin-ops 9.9), two-tenant: the Endpoint of A gets a new resolver id
// and token (the old ones stop working), its share link is revoked, its download links are gone and endpoint_set is marked; B's Endpoint is
// untouched by A's run, and an id that is B's, named under A, is "missing" and changes nothing of B's. The new identity is in no output.
func TestRotateEndpoint(t *testing.T) {
	env := authtest.New(t, cluster)
	st := env.Tenant(t)
	ring, err := keyring.NewEphemeral(keyring.DomainDOHToken)
	if err != nil {
		t.Fatal(err)
	}
	var out, errb bytes.Buffer
	run := func(args ...string) int {
		out.Reset()
		errb.Reset()
		return admincli.RunRotateEndpoint(env.Ctx, args, admincli.Env{
			Stdout: &out, Stderr: &errb,
			OpenUser: func(context.Context) (*admincli.UserTools, error) {
				return &admincli.UserTools{Store: st, Keys: ring}, nil
			},
		})
	}
	type snap struct {
		rid               string
		hash              []byte
		liveShare, dlLeft int
		dirty             int
	}
	read := func(tenant, ep any) snap {
		var s snap
		env.Scan(t, `SELECT resolver_id, doh_token_hash FROM ctrlz.endpoints WHERE tenant_id = $1 AND id = $2`, []any{tenant, ep}, &s.rid, &s.hash)
		env.Scan(t, `SELECT count(*) FROM ctrlz.setup_share_tokens WHERE tenant_id = $1 AND endpoint_id = $2 AND revoked_at IS NULL`, []any{tenant, ep}, &s.liveShare)
		env.Scan(t, `SELECT count(*) FROM ctrlz.profile_download_tokens WHERE tenant_id = $1 AND endpoint_id = $2`, []any{tenant, ep}, &s.dlLeft)
		env.Scan(t, `SELECT count(*) FROM ctrlz.policy_outbox WHERE tenant_id = $1 AND aggregate_type = 'endpoint_set'`, []any{tenant}, &s.dirty)
		return s
	}
	a0, b0 := read(env.A.Tenant, env.A.Endpoint), read(env.B.Tenant, env.B.Endpoint)
	if a0.liveShare != 1 || a0.dlLeft != 1 {
		t.Fatalf("the seed has %d live share links and %d download links", a0.liveShare, a0.dlLeft)
	}

	// Bad input changes nothing.
	for _, args := range [][]string{{}, {env.A.Tenant.String()}, {"nope", env.A.Endpoint.String()}, {env.A.Tenant.String(), "nope"}} {
		if code := run(args...); code != admincli.ExitUsage {
			t.Fatalf("%v: exit %d", args, code)
		}
	}
	// B's Endpoint named under A: missing, and B's rows are as they were.
	if code := run(env.A.Tenant.String(), env.B.Endpoint.String()); code == 0 || !strings.Contains(out.String(), "missing "+env.B.Endpoint.String()) {
		t.Fatalf("another tenant's Endpoint: exit %d, out %q", code, out.String())
	}
	if b := read(env.B.Tenant, env.B.Endpoint); b.rid != b0.rid || string(b.hash) != string(b0.hash) || b.liveShare != 1 || b.dlLeft != 1 || b.dirty != b0.dirty {
		t.Fatalf("B's Endpoint moved: %+v -> %+v", b0, b)
	}

	if code := run(env.A.Tenant.String(), env.A.Endpoint.String(), env.A.Endpoint.String()); code != 0 || strings.TrimSpace(out.String()) != "rotated "+env.A.Endpoint.String() {
		t.Fatalf("rotate: exit %d, out %q, err %q", code, out.String(), errb.String())
	}
	a1 := read(env.A.Tenant, env.A.Endpoint)
	if a1.rid == a0.rid || string(a1.hash) == string(a0.hash) || len(a1.hash) != 32 {
		t.Fatalf("the identity did not change: %q -> %q", a0.rid, a1.rid)
	}
	if a1.liveShare != 0 || a1.dlLeft != 0 {
		t.Fatalf("after the rotation: %d live share links, %d download links", a1.liveShare, a1.dlLeft)
	}
	if a1.dirty != a0.dirty+1 {
		t.Fatalf("endpoint_set marks: %d -> %d", a0.dirty, a1.dirty)
	}
	if b := read(env.B.Tenant, env.B.Endpoint); b.rid != b0.rid || string(b.hash) != string(b0.hash) || b.liveShare != 1 || b.dlLeft != 1 || b.dirty != b0.dirty {
		t.Fatalf("B's Endpoint moved by A's rotation: %+v -> %+v", b0, b)
	}
	if strings.Contains(out.String()+errb.String(), a1.rid) {
		t.Fatal("the new resolver id reached the output")
	}

	// A suspended tenant's Endpoint is rotated too (9.9): its owner finds a usable identity once an admin activates the account.
	env.Exec(t, `UPDATE ctrlz.tenants SET status = 'suspended' WHERE id = $1`, env.A.Tenant)
	if code := run(env.A.Tenant.String(), env.A.Endpoint.String()); code != 0 {
		t.Fatalf("a suspended tenant: exit %d, %q", code, errb.String())
	}
	if a2 := read(env.A.Tenant, env.A.Endpoint); a2.rid == a1.rid {
		t.Fatal("the Endpoint of a suspended tenant kept its identity")
	}
}
