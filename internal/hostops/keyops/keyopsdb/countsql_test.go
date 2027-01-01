// Package keyopsdb_test holds the tests of the key commands that need the real schema, apart from internal/hostops/keyops so that
// its tests run without a container.
package keyopsdb_test

import (
	"os"
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/authtest"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/keyops"
	"github.com/Kup1ng/CtrlZ-Panel/internal/keyring"
	"github.com/Kup1ng/CtrlZ-Panel/internal/testpg"
)

var cluster *testpg.Cluster

func TestMain(m *testing.M) { os.Exit(testpg.RunMain(m, func(c *testpg.Cluster) { cluster = c })) }

// The one query of `ctrlz keys status` and `ctrlz rekey` runs on the real schema, counts both tenants, and every line of it
// reads. An older key is removed on the strength of these counts, so a column the query missed or a line that was dropped would
// lose data. Mutations caught: the claim link query gone or counted under another domain; a tenant filtered out.
func TestCountSQLOnTheRealSchema(t *testing.T) {
	e := authtest.New(t, cluster)
	// Bytes 3 and 4 of a sealed value are the key number, big endian: 0x0007.
	e.Exec(t, `UPDATE ctrlz.users SET totp_secret_ct = decode('4354010007aabbcc', 'hex') WHERE id IN ($1, $2)`, e.A.User, e.B.User)
	// The claim link keeps its key number in a column of its own (P3 7.5).
	for key, ids := range map[int]struct{ tenant, endpoint any }{2: {e.A.Tenant, e.A.Endpoint}, 3: {e.B.Tenant, e.B.Endpoint}} {
		e.Exec(t, `UPDATE ctrlz.endpoints SET claim_link_hash = sha256(convert_to($3::text, 'UTF8')), claim_link_ct = decode('4354010001aabbcc', 'hex'),
			claim_link_key = $4, claim_link_at = now() WHERE tenant_id = $1 AND id = $2`, ids.tenant, ids.endpoint, ids.endpoint, key)
	}
	out, err := e.DB.RunScript(e.Ctx, keyops.CountSQL())
	if err != nil {
		t.Fatal(err)
	}
	rows, err := keyops.ParseCounts(out)
	if err != nil {
		t.Fatalf("%v: %q", err, out)
	}
	if n := rows.Under(keyring.DomainUserTOTP, 7); n != 2 {
		t.Errorf("%d seeds under key 7, want 2: %q", n, out)
	}
	for _, key := range []uint16{2, 3} {
		cols := rows.Columns(keyring.DomainAuthMAC, key)
		if len(cols) != 1 || cols[0].Column != "endpoints.claim_link_key" || cols[0].N != 1 {
			t.Errorf("claim links under key %d: %+v", key, cols)
		}
	}
}
