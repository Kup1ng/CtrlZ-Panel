package tenantdb

import (
	"strings"
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/restore"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/restore/rehearse"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/restore/tenant"
)

// TestKeyNumbersSQLRunsOnTheRealSchema (R2-4): the statement of step 8 and of check 6 names every sealed column of the key-line table; a column that the schema
// lacks would fail it here and not on a server in the middle of a restore. A value with key number 7 in the header is counted under 7 for its domain.
func TestKeyNumbersSQLRunsOnTheRealSchema(t *testing.T) {
	r := newRig(t)
	if out := r.must(restore.KeyNumbersSQL()); strings.Contains(out, "ERROR") {
		t.Fatalf("the statement printed an error: %q", out)
	}
	// bytes 3 and 4 of a sealed value are the key number, big endian: 0x0007.
	r.must("UPDATE ctrlz.users SET totp_secret_ct = decode('4354010007aabbcc', 'hex') WHERE id = (SELECT id FROM ctrlz.users WHERE tenant_id = '" + r.A.String() + "' LIMIT 1);\n")
	out := r.must(restore.KeyNumbersSQL())
	if !strings.Contains(out, "kn|user_totp|users.totp_secret_ct|7|1") {
		t.Fatalf("the value with key number 7 was not counted: %q", out)
	}
}

// TestRehearsalCheck8StatementsOnTheRealSchema: the checksum covers every copied table of both tenants, the erasure removes one tenant's rows and leaves the
// other's lines exactly as they were, and the erasure row is the open one that `--undo-erasure` looks for.
func TestRehearsalCheck8StatementsOnTheRealSchema(t *testing.T) {
	r := newRig(t)
	tables, err := tenant.Tables()
	if err != nil {
		t.Fatal(err)
	}
	linesOf := func(out string, id string) []string {
		var got []string
		for _, ln := range strings.Split(out, "\n") {
			if strings.HasPrefix(ln, "ck|") && strings.Contains(ln, "|"+id+"|") {
				got = append(got, ln)
			}
		}
		return got
	}
	before := r.must(rehearse.ChecksumSQL(tables))
	a, b := linesOf(before, r.A.String()), linesOf(before, r.B.String())
	if len(a) < 2 || len(b) < 2 {
		t.Fatalf("the checksum holds too little of the seed: %d and %d lines", len(a), len(b))
	}
	r.must(rehearse.EraseSQL(r.A, tables))
	after := r.must(rehearse.ChecksumSQL(tables))
	if got := linesOf(after, r.A.String()); len(got) != 0 {
		t.Errorf("the erased tenant still has %d checksum lines", len(got))
	}
	if got := linesOf(after, r.B.String()); strings.Join(got, "\n") != strings.Join(b, "\n") {
		t.Errorf("the other tenant's lines changed")
	}
	if n := r.count("SELECT count(*) FROM ctrlz.account_erasures WHERE tenant_id = $1 AND purged_at IS NOT NULL AND undone_at IS NULL", r.A); n != 1 {
		t.Errorf("the erasure row: %d open rows", n)
	}
}
