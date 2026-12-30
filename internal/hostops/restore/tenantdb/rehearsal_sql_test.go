package tenantdb

import (
	"context"
	"strings"
	"testing"

	"github.com/google/uuid"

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

// TestRehearsalCheck8WithAccountsThatAreBeingDeleted (ACCJ-S2-1, 9.10 check 8): a backup taken inside an account's seven days holds it
// `deleting` with an open erasure row, and the check may draw it. Both accounts are so here, so whichever is drawn is one. Catches: a second
// open row (the unique index ends the check, and a sound backup fails its rehearsal); a restore of such an account that loses rows.
func TestRehearsalCheck8WithAccountsThatAreBeingDeleted(t *testing.T) {
	r := newRig(t)
	// The seed leaves each tenant a closed erasure record, which no real account that is still here has; it would be counted below.
	r.env.Exec(t, `DELETE FROM ctrlz.account_erasures WHERE tenant_id IN ($1, $2)`, r.A, r.B)
	beingDeleted := func(tn uuid.UUID) {
		t.Helper()
		r.env.Exec(t, `UPDATE ctrlz.tenants SET status = 'deleting', deleted_at = now() WHERE id = $1`, tn)
		r.env.Exec(t, `INSERT INTO ctrlz.account_erasures (tenant_id, requested_by, keep_analytics) VALUES ($1, 'user', false)`, tn)
	}
	beingDeleted(r.A)
	beingDeleted(r.B)
	facts, err := check8Rig(t, r).Check(context.Background(), 8)
	if err != nil {
		t.Fatalf("%v %v", facts, err)
	}
	if facts["others_changed"] != 0 || facts["others_judged"] != 1 || facts["rows_back"] != facts["rows_staged"]-facts["refused"] {
		t.Errorf("facts %v", facts)
	}
	// The drawn account has the one row it had, now undone and stamped as purged; the other's is still open and unstamped.
	if n := r.count(`SELECT count(*) FROM ctrlz.account_erasures WHERE tenant_id IN ($1, $2)`, r.A, r.B); n != 2 {
		t.Errorf("%d erasure rows, want the two there were", n)
	}
	if n := r.count(`SELECT count(*) FROM ctrlz.account_erasures WHERE tenant_id IN ($1, $2) AND purged_at IS NOT NULL AND undone_at IS NOT NULL`, r.A, r.B); n != 1 {
		t.Errorf("%d rows are purged and undone, want the drawn one", n)
	}
	if n := r.count(`SELECT count(*) FROM ctrlz.account_erasures WHERE tenant_id IN ($1, $2) AND purged_at IS NULL AND undone_at IS NULL`, r.A, r.B); n != 1 {
		t.Errorf("%d rows are open and unstamped, want the other one", n)
	}
}

// TestRehearsalCheck8WithAOneTimePasswordAndASuspendedClaim (int-45): two states of a sound database that failed check 8. A user whom an administrator
// made or gave a new password has an end of that password, which the copy kept beside the password it removed, so the CHECK users_one_time_password
// refused the dry run of `restore tenant` itself. A claim that an administrator suspended is one the database refuses to delete while its tenant
// exists, so the check could not erase. Both tenants are so here, so whichever is drawn is one. Catches: the expiry copied; the claim not released
// first; either change made to the other tenant.
func TestRehearsalCheck8WithAOneTimePasswordAndASuspendedClaim(t *testing.T) {
	r := newRig(t)
	r.env.Exec(t, `UPDATE ctrlz.users SET must_reset = true, password_expires_at = now() - interval '1 hour' WHERE tenant_id IN ($1, $2)`, r.A, r.B)
	r.env.Exec(t, `UPDATE ctrlz.ip_claims SET state = 'suspended' WHERE tenant_id IN ($1, $2)`, r.A, r.B)
	facts, err := check8Rig(t, r).Check(context.Background(), 8)
	if err != nil {
		t.Fatalf("%v %v", facts, err)
	}
	if facts["others_changed"] != 0 || facts["others_judged"] != 1 || facts["rows_back"] != facts["rows_staged"]-facts["refused"] {
		t.Errorf("facts %v", facts)
	}
	// The drawn tenant is the one whose erasure was made and undone.
	var erased string
	r.env.Scan(t, `SELECT tenant_id::text FROM ctrlz.account_erasures WHERE tenant_id IN ($1, $2) AND purged_at IS NOT NULL AND undone_at IS NOT NULL`, []any{r.A, r.B}, &erased)
	drawn, other := r.A, r.B
	if erased == r.B.String() {
		drawn, other = r.B, r.A
	}
	state := func(tn uuid.UUID) string {
		t.Helper()
		var s string
		r.env.Scan(t, `SELECT concat_ws('/', (u.password_hash IS NOT NULL)::text, (u.password_expires_at IS NOT NULL)::text, u.must_reset::text,
			(SELECT string_agg(c.state, ',') FROM ctrlz.ip_claims c WHERE c.tenant_id = u.tenant_id))
			FROM ctrlz.users u WHERE u.tenant_id = $1`, []any{tn}, &s)
		return s
	}
	// The restored user has to choose a password, and the claim is released as every restored claim is; the other tenant is as it was.
	if got := state(drawn); got != "false/false/true/released" {
		t.Errorf("the restored tenant: %s", got)
	}
	if got := state(other); got != "true/true/true/suspended" {
		t.Errorf("the other tenant: %s", got)
	}
}
