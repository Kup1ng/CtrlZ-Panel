package tenantdb

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"github.com/Kup1ng/CtrlZ-Panel/internal/auth/totp"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/catalog"
	"github.com/Kup1ng/CtrlZ-Panel/internal/keyring"
	"github.com/google/uuid"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/restore"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/restore/rehearse"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/restore/tenant"
)

// dbRunner stands in for host-backup.sh: `scratch-psql` runs the script in the test database, and `scratch-dump` keeps the staging schema under another name
// and writes a dump that gives it back, which is what a pg_dump of the schema does for the load that follows a DROP. The scratch recovery and the live database
// are one database here, as in the other tests of this package; what is under test is the SQL and the Go of the rehearsal's check 8, run on the real schema.
type dbRunner struct{ r *rig }

func (d dbRunner) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	return d.RunStdin(ctx, nil, name, args...)
}

func (d dbRunner) RunStdin(_ context.Context, in io.Reader, _ string, args ...string) ([]byte, error) {
	switch args[1] {
	case "scratch-psql":
		var script []byte
		if in != nil {
			script, _ = io.ReadAll(in)
		}
		out, err := d.r.run(string(script))
		return []byte(out), err
	case "scratch-amcheck":
		return nil, nil
	case "scratch-dump":
		if _, err := d.r.run("DROP SCHEMA IF EXISTS tenant_dump_saved CASCADE;\nALTER SCHEMA tenant_extract RENAME TO tenant_dump_saved;\n"); err != nil {
			return nil, err
		}
		return nil, os.WriteFile(args[2], []byte("ALTER SCHEMA tenant_dump_saved RENAME TO tenant_extract;\n"), 0o600)
	}
	return nil, errors.New("unexpected verb " + args[1])
}

func check8Rig(t *testing.T, r *rig) *rehearse.RealRig {
	t.Helper()
	ops := t.TempDir()
	live := &restore.RealHost{Run: dbRunner{r}, Script: "/x/host-backup.sh", PGData: filepath.Join(t.TempDir(), "data"), PGUID: -1, Ops: ops}
	h := live.ForRehearsal()
	return &rehearse.RealRig{Cfg: restore.Config{Host: h, Ops: ops}, Host: h}
}

// TestRehearsalCheck8RestoresOneTenantAndLeavesTheOther (9.10 check 8, 13.1): tenant.Run runs end to end through the rehearsal's tenant host on the real schema.
// A random one of the two tenants is staged, erased and brought back by --undo-erasure; every row of the other is as it was and the restored one has what was
// staged less the refused. A mutant that erases without the tenant predicate fails the others_changed fact (judgeTenant is held by its own unit test).
func TestRehearsalCheck8RestoresOneTenantAndLeavesTheOther(t *testing.T) {
	r := newRig(t)
	rr := check8Rig(t, r)
	aBefore, bBefore := r.snapshot(r.A), r.snapshot(r.B)
	facts, err := rr.Check(context.Background(), 8)
	if err != nil {
		t.Fatalf("%v %v", facts, err)
	}
	if facts["others_changed"] != 0 || facts["others_judged"] != 1 || facts["inserted"] == 0 || facts["rows_back"] != facts["rows_staged"]-facts["refused"] {
		t.Errorf("facts %v", facts)
	}
	// The check draws one of the two tenants at random, so the test cannot name the one it erased. The drawn tenant is erased as the janitor erases
	// it and brought back by a tenant restore, which copies the tables of tables.yaml and never the ones of tenant.Never (sessions, tokens, outbox
	// marks): those come back empty, and the restore itself adds a few rows of policy_outbox. The tenant the check did not draw has to be as it was in
	// every table. So the test judges each tenant on the tables that a restore copies, and the whole snapshot of the tenant that no table of changed.
	copied, err := tenant.Tables()
	if err != nil {
		t.Fatal(err)
	}
	copied = append(copied, "tenants")
	untouched := 0
	for who, c := range map[string]struct {
		before map[string]int
		id     uuid.UUID
	}{"A": {aBefore, r.A}, "B": {bBefore, r.B}} {
		after := r.snapshot(c.id)
		for _, k := range copied {
			if after[k] != c.before[k] {
				t.Errorf("%s: %s has %d rows, had %d", who, k, after[k], c.before[k])
			}
		}
		same := true
		for k, v := range c.before {
			same = same && after[k] == v
		}
		if same {
			untouched++
		}
	}
	// At least one tenant (the one the check left alone) is the same in every table; the check reports the same as others_changed 0.
	if untouched < 1 {
		t.Error("no tenant is as it was in every table: the tenant that the check did not draw was changed")
	}
	if r.stageExists() {
		t.Error("the staging schema was left in the database")
	}
}

// TestRehearsalCheck8WithOneTenantIsPartial: with a single tenant the restore runs and brings its rows back, but no other tenant is judged, so the check is
// partial and a record is never good on it. Mutation: removing the rule makes this return nil.
func TestRehearsalCheck8WithOneTenantIsPartial(t *testing.T) {
	r := newRig(t)
	r.eraseTenant(r.B)
	rr := check8Rig(t, r)
	facts, err := rr.Check(context.Background(), 8)
	if !errors.Is(err, rehearse.ErrPartial) || facts["others_judged"] != 0 {
		t.Fatalf("%v %v", facts, err)
	}
}

// TestRehearsalCheck8WithNoTenantIsPartial (C1R-R2-6): a rehearsal database that holds no tenant restored and compared nothing, so the check is partial and
// the record is never good on it. Mutation: removing the rule makes this return nil, or index an empty list. GitHub only (it needs the migrated database).
func TestRehearsalCheck8WithNoTenantIsPartial(t *testing.T) {
	r := newRig(t)
	r.eraseTenant(r.A)
	r.eraseTenant(r.B)
	rr := check8Rig(t, r)
	facts, err := rr.Check(context.Background(), 8)
	if !errors.Is(err, rehearse.ErrPartial) || facts["others_judged"] != 0 {
		t.Fatalf("%v %v", facts, err)
	}
}

func keyText(domain string, n int) []byte {
	raw := make([]byte, 32)
	for i := range raw {
		raw[i] = byte(n*13 + i + len(domain))
	}
	return []byte("# ctrlz keyring domain=" + domain + "\n" + strconv.Itoa(n) + " " + base64.RawURLEncoding.EncodeToString(raw) + "\n")
}

// TestRehearsalStatementsRunOnTheRealSchema (9.13 item 18): every statement that checks 3, 4, 5, 6 and 9 send to the rehearsal database runs on the migrated
// schema, so a column or table that one names wrongly fails here and not on the owner's first rehearsal. Check 4 runs end to end through the rig, and check 6
// opens a value sealed with the keyring under the header layout that its ORDER BY reads (key number in bytes 3 and 4). Mutation: renaming a column in any
// statement of rehearse.Statements fails its case; ordering check 6's probe the other way picks another value than the newest.
func TestRehearsalStatementsRunOnTheRealSchema(t *testing.T) {
	r := newRig(t)
	for name, s := range rehearse.Statements() {
		if out, err := r.run(s); err != nil || strings.Contains(out, "ERROR") {
			t.Errorf("statement %s: %v %q", name, err, out)
		}
	}
	rr := check8Rig(t, r)
	rr.Plan.Base.Counts = &catalog.Counts{}
	facts, err := rr.Check(context.Background(), 4)
	if err != nil || len(facts) != 5 {
		t.Fatalf("check 4: %v %v", facts, err)
	}

	// Check 6: seal the admin's TOTP seed with a real key and open it through the rig with a key file of the newest object.
	files := map[string][]byte{}
	for _, d := range keyring.Domains() {
		if d != keyring.DomainCertWrap {
			files[d] = keyText(d, 2)
		}
	}
	ring, err := keyring.LoadTexts(files)
	if err != nil {
		t.Fatal(err)
	}
	var adminText string
	r.env.Scan(t, "SELECT id::text FROM ctrlz.admin_users LIMIT 1", nil, &adminText)
	adminID, err := uuid.Parse(adminText)
	if err != nil {
		t.Fatal(err)
	}
	ct, err := ring.Seal(keyring.DomainAdminTOTP, totp.AdminAAD(adminID), []byte("a seed that is never printed"))
	if err != nil {
		t.Fatal(err)
	}
	r.must("UPDATE ctrlz.admin_users SET totp_secret_ct = decode('" + hex.EncodeToString(ct) + "', 'hex') WHERE id = '" + adminID.String() + "';\n")
	rr.Host.Secrets = restore.SecretsConfig{Open: func(context.Context) (*restore.SecretsSet, catalog.Line, error) {
		entries := map[string][]byte{}
		for d, b := range files {
			entries["secrets/kek_"+d] = append([]byte(nil), b...)
		}
		return &restore.SecretsSet{Entries: entriesOf(entries)}, catalog.Line{N: 1, Kind: catalog.KindSecrets}, nil
	}}
	facts, err = rr.Check(context.Background(), 6)
	if err != nil && strings.Contains(err.Error(), "scratch script failed") {
		t.Fatalf("check 6 sent a statement the schema refuses: %v", err)
	}
	if facts["opened_"+keyring.DomainAdminTOTP] != 1 || facts["failed_"+keyring.DomainAdminTOTP] != 0 {
		t.Fatalf("the sealed admin value did not open through the rig: %v %v", facts, err)
	}
}
