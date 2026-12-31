package adoptschema

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"math/big"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/adoptscript"
	"github.com/Kup1ng/CtrlZ-Panel/internal/migrate"
	"github.com/Kup1ng/CtrlZ-Panel/internal/testpg"
	pgmigrations "github.com/Kup1ng/CtrlZ-Panel/migrations/postgres"
)

// The rehearsal compares a database that was made at the old schema, dumped, restored, repaired and migrated with one that the release
// made new. Nothing but a real PostgreSQL says whether those two are the same: DDL that acts on what is there, or an expression that
// pg_dump writes differently after a restore, would be schema_drift on the live panel, which no flag accepts.

// adoptLiveSchema is the highest migration of 09ed8b57, the panel that `ctrlz adopt` converts. Its bootstrap files are this tree's.
const adoptLiveSchema = 121

// The commands of the verbs scratch-load, scratch-dump and scratch-roles. The test holds host-adopt.sh to them, so that a change of
// the script is a change of what is proved here.
const (
	copyGlobals = "pg_dumpall --globals-only --no-role-passwords"
	copyFilter  = `sed '/^CREATE ROLE postgres;$/d'`
	copyRoles   = "psql -X -q -v ON_ERROR_STOP=1 -d postgres"
	copyDump    = "pg_dump -Fc -d ctrlz"
	copyRestore = "pg_restore --exit-on-error --create -d postgres"
	dumpSchema  = "pg_dump --schema-only --create -d ctrlz"
	dumpRoles   = "pg_dumpall --roles-only --no-role-passwords"
)

// The counts of 8 check 4, as the verb scratch-counts asks for them.
const copyCounts = `SELECT (SELECT count(*) FROM ctrlz.tenants), (SELECT count(*) FROM ctrlz.users), (SELECT count(*) FROM ctrlz.endpoints),
  (SELECT count(*) FROM ctrlz.profiles), (SELECT count(*) FROM ctrlz.nodes), (SELECT count(*) FROM ctrlz.sessions),
  (SELECT count(*) FROM ctrlz.webauthn_credentials), (SELECT count(*) FROM ctrlz.api_tokens)`

type cluster struct {
	t *testing.T
	c *testpg.Cluster
}

func (c cluster) run(ctx context.Context, vars []string, cmd ...string) string {
	c.t.Helper()
	out, code, err := c.c.Exec(ctx, "postgres", vars, cmd...)
	if err != nil || code != 0 {
		c.t.Fatalf("%v: exit %d, %v: %s", cmd, code, err, out)
	}
	return out
}

func (c cluster) sql(ctx context.Context, db, statement string) string {
	c.t.Helper()
	return strings.TrimSpace(c.run(ctx, nil, "psql", "-X", "-qAt", "-v", "ON_ERROR_STOP=1", "-d", db, "-c", statement))
}

func (c cluster) put(ctx context.Context, path string, content []byte) {
	c.t.Helper()
	if err := c.c.CopyIn(ctx, path, content, 0o644); err != nil {
		c.t.Fatalf("%s: %v", path, err)
	}
}

// repair runs bootstrap-repair on the database ctrlz, as the window and the rehearsal do.
func (c cluster) repair(ctx context.Context) {
	c.t.Helper()
	const dir = "/tmp/ctrlz-bootstrap"
	c.run(ctx, nil, "mkdir", "-p", dir)
	for _, name := range []string{"repair.sh", "vars.sh"} {
		b, err := os.ReadFile("../../migrations/postgres/bootstrap/" + name)
		if err != nil {
			c.t.Fatal(err)
		}
		c.put(ctx, dir+"/"+name, b)
	}
	for _, name := range []string{"15-role-bounds.sql", "20-database.sql"} {
		b, err := pgmigrations.Bootstrap.ReadFile("bootstrap/" + name)
		if err != nil {
			c.t.Fatal(err)
		}
		c.put(ctx, dir+"/"+name, b)
	}
	c.run(ctx, []string{"CTRLZ_BOOTSTRAP_DIR=" + dir}, "sh", dir+"/repair.sh")
}

// migrated applies what the release's `migrate` applies, or with upTo only the migrations of an older panel.
func (c cluster) migrated(ctx context.Context, upTo int64) {
	c.t.Helper()
	db, err := c.c.MigratorDB("ctrlz")
	if err != nil {
		c.t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	if upTo > 0 {
		_, err = migrate.UpTo(ctx, db, upTo)
	} else {
		_, err = migrate.Apply(ctx, db)
	}
	if err != nil {
		c.t.Fatalf("migrate: %v", err)
	}
}

// installed is the database ctrlz of a new install: the roles are the cluster's, made by the harness with the bootstrap files.
func (c cluster) installed(ctx context.Context, upTo int64) {
	c.t.Helper()
	c.sql(ctx, "postgres", "CREATE DATABASE ctrlz OWNER ctrlz_migrator")
	c.repair(ctx)
	c.migrated(ctx, upTo)
}

func (c cluster) dump(ctx context.Context) Dump {
	c.t.Helper()
	return Dump{Schema: c.run(ctx, nil, "sh", "-c", dumpSchema), Roles: c.run(ctx, nil, "sh", "-c", dumpRoles)}
}

// rehearse brings the live database into the scratch server by the commands of the script, repairs and migrates it.
func rehearse(ctx context.Context, live, scratch cluster, roles bool) {
	live.t.Helper()
	if roles {
		scratch.put(ctx, "/tmp/globals.sql", []byte(live.run(ctx, nil, "sh", "-c", copyGlobals)))
		scratch.run(ctx, nil, "sh", "-c", copyFilter+" /tmp/globals.sql | "+copyRoles)
	}
	live.run(ctx, nil, "sh", "-c", copyDump+" -f /tmp/copy.dump")
	b, err := base64.StdEncoding.DecodeString(live.run(ctx, nil, "base64", "/tmp/copy.dump"))
	if err != nil {
		live.t.Fatalf("the dump did not come out whole: %v", err)
	}
	scratch.put(ctx, "/tmp/copy.dump", b)
	scratch.run(ctx, nil, "sh", "-c", copyRestore+" < /tmp/copy.dump")
	scratch.repair(ctx)
	if err := scratch.c.LetIn(ctx, "ctrlz_migrator"); err != nil {
		live.t.Fatal(err)
	}
	scratch.migrated(ctx, 0)
}

// labChain is a certificate for the one row of the lab's seed that holds one.
func labChain(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "panel.localhost"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

// Two tenants at the old schema, carried through the rehearsal: the copy is equal to a new install and keeps every row, and with the
// hold of D109 on the live side it differs by rights that are lacking and nothing else. Mutations: a migration above 121 that leaves
// an existing database other than a new one, or that loses a row; a script that brings the database over another way.
func TestRealCopyOfTheOldSchemaEqualsANewInstall(t *testing.T) {
	if testing.Short() {
		t.Skip("needs Docker")
	}
	script := string(adoptscript.Text())
	for _, cmd := range []string{copyGlobals, copyFilter, copyRoles, copyDump, copyRestore, dumpSchema, dumpRoles} {
		if !strings.Contains(script, cmd) {
			t.Fatalf("host-adopt.sh no longer runs %q: this test proves another path than the rehearsal's", cmd)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	start := func(run func(context.Context) (*testpg.Cluster, error)) cluster {
		c, err := run(ctx)
		if err != nil {
			t.Fatalf("testpg: %v", err)
		}
		t.Cleanup(func() { _ = c.Terminate(context.WithoutCancel(ctx)) })
		return cluster{t: t, c: c}
	}
	live, scratch, clean := start(testpg.Start), start(testpg.StartBare), start(testpg.Start)

	live.installed(ctx, adoptLiveSchema)
	seed, err := os.ReadFile("../../scripts/adoptlab/old-seed.sql")
	if err != nil {
		t.Fatal(err)
	}
	live.put(ctx, "/tmp/seed.sql", seed)
	live.run(ctx, nil, "psql", "-X", "-q", "-d", "ctrlz", "-v", "ON_ERROR_STOP=1", "--single-transaction", "-v", "chain="+labChain(t),
		"-f", "/tmp/seed.sql")
	rows := live.sql(ctx, "ctrlz", copyCounts)
	if rows != "2|2|2|2|1|2|2|2" {
		t.Fatalf("the rows of the two tenants: %s", rows)
	}
	clean.installed(ctx, 0)
	want := clean.dump(ctx)

	rehearse(ctx, live, scratch, true)
	if got := scratch.sql(ctx, "ctrlz", copyCounts); got != rows {
		t.Errorf("the migration changed the counts from %s to %s", rows, got)
	}
	copied := scratch.dump(ctx)
	if d := Compare(copied, want); len(d.Refused) != 0 || len(d.Lacking) != 0 || Hash(copied) != Hash(want) {
		logOwn(t, "only in the copy", read(copied), read(want))
		logOwn(t, "only in the clean database", read(want), read(copied))
		t.Fatalf("the migrated copy is not a new install: refused %q, lacking %q", d.Refused, d.Lacking)
	}

	// The hold of D109 as it stands on the live panel.
	live.sql(ctx, "ctrlz", "REVOKE INSERT ON ctrlz.bundle_requests, ctrlz.bundle_uploads FROM ctrlz_admin")
	live.sql(ctx, "ctrlz", "REVOKE UPDATE ON ctrlz.update_status FROM ctrlz_admin")
	scratch.sql(ctx, "postgres", "DROP DATABASE ctrlz WITH (FORCE)")
	rehearse(ctx, live, scratch, false)
	held := scratch.dump(ctx)
	d := Compare(held, want)
	if len(d.Refused) != 0 || len(d.Lacking) == 0 {
		t.Fatalf("with the hold: refused %q, lacking %q", d.Refused, d.Lacking)
	}
	var tables []string
	for _, line := range d.Lacking {
		f := strings.Split(line, " | ")
		if len(f) != 4 || f[0] != "ctrlz_admin" || (f[3] != "INSERT" && f[3] != "UPDATE") {
			t.Errorf("not a right of the hold: %q", line)
			continue
		}
		if !slices.Contains(tables, f[1]) {
			tables = append(tables, f[1])
		}
	}
	slices.Sort(tables)
	if wantTables := []string{"TABLE ctrlz.bundle_requests", "TABLE ctrlz.bundle_uploads", "TABLE ctrlz.update_status"}; !slices.Equal(tables, wantTables) {
		t.Errorf("tables of the hold: %q", tables)
	}

	// The window does not restore: it migrates a copy of the data directory, which prints its CHECKs as the migrations left them, and
	// its check 7 holds that schema to the hash of the rehearsal's restored one. The live database migrated in place is that copy.
	live.migrated(ctx, 0)
	if inPlace := live.dump(ctx); Hash(inPlace) != Hash(held) {
		logOwn(t, "only in the database migrated in place", read(inPlace), read(held))
		logOwn(t, "only in the rehearsal's copy", read(held), read(inPlace))
		t.Errorf("the database migrated in place does not hash like the rehearsal's copy: the window would go back at check 7")
	}
}

// logOwn prints whole every statement that a has more often than b: a refusal names the first line alone, which for a table is its
// name. A dump of a schema holds no row and no secret.
func logOwn(t *testing.T, what string, a, b side) {
	t.Helper()
	for st, n := range a.statements {
		if n > b.statements[st] {
			t.Logf("%s:\n%s", what, st)
		}
	}
}
