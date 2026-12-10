package tracetest

import (
	"bytes"
	"context"
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"
	_ "time/tzdata" // the zone of a seeded Endpoint, in a runner with no zoneinfo

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	policyv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/policy/v1"
	"github.com/Kup1ng/CtrlZ-Shared/identity"
	"github.com/Kup1ng/CtrlZ-Shared/quarantine"
	"github.com/Kup1ng/CtrlZ-Shared/wire"

	"github.com/Kup1ng/CtrlZ-Panel/internal/authtest"
	"github.com/Kup1ng/CtrlZ-Panel/internal/compiler"
	"github.com/Kup1ng/CtrlZ-Panel/internal/secret"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store/catalogtest"
	wa "github.com/Kup1ng/CtrlZ-Panel/internal/worker/analytics"
	"github.com/Kup1ng/CtrlZ-Panel/internal/worker/periodic"
)

// T-314, the no-trace test of Delete Account (p5-analytics 7.4, 11.4). Two tenants are seeded with one row in every tenant table, the
// compiler writes their records (log, snapshots, blob files), ClickHouse gets rows of both in all seven tables, and tenant `gone` ends its
// account by the same store calls the route makes. Then the worker's two jobs run as they do in production, in the order of 7.4, the
// pruning job runs after two more snapshots, and afterwards:
//
//   - no table of the database holds a row that names `gone` in a tenant column, and no table holds any of its ids, its phone, its
//     resolver id, its prefix or its tokens anywhere in the text of a row, bar the one allowed trace of 7.4 (analytics_purges);
//   - no id of it is in a kept log row, in a kept snapshot or in a blob file;
//   - no row of it is readable in ClickHouse (or, when it kept its analytics, every row is still there);
//   - every row of `kept`, in Postgres and in ClickHouse, is as it was;
//   - the phone of `gone` can register again.
//
// Each of these has a control that runs the same measurement before the purge and has to find something, so a scan that sees nothing
// (a renamed column, a table the walk skips, a seed that missed a table) fails the test and does not pass it.

// allowedTraces are the tables whose rows may name the tenant after the purge, each with why (7.4). The list is the whole of the
// exceptions: anything else the walk finds is a defect of the purge.
func allowedTraces() map[string]string {
	return map[string]string{
		"analytics_purges": "the record of a removal outlives the tenant on purpose (no foreign key, 0108): a random id and a time, kept until 30 days after the removal is done",
	}
}

type clock struct{ t time.Time }

func (c *clock) now() time.Time { return c.t }

type fetcher struct{ a *compiler.DirArtifacts }

func (f fetcher) Fetch(hash [32]byte, _ policyv1.BlobKind, _ uint64) ([]byte, bool) {
	b, err := f.a.Get(hash[:])
	return b, err == nil
}

type rig struct {
	t          *testing.T
	env        *authtest.Env
	ctx        context.Context
	lab        *chLab
	arts       *compiler.DirArtifacts
	artDir     string
	clk        *clock
	comp       *compiler.Compiler
	compStore  *store.Store
	gone, kept catalogtest.SeedIDs
}

func quiet() *slog.Logger { return slog.New(slog.NewJSONHandler(io.Discard, nil)) }

func (r *rig) super() *pgx.Conn {
	r.t.Helper()
	c, err := r.env.DB.Super(r.ctx)
	if err != nil {
		r.t.Fatal(err)
	}
	r.t.Cleanup(func() { _ = c.Close(context.Background()) })
	return c
}

// compile ticks the compiler across its merge window (debounce 2 s, cap 10 s), so every mark waiting is written as an entry.
func (r *rig) compile() {
	r.t.Helper()
	for i := 0; i < 30; i++ {
		r.clk.t = r.clk.t.Add(500 * time.Millisecond)
		if err := r.comp.Tick(r.ctx); err != nil {
			r.t.Fatalf("compiler tick: %v", err)
		}
	}
}

func (r *rig) logRows() []store.LogRow {
	r.t.Helper()
	var all []store.LogRow
	var seq uint64
	for {
		var rows []store.LogRow
		if err := r.compStore.WithGlobal(r.ctx, store.TxOpts{ReadOnly: true}, func(g store.GlobalTx) (err error) {
			rows, err = g.CompilerLogAfter(seq, 100)
			return err
		}); err != nil {
			r.t.Fatal(err)
		}
		all = append(all, rows...)
		if len(rows) < 100 {
			return all
		}
		seq = rows[len(rows)-1].Seq
	}
}

// node applies the whole log from its first entry the way a node does and fails on anything it would set aside.
func (r *rig) node() *quarantine.State {
	r.t.Helper()
	st := quarantine.NewState()
	for _, row := range r.logRows() {
		rep := quarantine.Apply(st, row.Payload, fetcher{r.arts})
		if rep.Entry != nil || !rep.Advanced || len(rep.Quarantined) != 0 || len(rep.Failed) != 0 || len(rep.Missing) != 0 {
			r.t.Fatalf("the node refused entry %d: %+v", row.Seq, rep)
		}
	}
	return st
}

// logNames says whether any kept entry of the log puts or deletes an Endpoint or a claim of the tenant, by decoding every entry.
func (r *rig) logNames(ids catalogtest.SeedIDs) bool {
	r.t.Helper()
	for _, row := range r.logRows() {
		e, err := wire.DecodeEntry(row.Payload)
		if err != nil {
			r.t.Fatalf("entry %d does not decode: %v", row.Seq, err)
		}
		for _, ep := range e.PutEndpoints {
			if bytes.Equal(ep.EndpointId, ids.Endpoint[:]) {
				return true
			}
		}
		for _, c := range e.PutClaims {
			if bytes.Equal(c.ClaimId, ids.Claim[:]) || bytes.Equal(c.EndpointId, ids.Endpoint[:]) {
				return true
			}
		}
		for _, id := range e.DelEndpoints {
			if bytes.Equal(id, ids.Endpoint[:]) {
				return true
			}
		}
		for _, id := range e.DelClaims {
			if bytes.Equal(id, ids.Claim[:]) {
				return true
			}
		}
	}
	return false
}

// ---- what to look for -------------------------------------------------------------------------------------------------------------

// needles are the identifying values of one seeded tenant. text is searched in the text of a Postgres row (a bytea prints as hex, so
// each value is also there in the hex of its bytes); raw is searched in files and in the bytes of an entry.
type needles struct {
	text []string
	raw  [][]byte
}

func needlesOf(ids catalogtest.SeedIDs) needles {
	var n needles
	for _, u := range []uuid.UUID{ids.Tenant, ids.User, ids.Profile, ids.Profile2, ids.Endpoint, ids.Claim} {
		n.text = append(n.text, u.String(), hex.EncodeToString(u[:]))
	}
	for _, u := range []uuid.UUID{ids.Endpoint, ids.Profile, ids.Profile2, ids.Claim} {
		n.raw = append(n.raw, slices.Clone(u[:]))
	}
	// The two one-way labels the compiler writes in an Endpoint record in place of the tenant's id and the resolver id.
	acct := identity.AccountHash(ids.Tenant[:])
	rid := identity.RIDHash(ids.ResolveID)
	n.raw = append(n.raw, acct, rid[:])
	n.text = append(n.text, hex.EncodeToString(acct), hex.EncodeToString(rid[:]))
	for _, w := range []string{
		ids.Phone, fmt.Sprintf("+98913000000%d", ids.Index), ids.ResolveID, fmt.Sprintf("10.%d.0.1", ids.Index),
		ids.Session, ids.APIToken, ids.Refresh, ids.Passkey, ids.Share, ids.Download,
	} {
		n.text = append(n.text, w, hex.EncodeToString([]byte(w)))
	}
	return n
}

// ---- the walk of Postgres ---------------------------------------------------------------------------------------------------------

type tcol struct{ table, col string }

func (c tcol) String() string { return c.table + "." + c.col }

const qTenantColumns = `SELECT c.relname, a.attname FROM pg_attribute a
  JOIN pg_class c ON c.oid = a.attrelid JOIN pg_namespace n ON n.oid = c.relnamespace
 WHERE n.nspname = 'ctrlz' AND c.relkind IN ('r', 'p') AND a.attnum > 0 AND NOT a.attisdropped
   AND a.atttypid = 'uuid'::regtype AND a.attname LIKE '%tenant%'
 ORDER BY 1, 2`

// qReach lists every table of ctrlz that can be reached from ctrlz.tenants through foreign keys, children first as the cascade goes.
const qReach = `WITH RECURSIVE reach(oid) AS (
  SELECT 'ctrlz.tenants'::regclass::oid
  UNION
  SELECT c.conrelid FROM pg_constraint c JOIN reach r ON c.confrelid = r.oid WHERE c.contype = 'f'
)
SELECT cl.relname FROM reach r JOIN pg_class cl ON cl.oid = r.oid JOIN pg_namespace n ON n.oid = cl.relnamespace
 WHERE n.nspname = 'ctrlz' AND cl.relkind IN ('r', 'p') ORDER BY 1`

const qAllTables = `SELECT n.nspname, c.relname FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
 WHERE c.relkind IN ('r', 'p') AND n.nspname NOT IN ('pg_catalog', 'information_schema') AND n.nspname NOT LIKE 'pg\_toast%' AND n.nspname NOT LIKE 'pg\_temp%'
 ORDER BY 1, 2`

func (r *rig) strings(conn *pgx.Conn, query string, args ...any) [][]string {
	r.t.Helper()
	rows, err := conn.Query(r.ctx, query, args...)
	if err != nil {
		r.t.Fatal(err)
	}
	defer rows.Close()
	var out [][]string
	for rows.Next() {
		vals, err := rows.Values()
		if err != nil {
			r.t.Fatal(err)
		}
		line := make([]string, len(vals))
		for i, v := range vals {
			line[i] = fmt.Sprint(v)
		}
		out = append(out, line)
	}
	if err := rows.Err(); err != nil {
		r.t.Fatal(err)
	}
	return out
}

// catalogWalk finds every column of the schema that can hold a tenant's id, and checks the catalog against what the fixtures say, in both
// directions, so a new table that carries a tenant but is in no list (or a list that names a table that lost its column) fails here.
//
//	own   tenants.id and every tenant_id of a table the fixtures call a tenant table: rows that belong to the tenant, which the seed gives
//	      a row each and which must all be gone;
//	value every other column whose name holds "tenant" (announcements.tenant_id, invites.accepted_tenant_id, otp_challenges.tenant_id,
//	      auth_tickets.subject_tenant): a plain value in a global table. The seed may give them no row, but none may name the tenant after.
func (r *rig) catalogWalk() (own, value []tcol) {
	r.t.Helper()
	conn := r.super()
	fx, err := catalogtest.Load()
	if err != nil {
		r.t.Fatal(err)
	}
	listed := map[string]bool{}
	for _, tb := range fx.Tables.Tenant {
		listed[tb] = true
	}
	valueTables := map[string]bool{}
	for _, v := range fx.Tables.ValueColumns {
		valueTables[strings.SplitN(v, ".", 2)[0]] = true
	}

	hasTenantID := map[string]bool{}
	for _, ln := range r.strings(conn, qTenantColumns) {
		c := tcol{ln[0], ln[1]}
		if c.col == "tenant_id" && listed[c.table] {
			hasTenantID[c.table] = true
			own = append(own, c)
			continue
		}
		if c.col == "tenant_id" && !valueTables[c.table] {
			r.t.Errorf("%s holds a tenant id and the fixtures list it neither as a tenant table nor as a value column (tables.yaml)", c)
		}
		value = append(value, c)
	}
	own = append(own, tcol{"tenants", "id"})
	for tb := range listed {
		if tb != "tenants" && !hasTenantID[tb] {
			r.t.Errorf("tables.yaml lists %s as a tenant table but it has no tenant_id column", tb)
		}
	}
	// A table reached by a foreign key chain with no tenant_id of its own could not be counted by tenant and would escape the walk.
	for _, ln := range r.strings(conn, qReach) {
		if ln[0] != "tenants" && !hasTenantID[ln[0]] {
			r.t.Errorf("%s reaches ctrlz.tenants by foreign keys but has no tenant_id column the walk can count", ln[0])
		}
	}
	return own, value
}

func (r *rig) count(conn *pgx.Conn, c tcol, tenant uuid.UUID) int {
	r.t.Helper()
	var n int
	q := "SELECT count(*) FROM ctrlz." + pgx.Identifier{c.table}.Sanitize() + " WHERE " + pgx.Identifier{c.col}.Sanitize() + " = $1"
	if err := conn.QueryRow(r.ctx, q, tenant).Scan(&n); err != nil {
		r.t.Fatalf("count %s: %v", c, err)
	}
	return n
}

func (r *rig) counts(cols []tcol, tenant uuid.UUID) map[tcol]int {
	r.t.Helper()
	conn := r.super()
	out := map[tcol]int{}
	for _, c := range cols {
		out[c] = r.count(conn, c, tenant)
	}
	return out
}

// scan counts, in every table of every schema, the rows whose text holds any needle. The row of a table is its whole-row text, so a
// column nobody thought of, jsonb, an array and a bytea (as hex) are all covered.
func (r *rig) scan(n needles) map[string]int {
	r.t.Helper()
	conn := r.super()
	var tables [][2]string
	for _, ln := range r.strings(conn, qAllTables) {
		tables = append(tables, [2]string{ln[0], ln[1]})
	}
	if len(tables) < 100 {
		r.t.Fatalf("the scan found only %d tables: the catalog read is wrong", len(tables))
	}
	hits := map[string]int{}
	for _, tb := range tables {
		q := "SELECT count(*) FROM " + pgx.Identifier{tb[0], tb[1]}.Sanitize() +
			" t WHERE EXISTS (SELECT 1 FROM unnest($1::text[]) AS n(v) WHERE strpos(t::text, n.v) > 0)"
		var c int
		if err := conn.QueryRow(r.ctx, q, n.text).Scan(&c); err != nil {
			r.t.Fatalf("scan %s.%s: %v", tb[0], tb[1], err)
		}
		if c > 0 {
			hits[tb[0]+"."+tb[1]] = c
		}
	}
	return hits
}

// files names every file of the artifact directory that holds a raw needle or a text needle, in plain bytes.
func (r *rig) files(n needles) []string {
	r.t.Helper()
	ents, err := os.ReadDir(r.artDir)
	if err != nil {
		r.t.Fatal(err)
	}
	var out []string
	for _, e := range ents {
		if e.IsDir() {
			continue
		}
		b, err := os.ReadFile(filepath.Join(r.artDir, e.Name()))
		if err != nil {
			r.t.Fatal(err)
		}
		for _, w := range n.raw {
			if bytes.Contains(b, w) {
				out = append(out, e.Name())
				break
			}
		}
	}
	return out
}

func names(m map[string]int) []string {
	var out []string
	for k, v := range m {
		out = append(out, fmt.Sprintf("%s (%d rows)", k, v))
	}
	sort.Strings(out)
	return out
}

// ---- the scenario -----------------------------------------------------------------------------------------------------------------

func TestDeleteAccountLeavesNoTrace(t *testing.T) {
	lab := startCHLab(t)
	for _, keep := range []bool{false, true} {
		name := "analytics deleted"
		if keep {
			name = "analytics kept"
		}
		t.Run(name, func(t *testing.T) { runScenario(t, lab, keep) })
	}
}

func runScenario(t *testing.T, lab *chLab, keep bool) {
	env := authtest.New(t, cluster)
	ctx := env.Ctx
	gone, kept := env.A, env.B
	r := &rig{t: t, env: env, ctx: ctx, lab: lab, gone: gone, kept: kept, clk: &clock{t: time.Unix(1_800_000_000, 0)}}
	r.artDir = t.TempDir()
	var err error
	if r.arts, err = compiler.NewDirArtifacts(r.artDir); err != nil {
		t.Fatal(err)
	}
	r.compStore = env.DB.Store(ctx, t, store.RoleCompiler)
	if r.comp, err = compiler.New(compiler.Config{Backend: compiler.NewDB(r.compStore), Artifacts: r.arts, Clock: r.clk.now, Holder: "t314"}); err != nil {
		t.Fatal(err)
	}
	workerStore := env.Worker(t)

	// A Clear that is already in the seed (analytics_purges holds one open row of each tenant, raised at the time of the seed) would, in the
	// night, remove rows of the same half hour as the ones written below. It is moved far back so that the night removes what the account
	// purge names and nothing the seed happens to name.
	env.Exec(t, `UPDATE ctrlz.analytics_purges SET before_ts = now() - interval '400 days'`)
	// An Endpoint with Legacy DNS on compiles its claims, so the log and the nodes carry prefixes as well as Endpoints.
	env.Exec(t, `UPDATE ctrlz.endpoints SET legacy_dns = true`)

	// ---- 0. Controls on the seed: what the walk must be able to see --------------------------------------------------------------
	own, value := r.catalogWalk()
	if len(own) < 40 {
		t.Fatalf("the walk found %d tenant columns, a catalog of 41 tables was expected", len(own))
	}
	all := append(slices.Clone(own), value...)
	conn := r.super()
	for _, ids := range []catalogtest.SeedIDs{gone, kept} {
		for _, c := range own {
			if n := r.count(conn, c, ids.Tenant); n == 0 {
				t.Errorf("the seed gave no row to %s for tenant %d: the walk would pass over it", c, ids.Index)
			}
		}
	}
	goneNeedles := needlesOf(gone)
	before := r.scan(goneNeedles)
	for _, tb := range []string{"ctrlz.users", "ctrlz.sessions", "ctrlz.endpoints", "ctrlz.ip_claims", "ctrlz.profiles", "ctrlz.tenants"} {
		if before[tb] == 0 {
			t.Errorf("the text scan does not find the tenant in %s before the purge: it is blind", tb)
		}
	}
	if t.Failed() {
		t.FailNow()
	}
	// The phone is taken now.
	admin := env.Admin(t)
	if _, ok, err := admin.Admin().CreateUser(ctx, gone.Phone, secret.New("one-time-hash"), "fa"); err != nil || ok {
		t.Fatalf("a second account for a phone that is taken: ok=%v err=%v", ok, err)
	}

	// ---- 1. The compiler writes both tenants; one snapshot is taken while the tenant is alive -------------------------------------
	r.compile()
	st := r.node()
	if len(st.Endpoints) != 2 || len(st.Claims) != 2 {
		t.Fatalf("the node holds %d Endpoints and %d claims, want 2 and 2", len(st.Endpoints), len(st.Claims))
	}
	if !r.logNames(gone) {
		t.Fatal("the log does not name the tenant's Endpoint before its account ends: the log scan is blind")
	}
	if err := r.comp.Snapshot(ctx, r.clk.t); err != nil {
		t.Fatal(err)
	}
	var snapRef string
	env.Scan(t, `SELECT store_ref FROM ctrlz.config_snapshot ORDER BY seq DESC LIMIT 1`, nil, &snapRef)
	snapBytes, err := os.ReadFile(filepath.Join(r.artDir, snapRef))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(snapBytes, gone.Endpoint[:]) {
		t.Fatal("the snapshot of a live tenant does not hold its Endpoint id: the file scan is blind")
	}
	if len(r.files(goneNeedles)) == 0 {
		t.Fatal("no file of the artifact store names the tenant before its account ends: the file scan is blind")
	}

	// ---- 2. ClickHouse holds rows of both tenants in all seven tables -------------------------------------------------------------
	lab.seed(gone.Tenant, gone.Endpoint, gone.Profile, gone.Profile2, 1)
	lab.seed(kept.Tenant, kept.Endpoint, kept.Profile, kept.Profile2, 2)
	goneCH, keptCH := lab.readable(gone.Tenant), lab.readable(kept.Tenant)
	for _, tb := range chTables() {
		if goneCH[tb] == 0 || keptCH[tb] == 0 {
			t.Fatalf("ClickHouse %s holds %d rows of the tenant and %d of the other before the purge: the seed does not reach every table", tb, goneCH[tb], keptCH[tb])
		}
	}
	keptPG := r.counts(all, kept.Tenant)

	// ---- 3. The user ends the account (the calls of POST /account:delete, 7.4) ----------------------------------------------------
	err = env.Tenant(t).WithTenant(ctx, gone.Tenant, store.TxOpts{}, func(tx store.Tx) error {
		began, err := tx.TenantBeginDelete(!keep)
		if err != nil {
			return err
		}
		if !began {
			return fmt.Errorf("tenant_begin_delete refused an account that nobody holds")
		}
		if _, err := tx.SessionsRevokeOthers(gone.User, uuid.Nil, time.Now()); err != nil {
			return err
		}
		if _, err := tx.APITokensRevoke(gone.User); err != nil {
			return err
		}
		if err := tx.ShareLinksRevokeAll(); err != nil {
			return err
		}
		if err := tx.DownloadLinksDeleteAll(); err != nil {
			return err
		}
		if _, err := tx.PreviewResultsDelete(); err != nil {
			return err
		}
		return store.MarkDirty(tx, store.AggregateEndpointSet, tx.TenantID())
	})
	if err != nil {
		t.Fatalf("end the account: %v", err)
	}

	// The compiler drops the records of the tenant: no node holds an Endpoint or a claim of it, the other tenant's stay.
	r.compile()
	st = r.node()
	if st.Endpoints[gone.Endpoint] != nil || st.Claims[gone.Claim] != nil || len(st.Endpoints) != 1 || len(st.Claims) != 1 || st.Endpoints[kept.Endpoint] == nil || st.Claims[kept.Claim] == nil {
		t.Fatalf("after the compile a node holds %d Endpoints and %d claims, and the deleted tenant's is among them: %v %v", len(st.Endpoints), len(st.Claims), st.Endpoints[gone.Endpoint] != nil, st.Claims[gone.Claim] != nil)
	}
	// Until the pruning of 7.4 reaches them the old records stay (an allowed trace of 7.4): the scan must still see them here.
	if !r.logNames(gone) {
		t.Fatal("the log no longer names the tenant before any pruning: the control of the log scan is wrong")
	}

	// ---- 4. The worker, in the order of 7.4 -------------------------------------------------------------------------------------
	chJan, err := wa.Connect(lab.addr, "ctrlz_janitor", lab.pw["janitor"], nil)
	if err != nil {
		t.Fatal(err)
	}
	jan, err := wa.New(wa.Config{Store: wa.NewStore(workerStore), CH: chJan, Log: quiet(), Holder: "t314", Poll: 100 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	// (a) the sequence of the deletions
	if err := jan.AccountStep(ctx); err != nil {
		t.Fatalf("account step (a): %v", err)
	}
	var seqSet bool
	env.Scan(t, `SELECT purge_seq IS NOT NULL FROM ctrlz.tenants WHERE id = $1`, []any{gone.Tenant}, &seqSet)
	if !seqSet {
		t.Fatal("the worker did not set purge_seq although no outbox row of the tenant is left")
	}
	// (b) is a wait of a day and of every active node; both are moved by the database and not waited for.
	env.Exec(t, `UPDATE ctrlz.tenants SET deleted_at = now() - interval '2 days' WHERE id = $1`, gone.Tenant)
	env.Exec(t, `UPDATE ctrlz.nodes SET applied_seq = (SELECT max(seq) FROM ctrlz.config_log) WHERE status = 'active'`)
	// (c) the purge of the analytics, (d) the end of the account.
	if err := jan.AccountStep(ctx); err != nil {
		t.Fatalf("account step (c, d): %v", err)
	}
	var left int
	env.Scan(t, `SELECT count(*) FROM ctrlz.tenants WHERE id = $1`, []any{gone.Tenant}, &left)
	if left != 0 {
		t.Fatal("the tenant row is still there after the account job ran its steps")
	}
	var accountPurges int
	env.Scan(t, `SELECT count(*) FROM ctrlz.analytics_purges WHERE tenant_id = $1 AND reason = 'account'`, []any{gone.Tenant}, &accountPurges)
	if keep && accountPurges != 0 {
		t.Fatalf("an account that kept its analytics opened %d account purges", accountPurges)
	}
	if !keep && accountPurges != 1 {
		t.Fatalf("an account that deleted its analytics opened %d account purges, want 1", accountPurges)
	}

	// ---- 5. The night: ClickHouse ------------------------------------------------------------------------------------------------
	if err := jan.Night(ctx); err != nil {
		t.Fatalf("the night: %v", err)
	}
	afterGone, afterKept := lab.readable(gone.Tenant), lab.readable(kept.Tenant)
	for _, tb := range chTables() {
		if afterKept[tb] != keptCH[tb] {
			t.Errorf("ClickHouse %s: the other tenant had %d rows and has %d after the purge", tb, keptCH[tb], afterKept[tb])
		}
		switch {
		case keep && afterGone[tb] != goneCH[tb]:
			t.Errorf("ClickHouse %s: a tenant that kept its analytics had %d rows and has %d (no early removal, 7.4)", tb, goneCH[tb], afterGone[tb])
		case !keep && afterGone[tb] != 0:
			t.Errorf("ClickHouse %s still shows %d rows of the deleted tenant", tb, afterGone[tb])
		}
	}
	if !keep {
		var masked int
		env.Scan(t, `SELECT count(*) FROM ctrlz.analytics_purges WHERE tenant_id = $1 AND reason = 'account' AND masked_at IS NOT NULL`, []any{gone.Tenant}, &masked)
		if masked != 1 {
			t.Errorf("the account purge is not marked as removed after the night (%d)", masked)
		}
	}

	// The other tenant is whole in Postgres too (the next step changes its rules, so this is compared here and not at the end).
	afterKeptPG := r.counts(all, kept.Tenant)
	for _, c := range all {
		if keptPG[c] != afterKeptPG[c] {
			t.Errorf("%s: the other tenant had %d rows and has %d after the purge", c, keptPG[c], afterKeptPG[c])
		}
	}

	// ---- 6. Two more snapshots, then the pruning job -------------------------------------------------------------------------------
	// The log, the snapshots and the blob files go by the hourly job of P4 6.5 once the second snapshot past purge_seq exists: the records
	// of the tenant stay in them until then. A change of the other tenant makes each new entry, so each snapshot is at a new sequence.
	for i := 1; i <= 2; i++ {
		rule := fmt.Sprintf("after-%d.example.test", i)
		env.Exec(t, `INSERT INTO ctrlz.rules (tenant_id, profile_id, rule_key, match_kind, action) VALUES ($1, $2, $3, 'domain', 'block')`, kept.Tenant, kept.Profile, rule)
		env.Exec(t, `INSERT INTO ctrlz.policy_outbox (tenant_id, aggregate_type, aggregate_id, batch_id) VALUES ($1, 'profile', $2, gen_random_uuid())`, kept.Tenant, kept.Profile)
		r.compile()
		if err := r.comp.Snapshot(ctx, r.clk.t); err != nil {
			t.Fatal(err)
		}
	}
	var snaps int
	env.Scan(t, `SELECT count(*) FROM ctrlz.config_snapshot`, nil, &snaps)
	if snaps != 2 {
		t.Fatalf("%d snapshots are kept, want the two newest", snaps)
	}
	env.Exec(t, `UPDATE ctrlz.nodes SET applied_seq = (SELECT max(seq) FROM ctrlz.config_log) WHERE status = 'active'`)
	runner, err := periodic.New(periodic.Config{Store: workerStore, Log: quiet(), Blobs: r.arts})
	if err != nil {
		t.Fatal(err)
	}
	if err := runner.RunJob(ctx, periodic.JobPrune); err != nil {
		t.Fatalf("pruning: %v", err)
	}
	var floor, minSeq int64
	env.Scan(t, `SELECT min(seq) FROM (SELECT seq FROM ctrlz.config_snapshot ORDER BY seq DESC LIMIT 2) s`, nil, &floor)
	env.Scan(t, `SELECT min(seq) FROM ctrlz.config_log`, nil, &minSeq)
	if minSeq < floor {
		t.Fatalf("the log still holds seq %d below the older kept snapshot %d: the pruning did nothing", minSeq, floor)
	}

	// ---- 7. Nothing is left -------------------------------------------------------------------------------------------------------
	if r.logNames(gone) {
		t.Error("a kept log entry still puts or deletes an Endpoint or a claim of the deleted tenant")
	}
	if hit := r.files(goneNeedles); len(hit) > 0 {
		t.Errorf("%d files of the artifact store (snapshots and blobs) still hold an id or a label of the deleted tenant: %v", len(hit), hit)
	}
	conn = r.super()
	for _, c := range own {
		if n := r.count(conn, c, gone.Tenant); n != 0 && allowedTraces()[c.table] == "" {
			t.Errorf("%s still holds %d rows of the deleted tenant", c, n)
		}
	}
	for _, c := range value {
		if n := r.count(conn, c, gone.Tenant); n != 0 && allowedTraces()[c.table] == "" {
			t.Errorf("%s still names the deleted tenant in %d rows", c, n)
		}
	}
	for tb, n := range r.scan(goneNeedles) {
		short := strings.TrimPrefix(tb, "ctrlz.")
		if _, ok := allowedTraces()[short]; ok && strings.HasPrefix(tb, "ctrlz.") {
			continue
		}
		t.Errorf("%s holds %d rows whose text names the deleted tenant (an id, its phone, a token, its resolver id or a prefix)", tb, n)
	}

	// The phone can register again, and the other tenant's phone is still taken.
	if reg, ok, err := admin.Admin().CreateUser(ctx, gone.Phone, secret.New("one-time-hash"), "fa"); err != nil || !ok || reg.TenantID == gone.Tenant {
		t.Errorf("the phone of the deleted account cannot register again: ok=%v err=%v", ok, err)
	}
	if _, ok, err := admin.Admin().CreateUser(ctx, kept.Phone, secret.New("one-time-hash"), "fa"); err != nil || ok {
		t.Errorf("the other tenant's phone can register a second account: ok=%v err=%v", ok, err)
	}
}
