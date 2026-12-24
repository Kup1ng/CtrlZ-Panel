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
	"google.golang.org/protobuf/proto"

	policyv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/policy/v1"
	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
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
		"account_erasures": "the record of an erasure outlives the tenant on purpose (no foreign key, 0139): a random id and times, and the way it was asked for; the purge needs it to exist, and 5.5 keeps it as the proof that the erasure happened",
		"sms_counters":     "the anti-abuse counter of the SMS caps, keyed by the phone itself (and phone|trusted): no tenant column, no link to the account, read by the issue function only, and swept two Tehran days after its day (a trigger refuses an earlier delete, 0034 and 0053). Deleting it with the account would let a delete and a new registration reset the per-phone cap (T314C-r1-1, 3)",
	}
}

// phoneKeyed are the allowed traces that may hold the phone, and the phone only: the check of an allowed trace that finds a phone, a token,
// a resolver id, a prefix or a label stays for every other table, and for these it leaves the phone out.
func phoneKeyed() map[string]bool { return map[string]bool{"sms_counters": true} }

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

// seedTraces gives each tenant one row in every global table that names it, or its phone, with no foreign key: the rows a cascade from
// tenants cannot reach. SeedScoped writes the ticket, the announcement and the login code stamped with the tenant; the invite the user
// registered through and the security notices (kind 'notice') in the outbox are written here: one to the phone of the user, and one to a
// phone the user no longer has, which only the id of the tenant's notification ties to it (T314-r2-4). Without them the value-column checks
// below would pass for want of a row, which is how the invite and outbox traces stayed unseen (T314-r1-1, -2, -5; r2-1, -2, -6).
// Beside the accepted invite each phone has the four rows that name no account: one revoked by "Make a new link", one that ran out, one
// that was never used because the admin made the account directly, and one that still opens and was made after the account (made while
// the number was free, before the account took it by a change of phone). The scan below finds the phone in any of them that stays
// (ADMIN-API-2); the rows of the other tenant must all stay.
func (r *rig) seedTraces() {
	r.t.Helper()
	conn := r.super()
	for _, ids := range []catalogtest.SeedIDs{r.gone, r.kept} {
		if err := catalogtest.SeedScoped(r.ctx, conn, ids); err != nil {
			r.t.Fatal(err)
		}
		if _, err := conn.Exec(r.ctx, `INSERT INTO ctrlz.invites (token_hash, phone_e164, expires_at, accepted_tenant_id, used_at)
			VALUES (sha256(convert_to('t314-invite-' || $3::text, 'UTF8')), $1, now() + interval '30 days', $2, now())`, ids.Phone, ids.Tenant, fmt.Sprint(ids.Index)); err != nil {
			r.t.Fatal(err)
		}
		if _, err := conn.Exec(r.ctx, `INSERT INTO ctrlz.invites (token_hash, phone_e164, created_at, expires_at, revoked_at)
			SELECT sha256(convert_to('perase-' || v.label || '-' || $3::text, 'UTF8')), $1, t.created_at + v.made, now() + v.ends, v.revoked
			FROM ctrlz.tenants t, (VALUES ('renewed', interval '-1 hour', interval '30 days', now()), ('expired', interval '-1 hour', interval '-1 minute', NULL),
				('unused', interval '-1 hour', interval '30 days', NULL), ('later', interval '1 second', interval '30 days', NULL)) AS v(label, made, ends, revoked)
			WHERE t.id = $2`, ids.Phone, ids.Tenant, fmt.Sprint(ids.Index)); err != nil {
			r.t.Fatal(err)
		}
		if _, err := conn.Exec(r.ctx, `INSERT INTO ctrlz.sms_outbox (kind, phone_e164, template_key, locale) VALUES ('notice', $1, 'notice_passkey', 'fa')`, ids.Phone); err != nil {
			r.t.Fatal(err)
		}
		// What a login code asked for the phone leaves behind: its two per-phone counters of today (auth_otp_issue). Without a row the walk
		// would pass sms_counters for want of one, which is how this trace stayed unseen (T314C-r1-1).
		if _, err := conn.Exec(r.ctx, `INSERT INTO ctrlz.sms_counters (day, scope, key, count)
			SELECT (now() AT TIME ZONE 'Asia/Tehran')::date, 'phone', k, 1 FROM unnest(ARRAY[$1::text, $1::text || '|trusted']) AS k`, ids.Phone); err != nil {
			r.t.Fatal(err)
		}
		// The id of a notice is the id of the notification that raised it (tenant_notice_sms); this phone belongs to no user of the tenant.
		tag, err := conn.Exec(r.ctx, `INSERT INTO ctrlz.sms_outbox (id, kind, phone_e164, template_key, locale)
			SELECT n.id, 'notice', $2, 'notice_recovery', 'fa' FROM ctrlz.notifications n WHERE n.tenant_id = $1 ORDER BY n.id LIMIT 1`,
			ids.Tenant, fmt.Sprintf("+98914000000%d", ids.Index))
		if err != nil || tag.RowsAffected() != 1 {
			r.t.Fatalf("the notice of a notification of tenant %d was not seeded: %v (%d rows)", ids.Index, err, tag.RowsAffected())
		}
	}
}

// blobHashes are the profile blob hashes of every Endpoint record the log holds for the Endpoint, whatever its version.
func (r *rig) blobHashes(ids catalogtest.SeedIDs) [][]byte {
	r.t.Helper()
	var out [][]byte
	add := func(h []byte) {
		if len(h) == 32 && !slices.ContainsFunc(out, func(o []byte) bool { return bytes.Equal(o, h) }) {
			out = append(out, slices.Clone(h))
		}
	}
	for _, row := range r.logRows() {
		e, err := wire.DecodeEntry(row.Payload)
		if err != nil {
			r.t.Fatalf("entry %d does not decode: %v", row.Seq, err)
		}
		for _, ep := range e.PutEndpoints {
			if bytes.Equal(ep.EndpointId, ids.Endpoint[:]) && ep.Base != nil {
				add(ep.Base.Profile1Hash)
				add(ep.Base.Profile2Hash)
			}
		}
	}
	return out
}

// keptSnapshots reads every snapshot the database still lists and holds it to what the other tenant needs: its Endpoint and claim and
// nothing of the deleted tenant, and a file for every blob the snapshot names. It is the check that the pruning and the collection of
// blobs removed what belonged to the deleted tenant and not what the other still uses (the two tenants are seeded with equal profiles,
// so blobs are shared by hash).
func (r *rig) keptSnapshots() {
	r.t.Helper()
	var refs []string
	for _, ln := range r.strings(r.super(), `SELECT store_ref FROM ctrlz.config_snapshot ORDER BY seq`) {
		refs = append(refs, ln[0])
	}
	if len(refs) != 2 {
		r.t.Fatalf("%d snapshots are listed, want 2", len(refs))
	}
	for _, ref := range refs {
		b, err := os.ReadFile(filepath.Join(r.artDir, ref))
		if err != nil {
			r.t.Fatalf("a listed snapshot has no file: %v", err)
		}
		var snap signv1.Snapshot
		if err := proto.Unmarshal(b, &snap); err != nil {
			r.t.Fatalf("snapshot %s does not decode: %v", ref, err)
		}
		if len(snap.Endpoints) != 1 || !bytes.Equal(snap.Endpoints[0].EndpointId, r.kept.Endpoint[:]) || len(snap.Claims) != 1 || !bytes.Equal(snap.Claims[0].ClaimId, r.kept.Claim[:]) {
			r.t.Errorf("snapshot at seq %d holds %d Endpoints and %d claims, want only the other tenant's", snap.Seq, len(snap.Endpoints), len(snap.Claims))
		}
		need := map[string][]byte{}
		for _, ref := range snap.Blobs {
			need[string(ref.Hash)] = ref.Hash
		}
		for _, ep := range snap.Endpoints {
			if ep.Base != nil {
				for _, h := range [][]byte{ep.Base.Profile1Hash, ep.Base.Profile2Hash} {
					if len(h) == 32 {
						need[string(h)] = h
					}
				}
			}
		}
		if len(need) == 0 {
			r.t.Errorf("snapshot at seq %d names no blob: the check of the other tenant's blobs is blind", snap.Seq)
		}
		for _, h := range need {
			if _, err := r.arts.Get(h); err != nil {
				r.t.Errorf("snapshot at seq %d names blob %x and the artifact store has no file for it: %v", snap.Seq, h[:4], err)
			}
		}
	}
	// The log that is left must still bring a node, started from the older snapshot, to the other tenant's records: every blob its
	// entries bind has to be fetchable.
	for _, row := range r.logRows() {
		e, err := wire.DecodeEntry(row.Payload)
		if err != nil {
			r.t.Fatalf("entry %d does not decode: %v", row.Seq, err)
		}
		for _, ep := range e.PutEndpoints {
			if ep.Base == nil {
				continue
			}
			for _, h := range [][]byte{ep.Base.Profile1Hash, ep.Base.Profile2Hash} {
				if len(h) == 32 {
					if _, err := r.arts.Get(h); err != nil {
						r.t.Errorf("a kept log entry (seq %d) binds blob %x and the artifact store has no file for it: %v", row.Seq, h[:4], err)
					}
				}
			}
		}
	}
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
	// personal is the part of text that is not a random id: the phone, the tokens, the resolver id, the prefix and the one-way labels. An
	// allowed trace (allowedTraces) may hold the tenant's random ids and nothing of this.
	personal []string
	// phones is the part of personal that is the phone alone (and its hex), for the allowed traces that are keyed by a phone (phoneKeyed).
	phones []string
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
	n.personal = append(n.personal, hex.EncodeToString(acct), hex.EncodeToString(rid[:]))
	for _, w := range []string{
		ids.Phone, fmt.Sprintf("+98913000000%d", ids.Index), ids.ResolveID, fmt.Sprintf("10.%d.0.1", ids.Index),
		ids.Session, ids.APIToken, ids.Refresh, ids.Passkey, ids.Share, ids.Download,
	} {
		n.text = append(n.text, w, hex.EncodeToString([]byte(w)))
		n.personal = append(n.personal, w, hex.EncodeToString([]byte(w)))
		if w == ids.Phone {
			n.phones = append(n.phones, w, hex.EncodeToString([]byte(w)))
		}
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
	r.seedTraces()
	// A rule only the deleted tenant has, so one of its profile blobs belongs to it alone (the seeded rules are equal, and blobs are shared by
	// hash): the file of that blob has to go with the pruning, and nothing else names it (T314-r1-8).
	env.Exec(t, `INSERT INTO ctrlz.rules (tenant_id, profile_id, rule_key, match_kind, action) VALUES ($1, $2, 'gone-only.example.test', 'domain', 'block')`, gone.Tenant, gone.Profile)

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
	// The value columns have no foreign key, so the walk would pass over a table that holds no row of the tenant: each needs one, as the
	// tenant columns above do.
	for _, ids := range []catalogtest.SeedIDs{gone, kept} {
		for _, c := range value {
			if n := r.count(conn, c, ids.Tenant); n == 0 {
				t.Errorf("the seed gave no row to %s for tenant %d: the check that it is empty after the purge would pass for want of a row", c, ids.Index)
			}
		}
	}
	goneNeedles := needlesOf(gone)
	before := r.scan(goneNeedles)
	for _, tb := range []string{"ctrlz.users", "ctrlz.sessions", "ctrlz.endpoints", "ctrlz.ip_claims", "ctrlz.profiles", "ctrlz.tenants", "ctrlz.invites", "ctrlz.sms_outbox", "ctrlz.otp_challenges", "ctrlz.auth_tickets", "ctrlz.announcements", "ctrlz.sms_counters"} {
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
	goneOnly := r.onlyIn(r.blobHashes(gone), r.blobHashes(kept))
	if len(goneOnly) == 0 {
		t.Fatal("the deleted tenant has no profile blob of its own although it has a rule the other tenant lacks: the blob check is blind")
	}
	for _, h := range goneOnly {
		if _, err := r.arts.Get(h); err != nil {
			t.Fatalf("a blob of the tenant's own is not in the artifact store before its account ends: %v", err)
		}
		goneNeedles.raw = append(goneNeedles.raw, h)
		goneNeedles.text = append(goneNeedles.text, hex.EncodeToString(h))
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
	// (b) is a wait of the seven days of grace and of every active node; both are moved by the database and not waited for.
	env.Exec(t, `UPDATE ctrlz.tenants SET deleted_at = now() - interval '8 days' WHERE id = $1`, gone.Tenant)
	env.Exec(t, `UPDATE ctrlz.nodes SET applied_seq = (SELECT max(seq) FROM ctrlz.config_log) WHERE status = 'active'`)
	// The gap of T314C-r1-2, made real: pgStore.TenantPurge runs the trace purge, then the purge of the tenant, and a login code or a ticket
	// that a request writes for the account in between is stamped with its id and no foreign key removes it. The seeds above all exist
	// before the first run, which deletes them, so they cannot show whether the run after the purge is wired in. A trigger writes the two
	// rows at the moment the tenant row is deleted, which is after the first run and in the purge's own transaction: only the third
	// transaction of TenantPurge can remove them, and the walk and the scans below fail if it does not. The sequence counts that the
	// trigger fired, so a trigger that never ran cannot make the test pass.
	env.Exec(t, `CREATE SEQUENCE public.t314_gap_fired`)
	env.Exec(t, fmt.Sprintf(`CREATE FUNCTION public.t314_gap_write() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
		BEGIN
		  INSERT INTO ctrlz.otp_challenges (phone_e164, purpose, code_hash, expires_at, ip, tenant_id)
		    VALUES ('%[1]s', 'login', sha256('t314-gap-code'::bytea), now() + interval '5 minutes', '203.0.113.9', '%[2]s');
		  INSERT INTO ctrlz.auth_tickets (token_hash, kind, subject_tenant, expires_at)
		    VALUES (sha256('t314-gap-ticket'::bytea), 'mfa', '%[2]s', now() + interval '5 minutes');
		  PERFORM nextval('public.t314_gap_fired');
		  RETURN OLD;
		END $$`, gone.Phone, gone.Tenant))
	env.Exec(t, fmt.Sprintf(`CREATE TRIGGER t314_gap BEFORE DELETE ON ctrlz.tenants FOR EACH ROW WHEN (OLD.id = '%s') EXECUTE FUNCTION public.t314_gap_write()`, gone.Tenant))
	// (c) the purge of the analytics, (d) the end of the account.
	if err := jan.AccountStep(ctx); err != nil {
		t.Fatalf("account step (c, d): %v", err)
	}
	var left int
	env.Scan(t, `SELECT count(*) FROM ctrlz.tenants WHERE id = $1`, []any{gone.Tenant}, &left)
	if left != 0 {
		t.Fatal("the tenant row is still there after the account job ran its steps")
	}
	var gapFired bool
	env.Scan(t, `SELECT is_called FROM public.t314_gap_fired`, nil, &gapFired)
	if !gapFired {
		t.Fatal("the trigger that writes into the gap never ran: the check that the run after the purge removes those rows would pass for want of a row")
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
	r.keptSnapshots()
	for _, h := range goneOnly {
		if _, err := r.arts.Get(h); err == nil {
			t.Errorf("the blob %x of the deleted tenant's own rules is still in the artifact store after the pruning", h[:4])
		}
	}
	// An allowed trace may hold the tenant's random ids and nothing personal: the same scan with only the phone, the tokens, the resolver
	// id, the prefix and the labels has to find nothing in it (T314-r1-9).
	personal := r.scan(needles{text: goneNeedles.personal})
	// A trace keyed by a phone (phoneKeyed) is held to the same list without the phone.
	var notPhone []string
	for _, w := range goneNeedles.personal {
		if !slices.Contains(goneNeedles.phones, w) {
			notPhone = append(notPhone, w)
		}
	}
	personalNoPhone := r.scan(needles{text: notPhone})
	for tb, n := range r.scan(goneNeedles) {
		short := strings.TrimPrefix(tb, "ctrlz.")
		if _, ok := allowedTraces()[short]; ok && strings.HasPrefix(tb, "ctrlz.") {
			found := personal[tb]
			if phoneKeyed()[short] {
				found = personalNoPhone[tb]
			}
			if found > 0 {
				t.Errorf("%s, an allowed trace of ids only, holds %d rows that name the deleted tenant by a phone, a token, a resolver id, a prefix or a label", tb, found)
			}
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

	// The other tenant's notices and its tickets stay (the value columns are compared with the counts of before the purge above, and the
	// outbox, which no column of the walk names, here). Both notices of the deleted tenant go: the one to its phone and the one to a phone it
	// no longer has, which only the id of its notification ties to it.
	var keptOutbox, goneOutbox, goneOldPhone int
	env.Scan(t, `SELECT count(*) FROM ctrlz.sms_outbox WHERE kind = 'notice' AND (phone_e164 = $1 OR phone_e164 = $2)`, []any{kept.Phone, fmt.Sprintf("+98914000000%d", kept.Index)}, &keptOutbox)
	env.Scan(t, `SELECT count(*) FROM ctrlz.sms_outbox WHERE kind = 'notice' AND phone_e164 = $1`, []any{gone.Phone}, &goneOutbox)
	env.Scan(t, `SELECT count(*) FROM ctrlz.sms_outbox WHERE phone_e164 = $1`, []any{fmt.Sprintf("+98914000000%d", gone.Index)}, &goneOldPhone)
	// The per-phone SMS counters stay for the account that went and for the one that did not (allowedTraces): a delete and a new
	// registration must not reset the cap of a phone.
	var goneCounters, keptCounters int
	env.Scan(t, `SELECT count(*) FROM ctrlz.sms_counters WHERE scope = 'phone' AND (key = $1 OR key = $1 || '|trusted')`, []any{gone.Phone}, &goneCounters)
	env.Scan(t, `SELECT count(*) FROM ctrlz.sms_counters WHERE scope = 'phone' AND (key = $1 OR key = $1 || '|trusted')`, []any{kept.Phone}, &keptCounters)
	if goneCounters != 2 || keptCounters != 2 {
		t.Errorf("per-phone SMS counters: the deleted tenant's phone has %d and the other's %d (want 2 and 2): the purge reached a table the allowance leaves alone", goneCounters, keptCounters)
	}
	var goneInvites, keptInvites int
	env.Scan(t, `SELECT count(*) FROM ctrlz.invites WHERE phone_e164 = $1`, []any{gone.Phone}, &goneInvites)
	env.Scan(t, `SELECT count(*) FROM ctrlz.invites WHERE phone_e164 = $1`, []any{kept.Phone}, &keptInvites)
	if goneInvites != 0 || keptInvites != 5 {
		t.Errorf("invites: the deleted tenant's phone is in %d (want 0) and the other tenant's in %d (want 5)", goneInvites, keptInvites)
	}
	if keptOutbox != 2 || goneOutbox != 0 || goneOldPhone != 0 {
		t.Errorf("notices in the outbox: the other tenant has %d (want 2), the deleted tenant's phone has %d and its old phone %d (want 0 and 0)", keptOutbox, goneOutbox, goneOldPhone)
	}

	// ---- 8. The one trace that stays has a bound: 30 days after it is done (7.3, 7.4) ------------------------------------------------
	// An account that kept its analytics opened no purge (checked above), so there is no row whose bound could be read.
	if keep {
		return
	}
	var purges int
	env.Scan(t, `SELECT count(*) FROM ctrlz.analytics_purges WHERE tenant_id = $1`, []any{gone.Tenant}, &purges)
	if purges == 0 {
		t.Fatal("no analytics_purges row names the deleted tenant: the check of its 30 day bound is blind")
	}
	env.Exec(t, `UPDATE ctrlz.analytics_purges SET masked_at = COALESCE(masked_at, now() - interval '40 days'), done_at = now() - interval '20 days' WHERE tenant_id = $1`, gone.Tenant)
	if err := jan.Night(ctx); err != nil {
		t.Fatalf("the night after 20 days: %v", err)
	}
	env.Scan(t, `SELECT count(*) FROM ctrlz.analytics_purges WHERE tenant_id = $1`, []any{gone.Tenant}, &purges)
	if purges == 0 {
		t.Error("the purge records of the deleted tenant went 20 days after they were done, before the 30 days of 7.4")
	}
	env.Exec(t, `UPDATE ctrlz.analytics_purges SET done_at = now() - interval '31 days' WHERE tenant_id = $1`, gone.Tenant)
	if err := jan.Night(ctx); err != nil {
		t.Fatalf("the night after 31 days: %v", err)
	}
	env.Scan(t, `SELECT count(*) FROM ctrlz.analytics_purges WHERE tenant_id = $1`, []any{gone.Tenant}, &purges)
	if purges != 0 {
		t.Errorf("%d purge records of the deleted tenant are left 31 days after they were done", purges)
	}
}

// onlyIn lists the hashes of a that are not in b.
func (r *rig) onlyIn(a, b [][]byte) [][]byte {
	var out [][]byte
	for _, h := range a {
		if !slices.ContainsFunc(b, func(o []byte) bool { return bytes.Equal(o, h) }) {
			out = append(out, h)
		}
	}
	return out
}
