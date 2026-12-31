// Package dbtest runs the compiler over a real, migrated database as the role it logs in as. It is a package of its own
// because its TestMain starts a container, which the unit tests of internal/compiler must not need.
package dbtest

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
	_ "time/tzdata" // the zone of a seeded Endpoint, in a runner with no zoneinfo

	"github.com/google/uuid"
	"google.golang.org/protobuf/proto"

	policyv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/policy/v1"
	"github.com/Kup1ng/CtrlZ-Shared/quarantine"
	"github.com/Kup1ng/CtrlZ-Shared/sysnames"
	"github.com/Kup1ng/CtrlZ-Shared/wire"

	"github.com/Kup1ng/CtrlZ-Panel/internal/catalogfx"
	"github.com/Kup1ng/CtrlZ-Panel/internal/compiler"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store/catalogtest"
	"github.com/Kup1ng/CtrlZ-Panel/internal/testpg"
)

var cluster *testpg.Cluster

func TestMain(m *testing.M) {
	os.Exit(testpg.RunMain(m, func(c *testpg.Cluster) { cluster = c }))
}

type fetcher struct{ a compiler.Artifacts }

func (f fetcher) Fetch(hash [32]byte, _ policyv1.BlobKind, _ uint64) ([]byte, bool) {
	b, err := f.a.Get(hash[:])
	return b, err == nil
}

type clock struct{ t time.Time }

func (c *clock) now() time.Time { return c.t }

type world struct {
	ctx  context.Context
	db   *testpg.DB
	A, B catalogtest.SeedIDs
	st   *store.Store
	arts *compiler.DirArtifacts
	clk  *clock
}

func newWorld(t *testing.T) *world {
	t.Helper()
	c := testpg.Need(t, cluster)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	t.Cleanup(cancel)
	db := c.NewDB(ctx, t)
	super, err := db.Super(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = super.Close(context.Background()) }()
	w := &world{ctx: ctx, db: db, A: catalogtest.NewSeedIDs(1), B: catalogtest.NewSeedIDs(2), clk: &clock{t: time.Unix(1_800_000_000, 0)}}
	if err := catalogtest.SeedGlobal(ctx, super); err != nil {
		t.Fatal(err)
	}
	for _, ids := range []catalogtest.SeedIDs{w.A, w.B} {
		if err := catalogtest.SeedTenant(ctx, super, ids); err != nil {
			t.Fatal(err)
		}
	}
	w.st = db.Store(ctx, t, store.RoleCompiler)
	if w.arts, err = compiler.NewDirArtifacts(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	return w
}

func (w *world) compiler(t *testing.T, holder string) *compiler.Compiler {
	t.Helper()
	c, err := compiler.New(compiler.Config{Backend: compiler.NewDB(w.st), Artifacts: w.arts, Clock: w.clk.now, Holder: holder})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func (w *world) count(t *testing.T, sql string, args ...any) int {
	t.Helper()
	var n int
	if err := w.db.Scan(w.ctx, sql, args, &n); err != nil {
		t.Fatalf("%s: %v", sql, err)
	}
	return n
}

// seededNodes are the two active nodes catalogtest.SeedGlobal inserts, in slots 1 and 2. A fleet has four slots (nodes_slot_range), so a test that
// needs more than two nodes adds them with addNode in slot 3 or 4 and never computes a slot from the rows that exist.
var seededNodes = []string{"00000000-0000-7000-8000-0000000000c1", "00000000-0000-7000-8000-0000000000c2"}

// addNode inserts an active node in a free slot and returns its id.
func addNode(t *testing.T, w *world, slot int) string {
	t.Helper()
	var id string
	if err := w.db.Scan(w.ctx, `INSERT INTO ctrlz.nodes (slot, name, status, dns_advertised_ip, dns_bind_ip) VALUES ($1::smallint, $2::text, 'pending', $3::inet, $3::inet) RETURNING id::text`,
		[]any{slot, fmt.Sprintf("q%d", slot), fmt.Sprintf("192.0.2.%d", slot)}, &id); err != nil {
		t.Fatal(err)
	}
	if err := w.db.Exec(w.ctx, `UPDATE ctrlz.nodes SET status = 'active' WHERE id = $1::uuid`, id); err != nil {
		t.Fatal(err)
	}
	return id
}

// run ticks across the merge window.
func (w *world) run(t *testing.T, c *compiler.Compiler) {
	t.Helper()
	for i := 0; i < 30; i++ {
		w.clk.t = w.clk.t.Add(500 * time.Millisecond)
		if err := c.Tick(w.ctx); err != nil {
			t.Fatalf("tick: %v", err)
		}
	}
}

// node applies the whole log the way a node does and fails on anything it would set aside.
func (w *world) node(t *testing.T) *quarantine.State {
	t.Helper()
	st := quarantine.NewState()
	var seq uint64
	for {
		var rows []store.LogRow
		if err := w.st.WithGlobal(w.ctx, store.TxOpts{ReadOnly: true}, func(g store.GlobalTx) (err error) {
			rows, err = g.CompilerLogAfter(seq, 100)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		for _, r := range rows {
			rep := quarantine.Apply(st, r.Payload, fetcher{w.arts})
			if rep.Entry != nil || !rep.Advanced || len(rep.Quarantined) != 0 || len(rep.Failed) != 0 || len(rep.Missing) != 0 {
				t.Fatalf("the node refused entry %d: %+v", r.Seq, rep)
			}
			seq = r.Seq
		}
		if len(rows) < 100 {
			return st
		}
	}
}

func TestTheCompilerWritesWhatTheRealTablesHold(t *testing.T) {
	w := newWorld(t)
	c := w.compiler(t, "w1")
	w.run(t, c)

	if n := w.count(t, `SELECT count(*) FROM ctrlz.config_log`); n == 0 {
		t.Fatal("nothing was written")
	}
	if n := w.count(t, `SELECT count(*) FROM ctrlz.policy_outbox`); n != 0 {
		t.Fatalf("%d outbox rows are left", n)
	}
	st := w.node(t)
	if len(st.Endpoints) != 2 {
		t.Fatalf("the node holds %d endpoints, want the 2 seeded", len(st.Endpoints))
	}
	if len(st.Claims) != 0 {
		t.Fatalf("the seeded Endpoints have no legacy_dns, yet the node holds %d claims", len(st.Claims))
	}
	for id, ep := range st.Endpoints {
		if len(ep.Authorized) != 1 || ep.Schedule == nil || len(ep.Clients) != 1 || ep.Base.Profile2Hash == nil {
			t.Fatalf("endpoint %x: authorized %d, schedule %v, clients %d", id, len(ep.Authorized), ep.Schedule != nil, len(ep.Clients))
		}
	}
	if n := w.count(t, `SELECT count(*) FROM ctrlz.policy_artifacts WHERE gc_after_seq IS NULL`); n < 2 {
		t.Fatalf("%d bound artifacts", n)
	}
	before := w.count(t, `SELECT count(*) FROM ctrlz.config_log`)

	// A second process sees the same log and adds nothing, and a change of tenant A reaches the log without touching B.
	if err := w.db.Exec(w.ctx, `DELETE FROM ctrlz.leases WHERE name = 'compiler'`); err != nil {
		t.Fatal(err)
	}
	c2 := w.compiler(t, "w2")
	w.run(t, c2)
	if n := w.count(t, `SELECT count(*) FROM ctrlz.config_log`); n != before {
		t.Fatalf("a restart wrote %d entries", n-before)
	}
	if err := w.db.Exec(w.ctx, `INSERT INTO ctrlz.rules (tenant_id, profile_id, rule_key, match_kind, action) VALUES ($1, $2, 'new.example.test', 'domain', 'block')`, w.A.Tenant, w.A.Profile); err != nil {
		t.Fatal(err)
	}
	// One statement each: a prepared statement holds one command.
	if err := w.db.Exec(w.ctx, `INSERT INTO ctrlz.policy_outbox (tenant_id, aggregate_type, aggregate_id, batch_id) VALUES ($1, 'profile', $2, gen_random_uuid())`, w.A.Tenant, w.A.Profile); err != nil {
		t.Fatal(err)
	}
	w.run(t, c2)
	if n := w.count(t, `SELECT count(*) FROM ctrlz.config_log`); n != before+1 {
		t.Fatalf("a change of one profile wrote %d entries, want 1", n-before)
	}
	if n := w.count(t, `SELECT count(*) FROM ctrlz.policy_outbox`); n != 0 {
		t.Fatal("the mark was not deleted")
	}
	st2 := w.node(t)
	if string(st2.Endpoints[w.B.Endpoint].Base.Profile1Hash) != string(st.Endpoints[w.B.Endpoint].Base.Profile1Hash) {
		t.Fatal("tenant B's Endpoint changed with a change of tenant A")
	}
	if string(st2.Endpoints[w.A.Endpoint].Base.Profile1Hash) == string(st.Endpoints[w.A.Endpoint].Base.Profile1Hash) {
		t.Fatal("tenant A's Endpoint did not move to the new blob")
	}

	// The old blob of A is unbound now (only A's seeded profile used it), named once and marked for its collection.
	if n := w.count(t, `SELECT count(*) FROM ctrlz.policy_artifacts WHERE gc_after_seq IS NOT NULL`); n != 1 {
		t.Fatalf("%d artifacts marked for collection, want 1", n)
	}
}

func TestAnEntryThatMeetsAMovedHeadIsRefused(t *testing.T) {
	w := newWorld(t)
	db := compiler.NewDB(w.st)
	if ok, err := db.Lease(w.ctx, "a", 30); err != nil || !ok {
		t.Fatalf("lease: %v %v", ok, err)
	}
	first := &compiler.Commit{Seq: 1, Class: "policy", PrevHash: make([]byte, 32), EntryHash: make([]byte, 32), Payload: []byte{1}, Holder: "a"}
	if err := db.Commit(w.ctx, first); err != nil {
		t.Fatal(err)
	}
	// A second writer that thinks the log is empty is refused, and so is a gap.
	if err := db.Commit(w.ctx, first); !errors.Is(err, compiler.ErrHeadMoved) {
		t.Fatalf("a repeat of seq 1: %v", err)
	}
	gap := &compiler.Commit{Seq: 3, Class: "policy", PrevHash: make([]byte, 32), EntryHash: make([]byte, 32), Payload: []byte{1}, Holder: "a"}
	if err := db.Commit(w.ctx, gap); !errors.Is(err, compiler.ErrHeadMoved) {
		t.Fatalf("a gap: %v", err)
	}
	if n := w.count(t, `SELECT count(*) FROM ctrlz.config_log`); n != 1 {
		t.Fatalf("%d rows in the log", n)
	}
}

// A pass longer than the lease can leave a second worker holding it: every write is fenced by the lease and the head
// (W4-r1-8, W4-r1-14), the marks and the snapshot row included, and the files of an entry are written only after the fence.
func TestAWriteWithoutTheLeaseOrTheHeadIsRefused(t *testing.T) {
	w := newWorld(t)
	db := compiler.NewDB(w.st)
	if ok, err := db.Lease(w.ctx, "a", 30); err != nil || !ok {
		t.Fatalf("lease: %v %v", ok, err)
	}
	wrote := false
	c := &compiler.Commit{Seq: 1, Class: "policy", PrevHash: make([]byte, 32), EntryHash: make([]byte, 32), Payload: []byte{1}, Holder: "b",
		Files: func() error { wrote = true; return nil }}
	if err := db.Commit(w.ctx, c); !errors.Is(err, compiler.ErrLeaseLost) || wrote {
		t.Fatalf("a commit of a holder that has no lease: %v (files written %v)", err, wrote)
	}
	if err := db.DeleteMarks(w.ctx, []uuid.UUID{uuid.New()}, compiler.Fence{Holder: "b", Head: make([]byte, 32)}); !errors.Is(err, compiler.ErrLeaseLost) {
		t.Fatalf("marks of a holder that has no lease: %v", err)
	}
	if err := db.DeleteMarks(w.ctx, nil, compiler.Fence{Holder: "a", Seq: 5, Head: make([]byte, 32)}); !errors.Is(err, compiler.ErrHeadMoved) {
		t.Fatalf("marks of a view that is behind: %v", err)
	}
	if err := db.PutSnapshot(w.ctx, store.SnapshotRow{Seq: 9, EntryHash: make([]byte, 32), StoreRef: "x"}, nil, "a"); !errors.Is(err, compiler.ErrHeadMoved) {
		t.Fatalf("a snapshot of a view that is not the head: %v", err)
	}
	c.Holder = "a"
	if err := db.Commit(w.ctx, c); err != nil || !wrote {
		t.Fatalf("the holder's commit: %v (files written %v)", err, wrote)
	}
}

func TestTheLeaseIsHeldByOneCompilerAtATime(t *testing.T) {
	w := newWorld(t)
	db := compiler.NewDB(w.st)
	if ok, err := db.Lease(w.ctx, "a", 30); err != nil || !ok {
		t.Fatalf("first: %v %v", ok, err)
	}
	if ok, err := db.Lease(w.ctx, "b", 30); err != nil || ok {
		t.Fatalf("second: %v %v", ok, err)
	}
	if ok, err := db.Lease(w.ctx, "a", 30); err != nil || !ok {
		t.Fatalf("the holder renews: %v %v", ok, err)
	}
}

func TestACatalogAndAFreeDNSValueAreCarried(t *testing.T) {
	w := newWorld(t)
	// The compiler reads no file (p6-catalog 11.1): the reference carries the size the row holds, and the file is the worker's and the hub's.
	sum := sha256.Sum256([]byte("a filter table"))
	if err := w.db.Exec(w.ctx, `INSERT INTO ctrlz.catalog_versions (version, key, state) VALUES (5, decode(repeat('ab', 16), 'hex'), 'current');
INSERT INTO ctrlz.catalog_filter_table (filter_id, mode, version, hash, size, entries) VALUES ('ads-trackers', 'strict', 5, decode('`+hex.EncodeToString(sum[:])+`', 'hex'), 1, 0)`); err != nil {
		t.Fatal(err)
	}
	c := w.compiler(t, "w1")
	w.run(t, c)
	v := c.View()
	if v.Catalog == nil || v.Catalog.CatalogVersion != 5 || len(v.Catalog.Tables) != 1 {
		t.Fatalf("catalog in the log: %+v", v.Catalog)
	}
	if v.Free == nil || v.Free.Version == 0 {
		t.Fatalf("free DNS in the log: %+v", v.Free)
	}
	if n := w.count(t, `SELECT count(*) FROM ctrlz.config_log WHERE class = 'catalog'`); n != 1 {
		t.Fatalf("%d catalog entries", n)
	}
}

func TestLoadFixtureMakesACatalogTheCompilerCarries(t *testing.T) {
	w := newWorld(t)
	worker := w.db.Store(w.ctx, t, store.RoleWorker)
	data, err := os.ReadFile("../../../shared/vectors/fixtures/base.json")
	if err != nil {
		t.Fatal(err)
	}
	res, err := catalogfx.Load(w.ctx, worker, w.arts, data)
	if err != nil {
		t.Fatal(err)
	}
	// Of the fixture's four filter tables the seed has two: (filter 1, mode 1) and (filter 1, mode 2). The fixture also has services and
	// categories (two files) and one Safe Search and one YouTube rewrite, and no never-proxied list, so no kind 4 table.
	if res.Version < 1 || res.Tables != 2 || res.Skipped != 2 || res.Files != 2 || res.Rewrites != 2 {
		t.Fatalf("result %+v", res)
	}
	again, err := catalogfx.Load(w.ctx, worker, w.arts, data)
	if err != nil || again.Version <= res.Version {
		t.Fatalf("second load: %+v %v", again, err)
	}
	if n := w.count(t, `SELECT count(*) FROM ctrlz.catalog_versions WHERE state = 'current'`); n != 1 {
		t.Fatalf("%d current versions after a second load", n)
	}
	if n := w.count(t, `SELECT count(*) FROM ctrlz.catalog_versions WHERE state = 'previous' AND version = $1`, res.Version); n != 1 {
		t.Fatal("the first load is not the previous version after the second")
	}
	c := w.compiler(t, "w1")
	w.run(t, c)
	cat := c.View().Catalog
	if cat == nil || int64(cat.CatalogVersion) != again.Version || len(cat.Tables) != 4 || len(cat.Rewrites) != 2 || cat.SysnamesVersion != sysnames.Version {
		t.Fatalf("the catalog in the log: %+v", cat)
	}
	// Kind 1 by wire id, then the files in kind order, each with the size of its file.
	kinds := []policyv1.TableKind{policyv1.TableKind_TABLE_KIND_FILTER, policyv1.TableKind_TABLE_KIND_FILTER, policyv1.TableKind_TABLE_KIND_SERVICE, policyv1.TableKind_TABLE_KIND_CATEGORY}
	for i, tb := range cat.Tables {
		if tb.Kind != kinds[i] || tb.Size == 0 {
			t.Fatalf("table %d: %+v", i, tb)
		}
		if got, err := w.arts.Get(tb.Hash); err != nil || uint64(len(got)) != tb.Size {
			t.Fatalf("table %d: the file is not the size the reference says (%v)", i, err)
		}
	}
	if err := wire.ValidateCatalog(cat); err != nil {
		t.Fatalf("the validator refuses what the compiler carried: %v", err)
	}
	w.node(t)
}

// The load of a fixture and the compiler's swap take the same release lock, so a fixture loaded while two nodes are failing the current
// version leaves one current. This is the two-node case end to end: the reports are rows of node_quarantine, as the hub writes them.
func TestTwoNodesFailingTheCurrentCatalogSwapItBack(t *testing.T) {
	w := newWorld(t)
	worker := w.db.Store(w.ctx, t, store.RoleWorker)
	data, err := os.ReadFile("../../../shared/vectors/fixtures/base.json")
	if err != nil {
		t.Fatal(err)
	}
	v1, err := catalogfx.Load(w.ctx, worker, w.arts, data)
	if err != nil {
		t.Fatal(err)
	}
	v2, err := catalogfx.Load(w.ctx, worker, w.arts, data)
	if err != nil {
		t.Fatal(err)
	}
	c := w.compiler(t, "w1")
	w.run(t, c)
	if got := c.View().Catalog.CatalogVersion; int64(got) != v2.Version {
		t.Fatalf("version %d in force, want %d", got, v2.Version)
	}
	state := func(v int64) string {
		var st string
		if err := w.db.Scan(w.ctx, `SELECT state FROM ctrlz.catalog_versions WHERE version = $1`, []any{v}, &st); err != nil {
			t.Fatal(err)
		}
		return st
	}
	// The table a node reports is the hash of a file of the version; the hub stores it as hex.
	hashOf := func(v int64) string {
		var h string
		if err := w.db.Scan(w.ctx, `SELECT encode(hash, 'hex') FROM ctrlz.catalog_filter_table WHERE version = $1 ORDER BY filter_id, mode LIMIT 1`, []any{v}, &h); err != nil {
			t.Fatal(err)
		}
		return h
	}
	bad := hashOf(v2.Version)
	// The seed already holds two active nodes (slots 1 and 2) and a fleet has four slots at most, so the two seeded nodes speak and a third, in
	// slot 3, is the one that is revoked.
	n1, n2 := seededNodes[0], seededNodes[1]
	n3 := addNode(t, w, 3)
	report := func(nodeID string, seq int64, item, reason string) {
		if err := w.db.Exec(w.ctx, `INSERT INTO ctrlz.node_quarantine (node_id, seq, item, reason) VALUES ($1::uuid, $2, $3, $4)`, nodeID, seq, item, reason); err != nil {
			t.Fatal(err)
		}
	}
	unchanged := func(what string) {
		t.Helper()
		w.clk.t = w.clk.t.Add(time.Minute)
		w.run(t, c)
		if state(v2.Version) != "current" || state(v1.Version) != "previous" {
			t.Fatalf("%s: the states moved: %s %s", what, state(v2.Version), state(v1.Version))
		}
	}
	// One node's report acts locally and changes nothing here; reports of different items or reasons are different failures, not one.
	report(n1, 40, "aa", "bad_table")
	report(n2, 40, "bb", "bad_table")
	report(n1, 41, bad, "reason_a")
	report(n2, 41, bad, "reason_b")
	unchanged("not the same failure")
	// A node that was revoked no longer speaks for the fleet, whatever it reported before.
	report(n1, 42, bad, "revoked_peer")
	report(n3, 42, bad, "revoked_peer")
	if err := w.db.Exec(w.ctx, `UPDATE ctrlz.nodes SET status = 'revoked' WHERE id = $1::uuid`, n3); err != nil {
		t.Fatal(err)
	}
	unchanged("a revoked node's report")
	// A cleared report does not count.
	for _, n := range []string{n1, n2} {
		report(n, 44, bad, "cleared")
	}
	if err := w.db.Exec(w.ctx, `UPDATE ctrlz.node_quarantine SET cleared_at = now() WHERE reason = 'cleared'`); err != nil {
		t.Fatal(err)
	}
	unchanged("a cleared report")
	// Two active nodes, each at the head it had when it judged the set (not the seq of the entry that carried the reference, and not the same
	// seq), report the table of the current version: it is failed and the previous one is current again.
	before := w.count(t, `SELECT count(*) FROM ctrlz.config_log WHERE class = 'catalog'`)
	// The reports are a month old: a node reports a refused table once and never again, so age must not make a report forgotten.
	for _, r := range []struct {
		node string
		seq  int64
	}{{n1, 900}, {n2, 1_000_003}} {
		if err := w.db.Exec(w.ctx, `INSERT INTO ctrlz.node_quarantine (node_id, seq, item, reason, reported_at) VALUES ($1::uuid, $2, $3, 'bad_table', now() - interval '30 days')`, r.node, r.seq, bad); err != nil {
			t.Fatal(err)
		}
	}
	w.clk.t = w.clk.t.Add(time.Minute)
	w.run(t, c)
	if state(v2.Version) != "failed" || state(v1.Version) != "current" {
		t.Fatalf("after two reports: %s %s", state(v2.Version), state(v1.Version))
	}
	if got := c.View().Catalog.CatalogVersion; int64(got) != v1.Version {
		t.Fatalf("the reference in force is %d, want the restored %d", got, v1.Version)
	}
	if n := w.count(t, `SELECT count(*) FROM ctrlz.config_log WHERE class = 'catalog'`); n != before+1 {
		t.Fatalf("%d catalog entries written for the swap, want one", n-before)
	}
	// Nothing more happens while the reports stay.
	w.clk.t = w.clk.t.Add(time.Minute)
	w.run(t, c)
	if n := w.count(t, `SELECT count(*) FROM ctrlz.config_log WHERE class = 'catalog'`); n != before+1 || state(v1.Version) != "current" {
		t.Fatal("the same reports acted twice")
	}
}

// A table that the previous and the current version both hold is reported once by two nodes: the previous one is failed first, and the
// current one, with nothing left to return to, stays. The query lists the previous version first for that.
func TestATableOfBothVersionsFailsThePreviousFirst(t *testing.T) {
	w := newWorld(t)
	shared := sha256.Sum256([]byte("a shared table"))
	sum := hex.EncodeToString(shared[:])
	if err := w.db.Exec(w.ctx, `INSERT INTO ctrlz.catalog_versions (version, key, state) VALUES (5, decode(repeat('ab', 16), 'hex'), 'previous'), (6, decode(repeat('ab', 16), 'hex'), 'current');
INSERT INTO ctrlz.catalog_filter_table (filter_id, mode, version, hash, size, entries) VALUES ('ads-trackers', 'strict', 5, decode('`+sum+`', 'hex'), 1, 0), ('ads-trackers', 'strict', 6, decode('`+sum+`', 'hex'), 1, 0)`); err != nil {
		t.Fatal(err)
	}
	for i, id := range seededNodes {
		if err := w.db.Exec(w.ctx, `INSERT INTO ctrlz.node_quarantine (node_id, seq, item, reason) VALUES ($1::uuid, $2, $3, 'bad_table')`, id, 10+i, sum); err != nil {
			t.Fatal(err)
		}
	}
	db := compiler.NewDB(w.st)
	got, err := db.FailedCatalogVersions(w.ctx, 4)
	if err != nil || len(got) != 2 || got[0] != 5 || got[1] != 6 {
		t.Fatalf("the versions named: %v %v, want the previous (5) before the current (6)", got, err)
	}
	c := w.compiler(t, "w1")
	w.run(t, c)
	var s5, s6 string
	if err := w.db.Scan(w.ctx, `SELECT (SELECT state FROM ctrlz.catalog_versions WHERE version = 5), (SELECT state FROM ctrlz.catalog_versions WHERE version = 6)`, nil, &s5, &s6); err != nil {
		t.Fatal(err)
	}
	if s5 != "failed" || s6 != "current" {
		t.Fatalf("states %s %s, want the previous failed and the current kept", s5, s6)
	}
}

// The service, category and no-redirect tables are files, not filter tables: a report of one of their hashes must name the version too (6.5), and
// a current version with no previous behind it is not named at all (there is nothing to swap to, and naming it would take the release lock
// every read). Once a release makes a previous one, the same reports name it and the swap goes back to it.
func TestAFileTableReportedByTwoNodesNamesTheCurrentVersionOnlyWithAPrevious(t *testing.T) {
	w := newWorld(t)
	shared := sha256.Sum256([]byte("a service table"))
	sum := hex.EncodeToString(shared[:])
	if err := w.db.Exec(w.ctx, `INSERT INTO ctrlz.catalog_versions (version, key, state) VALUES (6, decode(repeat('ab', 16), 'hex'), 'current');
INSERT INTO ctrlz.catalog_file (version, kind, hash, size, entries) VALUES (6, 'service', decode('`+sum+`', 'hex'), 1, 0)`); err != nil {
		t.Fatal(err)
	}
	for i, id := range seededNodes {
		if err := w.db.Exec(w.ctx, `INSERT INTO ctrlz.node_quarantine (node_id, seq, item, reason, reported_at) VALUES ($1::uuid, $2, $3, 'bad_table', now() - interval '30 days')`, id, 10+i, sum); err != nil {
			t.Fatal(err)
		}
	}
	db := compiler.NewDB(w.st)
	if got, err := db.FailedCatalogVersions(w.ctx, 4); err != nil || len(got) != 0 {
		t.Fatalf("a current version with no previous is named: %v %v", got, err)
	}
	if err := w.db.Exec(w.ctx, `INSERT INTO ctrlz.catalog_versions (version, key, state) VALUES (5, decode(repeat('cd', 16), 'hex'), 'previous')`); err != nil {
		t.Fatal(err)
	}
	got, err := db.FailedCatalogVersions(w.ctx, 4)
	if err != nil || len(got) != 1 || got[0] != 6 {
		t.Fatalf("the versions named: %v %v, want the current one (6) by the hash of its service file", got, err)
	}
	if _, err := db.CatalogCompensate(w.ctx, 6); err != nil {
		t.Fatal(err)
	}
	var s5, s6 string
	if err := w.db.Scan(w.ctx, `SELECT (SELECT state FROM ctrlz.catalog_versions WHERE version = 5), (SELECT state FROM ctrlz.catalog_versions WHERE version = 6)`, nil, &s5, &s6); err != nil {
		t.Fatal(err)
	}
	if s5 != "current" || s6 != "failed" {
		t.Fatalf("states %s %s, want the previous current again and the current failed", s5, s6)
	}
}

// 17.4: a release and the compiler's compensation at once, in either order, leave one current version. The worker's release and the compiler's
// swap both take catalog_release_lock first, so they run one after the other whoever starts first; the cases below end in the two states the
// order allows, and the last runs them together many times.
func TestAReleaseAndACompensationLeaveOneCurrent(t *testing.T) {
	w := newWorld(t)
	worker := w.db.Store(w.ctx, t, store.RoleWorker)
	db := compiler.NewDB(w.st)
	key := make([]byte, 16)
	key[0] = 1
	stage := func() int64 {
		var v int64
		if err := worker.WithGlobal(w.ctx, store.TxOpts{}, func(g store.GlobalTx) (err error) {
			v, err = g.CatalogVersionStage(key, nil, "schedule", []byte(`{}`))
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return v
	}
	release := func(v int64) error {
		return worker.WithGlobal(w.ctx, store.TxOpts{}, func(g store.GlobalTx) error {
			_, err := g.CatalogRelease(v, false)
			return err
		})
	}
	state := func(v int64) string {
		var st string
		if err := w.db.Scan(w.ctx, `SELECT state FROM ctrlz.catalog_versions WHERE version = $1`, []any{v}, &st); err != nil {
			t.Fatal(err)
		}
		return st
	}
	// setup leaves a previous, a current and a staged version.
	setup := func() (prev, cur, staged int64) {
		prev = stage()
		if err := release(prev); err != nil {
			t.Fatal(err)
		}
		cur = stage()
		if err := release(cur); err != nil {
			t.Fatal(err)
		}
		return prev, cur, stage()
	}
	one := func(what string) {
		t.Helper()
		if n := w.count(t, `SELECT count(*) FROM ctrlz.catalog_versions WHERE state = 'current'`); n != 1 {
			t.Fatalf("%s: %d current versions", what, n)
		}
		if n := w.count(t, `SELECT count(*) FROM ctrlz.catalog_versions WHERE state = 'previous'`); n > 1 {
			t.Fatalf("%s: %d previous versions", what, n)
		}
	}
	// The compensation first: the bad current is failed and the previous is current; the release then puts the staged one in front.
	prev, cur, staged := setup()
	if res, err := db.CatalogCompensate(w.ctx, cur); err != nil || res != store.CompensationSwapped {
		t.Fatalf("compensate: %v %v", res, err)
	}
	if err := release(staged); err != nil {
		t.Fatal(err)
	}
	if state(staged) != "current" || state(prev) != "previous" || state(cur) != "failed" {
		t.Fatalf("compensation then release: %s %s %s", state(staged), state(prev), state(cur))
	}
	one("compensation then release")
	// The release first: the bad version is the previous one now, and it is only marked failed.
	prev, cur, staged = setup()
	if err := release(staged); err != nil {
		t.Fatal(err)
	}
	if res, err := db.CatalogCompensate(w.ctx, cur); err != nil || res != store.CompensationMarked {
		t.Fatalf("compensate after the release: %v %v", res, err)
	}
	if state(staged) != "current" || state(cur) != "failed" || state(prev) != "retired" {
		t.Fatalf("release then compensation: %s %s %s", state(staged), state(cur), state(prev))
	}
	one("release then compensation")
	// Together, many times. Whatever the order, the staged version is current at the end and the bad one failed, and no call fails.
	for i := 0; i < 15; i++ {
		_, cur, staged = setup()
		start := make(chan struct{})
		var wg sync.WaitGroup
		errs := make([]error, 2)
		wg.Add(2)
		go func() { defer wg.Done(); <-start; errs[0] = release(staged) }()
		go func() { defer wg.Done(); <-start; _, errs[1] = db.CatalogCompensate(w.ctx, cur) }()
		close(start)
		wg.Wait()
		if errs[0] != nil || errs[1] != nil {
			t.Fatalf("round %d: release %v, compensation %v", i, errs[0], errs[1])
		}
		if state(staged) != "current" || state(cur) != "failed" {
			t.Fatalf("round %d: %s %s", i, state(staged), state(cur))
		}
		one("round")
	}
}

// J12-r2-1: the backend looks at the files while it holds the log lock, after the fence, and an entry whose files are not
// there is not written (the compiler's Files hook, W4-r3-1).
func TestACommitChecksItsFilesUnderTheLogLock(t *testing.T) {
	w := newWorld(t)
	db := compiler.NewDB(w.st)
	if ok, err := db.Lease(w.ctx, "a", 30); err != nil || !ok {
		t.Fatalf("lease: %v %v", ok, err)
	}
	lockedWhileEnsuring := false
	first := &compiler.Commit{Seq: 1, Class: "policy", PrevHash: make([]byte, 32), EntryHash: make([]byte, 32), Payload: []byte{1}, Holder: "a",
		Files: func() error {
			conn, err := w.db.Super(w.ctx)
			if err != nil {
				return err
			}
			defer func() { _ = conn.Close(w.ctx) }()
			var free bool
			if err := conn.QueryRow(w.ctx, `SELECT pg_try_advisory_lock(hashtextextended('ctrlz.config_log', 0))`).Scan(&free); err != nil {
				return err
			}
			lockedWhileEnsuring = !free
			return nil
		}}
	if err := db.Commit(w.ctx, first); err != nil {
		t.Fatal(err)
	}
	if !lockedWhileEnsuring {
		t.Error("the files were ensured without the log lock")
	}
	boom := errors.New("the volume refused")
	second := &compiler.Commit{Seq: 2, Class: "policy", PrevHash: make([]byte, 32), EntryHash: make([]byte, 32), Payload: []byte{1}, Holder: "a",
		Files: func() error { return boom }}
	if err := db.Commit(w.ctx, second); !errors.Is(err, boom) {
		t.Fatalf("a failed file write: %v", err)
	}
	if n := w.count(t, `SELECT count(*) FROM ctrlz.config_log`); n != 1 {
		t.Fatalf("%d rows in the log, an entry without its files was written", n)
	}
}

// The read of the failed versions must not cost what the report table holds (C1 round 3): nothing prunes node_quarantine, and a node picks the
// seq of its rows, so one node can fill it. A big table of reports about other items is added; the two reports that matter are still found, and the
// plan of the compiler's own read goes through the partial index, not a scan of the table.
func TestFailedVersionsReadIgnoresAHugeReportTable(t *testing.T) {
	w := newWorld(t)
	worker := w.db.Store(w.ctx, t, store.RoleWorker)
	data, err := os.ReadFile("../../../shared/vectors/fixtures/base.json")
	if err != nil {
		t.Fatal(err)
	}
	v1, err := catalogfx.Load(w.ctx, worker, w.arts, data)
	if err != nil {
		t.Fatal(err)
	}
	v2, err := catalogfx.Load(w.ctx, worker, w.arts, data)
	if err != nil {
		t.Fatal(err)
	}
	var bad string
	if err := w.db.Scan(w.ctx, `SELECT encode(hash, 'hex') FROM ctrlz.catalog_filter_table WHERE version = $1 ORDER BY filter_id, mode LIMIT 1`, []any{v2.Version}, &bad); err != nil {
		t.Fatal(err)
	}
	n1, n2 := seededNodes[0], seededNodes[1]
	// 60 000 reports of items that no version holds, from both nodes, about a year of a chatty fleet.
	if err := w.db.Exec(w.ctx, `INSERT INTO ctrlz.node_quarantine (node_id, seq, item, reason)
		SELECT n.id, g, 'noise' || g, 'bad_table' FROM generate_series(1, 30000) g CROSS JOIN ctrlz.nodes n WHERE n.id IN ($1::uuid, $2::uuid)`, n1, n2); err != nil {
		t.Fatal(err)
	}
	if err := w.db.Exec(w.ctx, `ANALYZE ctrlz.node_quarantine`); err != nil {
		t.Fatal(err)
	}
	super, err := w.db.Super(w.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = super.Close(context.Background()) }()
	// The planner needs real statistics on the tables the read starts from, or it may guess a hash join over a scan.
	for _, tbl := range []string{"catalog_versions", "catalog_filter_table", "catalog_file"} {
		if err := w.db.Exec(w.ctx, `ANALYZE ctrlz.`+tbl); err != nil {
			t.Fatal(err)
		}
	}
	// The plan of the real read with its real limit bound, not of a look-alike: a rewrite back to a correlated EXISTS, or an expression
	// around q.item, must turn this red.
	rows, err := super.Query(w.ctx, `EXPLAIN `+store.CompilerFailedCatalogVersionsSQL, int32(10))
	if err != nil {
		t.Fatal(err)
	}
	var plan string
	for rows.Next() {
		var line string
		if err := rows.Scan(&line); err != nil {
			t.Fatal(err)
		}
		plan += line + "\n"
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(plan, "node_quarantine_item_open_idx") {
		t.Fatalf("the compiler's read does not reach the open reports through the partial index:\n%s", plan)
	}
	if strings.Contains(plan, "Seq Scan on node_quarantine") {
		t.Fatalf("the compiler's read scans the report table:\n%s", plan)
	}
	for _, n := range []string{n1, n2} {
		if err := w.db.Exec(w.ctx, `INSERT INTO ctrlz.node_quarantine (node_id, seq, item, reason) VALUES ($1::uuid, 1000000, $2, 'bad_table')`, n, bad); err != nil {
			t.Fatal(err)
		}
	}
	c := w.compiler(t, "w1")
	w.run(t, c)
	var cur string
	if err := w.db.Scan(w.ctx, `SELECT state FROM ctrlz.catalog_versions WHERE version = $1`, []any{v1.Version}, &cur); err != nil {
		t.Fatal(err)
	}
	if cur != "current" {
		t.Fatalf("the two reports among the noise did not swap the failed version back: %d is %s", v1.Version, cur)
	}
}

// TestAnOwnClientCapReachesTheCompiledRecordOfThatTenantOnly is p7-admin-ops 7.2 (T-336): of the twelve limits only max_clients_per_endpoint is
// compiled, and its effective value is the tenant's own row, else the plan's. The routes of the console write that row and the mark; this test
// takes the same two writes (as the superuser, since the compiler's role may write neither) and reads what the node ends with. Without it nothing
// shows that an own limit leaves the table: the route tests stop at the mark.
func TestAnOwnClientCapReachesTheCompiledRecordOfThatTenantOnly(t *testing.T) {
	w := newWorld(t)
	c := w.compiler(t, "w1")
	w.run(t, c)
	st := w.node(t)
	planCapA, planCapB := st.Endpoints[w.A.Endpoint].GetClientCap(), st.Endpoints[w.B.Endpoint].GetClientCap()
	if planCapA == 0 || planCapA != planCapB {
		t.Fatalf("both seeded tenants are on the default plan, yet their caps are %d and %d", planCapA, planCapB)
	}
	hashB := string(st.Endpoints[w.B.Endpoint].Base.Profile1Hash)
	// A change of A marks A; B is marked too, so the compiler reads B's tenant afresh after every change of A. Without that B would never be
	// recompiled and its record would be the old output carried over, which no wrong tenant filter could change.
	mark := func() {
		t.Helper()
		for _, tn := range []any{w.A.Tenant, w.B.Tenant} {
			if err := w.db.Exec(w.ctx, `INSERT INTO ctrlz.policy_outbox (tenant_id, aggregate_type, aggregate_id, batch_id) VALUES ($1, 'endpoint_set', $1, gen_random_uuid())`, tn); err != nil {
				t.Fatal(err)
			}
		}
		w.run(t, c)
	}

	// An own limit: the record of A carries it, and the record of B is as it was.
	own := planCapA + 7
	if err := w.db.Exec(w.ctx, `INSERT INTO ctrlz.tenant_entitlements (tenant_id, max_clients_per_endpoint) VALUES ($1, $2)
	  ON CONFLICT (tenant_id) DO UPDATE SET max_clients_per_endpoint = EXCLUDED.max_clients_per_endpoint`, w.A.Tenant, int(own)); err != nil {
		t.Fatal(err)
	}
	mark()
	st = w.node(t)
	if got := st.Endpoints[w.A.Endpoint].GetClientCap(); got != own {
		t.Fatalf("A has its own limit %d and the node's record says %d (the plan's is %d)", own, got, planCapA)
	}
	if got := st.Endpoints[w.B.Endpoint].GetClientCap(); got != planCapB || string(st.Endpoints[w.B.Endpoint].Base.Profile1Hash) != hashB {
		t.Fatalf("A's own limit moved the record of B: cap %d, want %d", got, planCapB)
	}

	// The own limit lower than the plan's, and zero (which closes the feature, 7.3): the record follows each.
	for _, v := range []int{1, 0} {
		if err := w.db.Exec(w.ctx, `UPDATE ctrlz.tenant_entitlements SET max_clients_per_endpoint = $2 WHERE tenant_id = $1`, w.A.Tenant, v); err != nil {
			t.Fatal(err)
		}
		mark()
		if got := w.node(t).Endpoints[w.A.Endpoint].GetClientCap(); int(got) != v {
			t.Fatalf("A's own limit is %d and the record says %d", v, got)
		}
		if got := w.node(t).Endpoints[w.B.Endpoint]; got.GetClientCap() != planCapB || string(got.Base.Profile1Hash) != hashB {
			t.Fatalf("A's own limit %d moved the recompiled record of B: cap %d, want %d", v, got.GetClientCap(), planCapB)
		}
	}

	// NULL means the plan's value again.
	if err := w.db.Exec(w.ctx, `UPDATE ctrlz.tenant_entitlements SET max_clients_per_endpoint = NULL WHERE tenant_id = $1`, w.A.Tenant); err != nil {
		t.Fatal(err)
	}
	mark()
	st = w.node(t)
	if got := st.Endpoints[w.A.Endpoint].GetClientCap(); got != planCapA {
		t.Fatalf("with no own limit the record says %d, want the plan's %d", got, planCapA)
	}
	if got := st.Endpoints[w.B.Endpoint].GetClientCap(); got != planCapB {
		t.Fatalf("the record of B says %d, want %d", got, planCapB)
	}
}

// TestASuspendedClaimLeavesTheCompiledSetAndNothingElseMoves is p7-admin-ops 6.3 (T-355): `:suspend` moves an active claim to suspended and marks
// endpoint_set; the compiler then reads claims in active or grace only, so the claim leaves the node's view and a claim Revocation (DelClaims) is
// the entry that carries it. The tenant "loses only its filtered service on that address": its Endpoint record, its other claims and every claim
// of the other tenant are as they were. The route tests stop at the mark; this reads what the node ends with.
func TestASuspendedClaimLeavesTheCompiledSetAndNothingElseMoves(t *testing.T) {
	w := newWorld(t)
	c := w.compiler(t, "w1")
	// A claim is compiled only for an Endpoint with legacy_dns on (P3 3.2), so both seeded Endpoints get it.
	if err := w.db.Exec(w.ctx, `UPDATE ctrlz.endpoints SET legacy_dns = true WHERE id IN ($1, $2)`, w.A.Endpoint, w.B.Endpoint); err != nil {
		t.Fatal(err)
	}
	plant := func(tenant, endpoint any, cidr string) [16]byte {
		t.Helper()
		var id string
		if err := w.db.Scan(w.ctx, `INSERT INTO ctrlz.ip_claims (tenant_id, endpoint_id, cidr, state, proof_method, proven_at, source) VALUES ($1, $2, $3::cidr, 'active', 'link', now(), 'link') RETURNING id::text`,
			[]any{tenant, endpoint, cidr}, &id); err != nil {
			t.Fatal(err)
		}
		return uuid.MustParse(id)
	}
	mark := func(tenant any) {
		t.Helper()
		if err := w.db.Exec(w.ctx, `INSERT INTO ctrlz.policy_outbox (tenant_id, aggregate_type, aggregate_id, batch_id) VALUES ($1, 'endpoint_set', $1, gen_random_uuid())`, tenant); err != nil {
			t.Fatal(err)
		}
	}
	// markBoth marks the tenant that changed and the other one too, so the other tenant is compiled afresh and its record is proved by a compile,
	// not by the earlier output carried over.
	markBoth := func() {
		t.Helper()
		mark(w.A.Tenant)
		mark(w.B.Tenant)
	}
	suspended := plant(w.A.Tenant, w.A.Endpoint, "198.51.100.7/32")
	kept := plant(w.A.Tenant, w.A.Endpoint, "198.51.100.8/32")
	other := plant(w.B.Tenant, w.B.Endpoint, "203.0.113.9/32")
	mark(w.A.Tenant)
	mark(w.B.Tenant)
	w.run(t, c)

	before := w.node(t)
	for name, id := range map[string][16]byte{"the claim to suspend": suspended, "A's other claim": kept, "B's claim": other} {
		if before.Claims[id] == nil {
			t.Fatalf("%s is not in the compiled set before the suspension (%d claims)", name, len(before.Claims))
		}
	}
	// The seeds hold one active claim per tenant on the Endpoint (catalogtest.SeedTenant), and both Endpoints compile claims now: two seeded and
	// three planted.
	const seeded, planted = 2, 3
	if len(before.Claims) != seeded+planted {
		t.Fatalf("%d claims before, want %d (%d seeded and %d planted)", len(before.Claims), seeded+planted, seeded, planted)
	}
	var seqBefore uint64
	if err := w.db.Scan(w.ctx, `SELECT coalesce(max(seq), 0) FROM ctrlz.config_log`, nil, &seqBefore); err != nil {
		t.Fatal(err)
	}

	// What the console does: active to suspended, and the mark of the tenant's Endpoint set.
	if err := w.db.Exec(w.ctx, `UPDATE ctrlz.ip_claims SET state = 'suspended' WHERE id = $1`, uuid.UUID(suspended)); err != nil {
		t.Fatal(err)
	}
	markBoth()
	w.run(t, c)

	after := w.node(t)
	if after.Claims[suspended] != nil {
		t.Fatal("a suspended claim is still in the node's compiled set")
	}
	if len(after.Claims) != seeded+planted-1 {
		t.Fatalf("the suspension left %d claims, want %d", len(after.Claims), seeded+planted-1)
	}
	// Every claim but the suspended one, the seeded ones included, is in the set with the same record.
	for id, was := range before.Claims {
		if id == suspended {
			continue
		}
		if now := after.Claims[id]; now == nil || !proto.Equal(now, was) {
			t.Fatalf("the suspension of one claim moved the claim %x", id)
		}
	}
	// The tenant keeps its Endpoint: the record of A's Endpoint (profiles, schedule, authorized addresses, caps, admin state) and all of B's are the same bytes.
	for name, id := range map[string][16]byte{"A's Endpoint": w.A.Endpoint, "B's Endpoint": w.B.Endpoint} {
		if after.Endpoints[id] == nil || !proto.Equal(after.Endpoints[id], before.Endpoints[id]) {
			t.Fatalf("%s changed with the suspension of one claim", name)
		}
	}

	// The node learns it from the log: the entries after the suspension revoke that claim and no other.
	var revoked [][16]byte
	if err := w.st.WithGlobal(w.ctx, store.TxOpts{ReadOnly: true}, func(g store.GlobalTx) error {
		rows, err := g.CompilerLogAfter(seqBefore, 100)
		if err != nil {
			return err
		}
		for _, r := range rows {
			entry, err := wire.DecodeEntry(r.Payload)
			if err != nil {
				return err
			}
			for _, id := range entry.DelClaims {
				var k [16]byte
				copy(k[:], id)
				revoked = append(revoked, k)
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if len(revoked) != 1 || revoked[0] != suspended {
		t.Fatalf("the log after the suspension revokes %d claims, want only the suspended one", len(revoked))
	}

	// Lifting moves it to released, never back to active, so nothing is compiled for it afterwards.
	if err := w.db.Exec(w.ctx, `UPDATE ctrlz.ip_claims SET state = 'released' WHERE id = $1`, uuid.UUID(suspended)); err != nil {
		t.Fatal(err)
	}
	markBoth()
	w.run(t, c)
	if w.node(t).Claims[suspended] != nil {
		t.Fatal("a lifted claim came back into the compiled set")
	}
}
