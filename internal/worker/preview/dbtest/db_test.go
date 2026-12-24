// Package dbtest runs the filter mode preview (docs/specs/p5-analytics.md 9) over a real, migrated database as ctrlz_worker, with a fake
// reader in place of ClickHouse and a fake catalogue. It is a package of its own because its TestMain starts a container, which the unit
// tests of internal/worker/preview must not need.
//
// The seed's two tenants each hold one queued job on their profile and the filter `ads-trackers` at its mode `strict`; every test
// runs the job of A and checks that B's rows are as they were.
package dbtest

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Shared/gtable"
	"github.com/Kup1ng/CtrlZ-Shared/names"
	"github.com/Kup1ng/CtrlZ-Shared/policy"

	"github.com/Kup1ng/CtrlZ-Panel/internal/analytics"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store/catalogtest"
	"github.com/Kup1ng/CtrlZ-Panel/internal/testpg"
	"github.com/Kup1ng/CtrlZ-Panel/internal/worker/preview"
)

var cluster *testpg.Cluster

func TestMain(m *testing.M) {
	os.Exit(testpg.RunMain(m, func(c *testpg.Cluster) { cluster = c }))
}

var testKey = [16]byte{9, 8, 7, 6, 5, 4, 3, 2, 1, 1, 2, 3, 4, 5, 6, 7}

// reader is the fake of the analytics reader: the groups it streams, and what happens while it does.
type reader struct {
	now      time.Time
	groups   []analytics.PreviewName
	accErr   error
	namesErr error
	// namesCalls counts the reads of the stream of names, the heavy ClickHouse read, so a test can say a run never made it.
	namesCalls int
	// onBlock runs when the stream starts to wait for its context, so a test cancels on the condition and not on a clock.
	onBlock func()
	panics  bool
	// during runs inside the stream of names: a change the tenant makes while the job runs.
	during func()
	// block holds the stream until the context ends.
	block bool
}

func (r *reader) Access(context.Context, uuid.UUID) (analytics.Access, error) {
	return analytics.Access{RawDays: 7, Now: r.now, Levels: map[uuid.UUID]string{}}, r.accErr
}

func (r *reader) Names(ctx context.Context, _ uuid.UUID, _ analytics.Access, _ uuid.UUID, _, _ time.Time, _ bool, emit func(analytics.PreviewName) error) (bool, error) {
	r.namesCalls++
	if r.panics {
		panic("the reader fell over")
	}
	if r.block {
		if r.onBlock != nil {
			r.onBlock()
		}
		<-ctx.Done()
		return false, ctx.Err()
	}
	if r.during != nil {
		r.during()
	}
	if r.namesErr != nil {
		return false, r.namesErr
	}
	for _, g := range r.groups {
		if err := emit(g); err != nil {
			return false, err
		}
	}
	return false, nil
}

func (r *reader) Series(context.Context, uuid.UUID, analytics.Access, uuid.UUID, []string, time.Time, time.Time) ([]analytics.SeriesPoint, error) {
	return nil, nil
}

func (r *reader) Coverage(context.Context, uuid.UUID, analytics.Access, uuid.UUID, time.Time, time.Time) (analytics.Coverage, error) {
	return analytics.Coverage{Share: 0.9}, nil
}

// catalog builds, for each table asked, an empty filter table, and a table that lists track.example for the strict mode of ads-trackers.
type catalog struct {
	t      *testing.T
	strict uint32
}

func (c catalog) Open(_ context.Context, _ store.CatalogVersionRow, wires []uint32) (*policy.CatalogSet, func(), error) {
	tables := map[uint32]*gtable.Table{}
	for _, w := range wires {
		var es []gtable.Entry
		if w == c.strict {
			n := names.MustString("track.example")
			es = append(es, gtable.Entry{Name: append([]byte(nil), n.Wire()...)})
		}
		data, err := (&gtable.Builder{Kind: gtable.KindFilter, CatalogVersion: 3, Key: testKey, Entries: es}).Build()
		if err != nil {
			return nil, nil, err
		}
		tab, err := gtable.Open(data)
		if err != nil {
			return nil, nil, err
		}
		tables[w] = tab
	}
	cat, err := policy.NewCatalog(nil, tables, nil, nil, policy.Rewrite{})
	if err != nil {
		return nil, nil, err
	}
	set, err := policy.NewCatalogSet(cat)
	if err != nil {
		return nil, nil, err
	}
	return set, func() {}, nil
}

type fx struct {
	ctx  context.Context
	db   *testpg.DB
	A, B catalogtest.SeedIDs
	rd   *reader
	run  *preview.Runner
	jobA uuid.UUID
	jobB uuid.UUID
}

func newFx(t *testing.T) *fx {
	t.Helper()
	c := testpg.Need(t, cluster)
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	t.Cleanup(cancel)
	db := c.NewDB(ctx, t)
	super, err := db.Super(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = super.Close(context.Background()) }()
	f := &fx{ctx: ctx, db: db, A: catalogtest.NewSeedIDs(1), B: catalogtest.NewSeedIDs(2)}
	if err := catalogtest.SeedGlobal(ctx, super); err != nil {
		t.Fatal(err)
	}
	for _, ids := range []catalogtest.SeedIDs{f.A, f.B} {
		if err := catalogtest.SeedTenant(ctx, super, ids); err != nil {
			t.Fatal(err)
		}
	}
	// The seed gives each job a result row; a job that is run makes its own, so the seeded ones go.
	f.exec(t, `DELETE FROM ctrlz.filter_preview_results`)
	// The seed wrote a read floor after it made the job, which a run judges as a Clear that came after the question: the cancel tests below
	// write their own floor, and the others must start with none.
	f.exec(t, `DELETE FROM ctrlz.analytics_read_floors`)
	// The seeded jobs become the ones under test: strict to relaxed over one day.
	f.exec(t, `UPDATE ctrlz.filter_preview_jobs SET from_mode = 'strict', to_mode = 'relaxed', window_days = 1`)
	f.scan(t, `SELECT id FROM ctrlz.filter_preview_jobs WHERE tenant_id = $1`, []any{f.A.Tenant}, &f.jobA)
	f.scan(t, `SELECT id FROM ctrlz.filter_preview_jobs WHERE tenant_id = $1`, []any{f.B.Tenant}, &f.jobB)
	var fw, mw int32
	f.scan(t, `SELECT f.wire_id, m.wire_id FROM ctrlz.catalog_filter f JOIN ctrlz.catalog_filter_mode m ON m.filter_id = f.id
WHERE f.id = 'ads-trackers' AND m.mode = 'strict'`, nil, &fw, &mw)
	f.rd = &reader{now: time.Now().UTC().Truncate(time.Second), groups: []analytics.PreviewName{
		{Name: "track.example", ProfileID: f.A.Profile, QType: 1, Queries: 40},
		{Name: "clean.example", ProfileID: f.A.Profile, QType: 1, Queries: 10},
	}}
	f.run, err = preview.New(preview.Config{Store: db.Store(ctx, t, store.RoleWorker), Reader: f.rd, Catalog: catalog{t: t, strict: policy.FilterWire(uint16(fw), uint16(mw))},
		Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *fx) scan(t *testing.T, sql string, args []any, dst ...any) {
	t.Helper()
	if err := f.db.Scan(f.ctx, sql, args, dst...); err != nil {
		t.Fatalf("%s: %v", sql, err)
	}
}

func (f *fx) exec(t *testing.T, sql string, args ...any) {
	t.Helper()
	if err := f.db.Exec(f.ctx, sql, args...); err != nil {
		t.Fatalf("%s: %v", sql, err)
	}
}

func (f *fx) end(t *testing.T, job uuid.UUID) (status, code string) {
	t.Helper()
	var e *string
	f.scan(t, `SELECT status, error FROM ctrlz.filter_preview_jobs WHERE id = $1`, []any{job}, &status, &e)
	if e != nil {
		code = *e
	}
	return status, code
}

func (f *fx) results(t *testing.T, tenant uuid.UUID) (n int) {
	t.Helper()
	f.scan(t, `SELECT count(*) FROM ctrlz.filter_preview_results WHERE tenant_id = $1`, []any{tenant}, &n)
	return n
}

// TestAJobRunsToItsResult: the compiler's profile at two modes, the evaluator on each name, and the answer in the row of the job. B's job
// and B's result are as the seed made them.
func TestAJobRunsToItsResult(t *testing.T) {
	f := newFx(t)
	bBefore := f.results(t, f.B.Tenant)
	f.run.Run(f.ctx, f.A.Tenant, f.jobA)
	if s, c := f.end(t, f.jobA); s != "done" || c != "" {
		t.Fatalf("the job ended %s %s", s, c)
	}
	var changed, queries, names int64
	var covered float64
	var catalog, profile *int64
	f.scan(t, `SELECT (r.result->>'changed')::bigint, (r.result->>'queries')::bigint, (r.result->>'names')::bigint, j.covered_share::float8, j.catalog_version, j.profile_version
FROM ctrlz.filter_preview_results r JOIN ctrlz.filter_preview_jobs j ON j.tenant_id = r.tenant_id AND j.id = r.job_id WHERE r.tenant_id = $1`,
		[]any{f.A.Tenant}, &changed, &queries, &names, &covered, &catalog, &profile)
	if changed != 1 || queries != 50 || names != 2 || covered != 0.9 || profile == nil {
		t.Fatalf("changed %d, queries %d, names %d, covered %v, profile %v", changed, queries, names, covered, profile)
	}
	if s, _ := f.end(t, f.jobB); s != "queued" || f.results(t, f.B.Tenant) != bBefore {
		t.Fatalf("B's job is %s", s)
	}
}

// TestAJobIdOfAnotherTenantFindsNothing: the job of B run as A is no job of A, and the profile's tenant is the transaction's.
func TestAJobIdOfAnotherTenantFindsNothing(t *testing.T) {
	f := newFx(t)
	f.run.Run(f.ctx, f.A.Tenant, f.jobB)
	if s, _ := f.end(t, f.jobB); s != "queued" {
		t.Fatalf("B's job is %s", s)
	}
}

// TestAChangeOfTheProfileDuringTheRunCancelsIt: the version the run read is not the version at its end (9.1, 9.2 step 6).
func TestAChangeOfTheProfileDuringTheRunCancelsIt(t *testing.T) {
	f := newFx(t)
	f.rd.during = func() {
		f.exec(t, `UPDATE ctrlz.profiles SET version = version + 1 WHERE tenant_id = $1 AND id = $2`, f.A.Tenant, f.A.Profile)
	}
	f.run.Run(f.ctx, f.A.Tenant, f.jobA)
	if s, _ := f.end(t, f.jobA); s != "cancelled" || f.results(t, f.A.Tenant) != 0 {
		t.Fatalf("the job is %s", s)
	}
}

// TestAFloorWrittenAfterTheJobCancelsIt: a Clear or a retention decrease hid rows the result was made of.
func TestAFloorWrittenAfterTheJobCancelsIt(t *testing.T) {
	f := newFx(t)
	f.rd.during = func() {
		f.exec(t, `INSERT INTO ctrlz.analytics_read_floors (tenant_id, scope) VALUES ($1, 'all')`, f.A.Tenant)
	}
	f.run.Run(f.ctx, f.A.Tenant, f.jobA)
	if s, _ := f.end(t, f.jobA); s != "cancelled" || f.results(t, f.A.Tenant) != 0 {
		t.Fatalf("the job is %s", s)
	}
}

// TestARetentionBelowTheWindowCancelsIt is the third change 9.1 names.
func TestARetentionBelowTheWindowCancelsIt(t *testing.T) {
	f := newFx(t)
	f.exec(t, `UPDATE ctrlz.filter_preview_jobs SET window_days = 5 WHERE id = $1`, f.jobA)
	f.rd.during = func() { f.exec(t, `UPDATE ctrlz.tenants SET raw_retention_days = 3 WHERE id = $1`, f.A.Tenant) }
	f.run.Run(f.ctx, f.A.Tenant, f.jobA)
	if s, _ := f.end(t, f.jobA); s != "cancelled" {
		t.Fatalf("the job is %s", s)
	}
}

// TestEveryFailureEndsTheRowWithItsCode: the place of the tenant is free after each, and no result row is made.
func TestEveryFailureEndsTheRowWithItsCode(t *testing.T) {
	cases := []struct {
		name string
		set  func(*reader)
		want string
	}{
		{"clickhouse away at the Access read", func(r *reader) { r.accErr = analytics.ErrUnavailable }, "analytics_unavailable"},
		{"clickhouse away during the stream", func(r *reader) { r.namesErr = analytics.ErrUnavailable }, "analytics_unavailable"},
		{"a limit of 6.3", func(r *reader) { r.namesErr = analytics.ErrTooHeavy }, "too_large"},
		{"another error", func(r *reader) { r.namesErr = errors.New("something") }, "internal"},
		{"a panic", func(r *reader) { r.panics = true }, "internal"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newFx(t)
			c.set(f.rd)
			f.run.Run(f.ctx, f.A.Tenant, f.jobA)
			if s, code := f.end(t, f.jobA); s != "failed" || code != c.want || f.results(t, f.A.Tenant) != 0 {
				t.Fatalf("the job is %s %s", s, code)
			}
			f.exec(t, `INSERT INTO ctrlz.filter_preview_jobs (tenant_id, profile_id, filter_id, window_days) VALUES ($1, $2, 'ads-trackers', 1)`, f.A.Tenant, f.A.Profile)
		})
	}
}

// TestTheTimeoutEndsTheRow: a job that outlives its context ends `timeout`, written on a context of its own.
func TestTheTimeoutEndsTheRow(t *testing.T) {
	f := newFx(t)
	f.rd.block = true
	ctx, cancel := context.WithTimeout(f.ctx, 300*time.Millisecond)
	defer cancel()
	f.run.Run(ctx, f.A.Tenant, f.jobA)
	if s, code := f.end(t, f.jobA); s != "failed" || code != "timeout" {
		t.Fatalf("the job is %s %s", s, code)
	}
}

// TestAShutdownLeavesTheRowToTheSweep: a context that was canceled, not timed out, ends nothing.
func TestAShutdownLeavesTheRowToTheSweep(t *testing.T) {
	f := newFx(t)
	f.rd.block = true
	ctx, cancel := context.WithCancel(f.ctx)
	f.rd.onBlock = cancel
	f.run.Run(ctx, f.A.Tenant, f.jobA)
	if s, _ := f.end(t, f.jobA); s != "running" {
		t.Fatalf("the job is %s", s)
	}
}

// TestAJobThatEndedIsNotRunAgain: a delivery River repeats finds the row ended and does nothing.
func TestAJobThatEndedIsNotRunAgain(t *testing.T) {
	f := newFx(t)
	f.run.Run(f.ctx, f.A.Tenant, f.jobA)
	f.rd.namesErr = errors.New("would fail")
	f.run.Run(f.ctx, f.A.Tenant, f.jobA)
	if s, _ := f.end(t, f.jobA); s != "done" {
		t.Fatalf("the job is %s", s)
	}
}

// TestTheResultTableTakesNoRowOfAnotherTenant: the tenant role reads its own result and no other, and the result of a job is
// deleted with its job.
func TestTheResultIsTheTenantsOwn(t *testing.T) {
	f := newFx(t)
	f.run.Run(f.ctx, f.A.Tenant, f.jobA)
	tenant := f.db.Store(f.ctx, t, store.RoleTenant)
	var got []byte
	var found bool
	err := tenant.WithTenant(f.ctx, f.B.Tenant, store.TxOpts{ReadOnly: true}, func(tx store.Tx) (e error) {
		got, found, e = tx.PreviewResult(f.jobA)
		return e
	})
	if err != nil || found || got != nil {
		t.Fatalf("B read A's result: %v %v", found, err)
	}
	err = tenant.WithTenant(f.ctx, f.A.Tenant, store.TxOpts{ReadOnly: true}, func(tx store.Tx) (e error) {
		got, found, e = tx.PreviewResult(f.jobA)
		return e
	})
	if err != nil || !found || len(got) == 0 {
		t.Fatalf("A cannot read its own result: %v %v", found, err)
	}
}

// TestAWriteBetweenTheAskAndTheClaimCancelsTheJob: the version a job is judged against is the one it was asked at. A job that waited
// in the queue while the tenant changed the profile is no result of the state it names, whatever the profile is when the worker comes.
func TestAWriteBetweenTheAskAndTheClaimCancelsTheJob(t *testing.T) {
	f := newFx(t)
	// The job was created at the version before the profile's current one (the seeded job has none, so the claim would take the current).
	f.exec(t, `UPDATE ctrlz.filter_preview_jobs SET profile_version = (SELECT version - 1 FROM ctrlz.profiles WHERE id = $2) WHERE id = $1`, f.jobA, f.A.Profile)
	f.run.Run(f.ctx, f.A.Tenant, f.jobA)
	if s, _ := f.end(t, f.jobA); s != "cancelled" || f.results(t, f.A.Tenant) != 0 {
		t.Fatalf("the job is %s", s)
	}
	// The claim sees it: a job that can only end cancelled must not spend the install's one preview worker on the ClickHouse read (C5-r2-2).
	if f.rd.namesCalls != 0 {
		t.Fatalf("the stream of names was read %d times for a job that was already out of date", f.rd.namesCalls)
	}
	// B's job is as it was.
	if s, _ := f.end(t, f.jobB); s != "queued" {
		t.Fatalf("B's job is %s", s)
	}
}

// TestAResultTheTableRefusesEndsTheRow: a result the table's CHECK does not take is the end too_large, so the tenant's place is free again
// and no result row is made. The CHECK is 1 MiB and the run keeps 700 KiB under it, so the test lowers the CHECK itself (it is the
// migrator's table in the test database only) and a result of a few hundred bytes meets it: the refusal comes from the database, on the
// real statement, and not from a precheck of the worker.
func TestAResultTheTableRefusesEndsTheRow(t *testing.T) {
	f := newFx(t)
	// The server quotes the name (format %I), so this package needs no pgx import: only internal/store and the harness may have one.
	f.exec(t, `DO $$ DECLARE c name; BEGIN
		SELECT conname INTO STRICT c FROM pg_constraint WHERE conrelid = 'ctrlz.filter_preview_results'::regclass AND contype = 'c' AND pg_get_constraintdef(oid) LIKE '%octet_length%';
		EXECUTE format('ALTER TABLE ctrlz.filter_preview_results DROP CONSTRAINT %I', c);
	END $$`)
	f.exec(t, `ALTER TABLE ctrlz.filter_preview_results ADD CONSTRAINT result_tiny CHECK (octet_length(result::text) <= 64)`)
	f.run.Run(f.ctx, f.A.Tenant, f.jobA)
	if s, code := f.end(t, f.jobA); s != "failed" || code != "too_large" || f.results(t, f.A.Tenant) != 0 {
		t.Fatalf("the job is %s %s", s, code)
	}
	if s, _ := f.end(t, f.jobB); s != "queued" {
		t.Fatalf("B's job is %s", s)
	}
}

// TestAnOverdueQueuedJobIsEndedInABoundedBatch: the sweep of jobs that waited too long ends the tenant's own queued job only, and none
// at a limit of 0 (red-2, red-3: the statement is ordered and bounded). A tenant has one active job, so one row is all a batch can hold.
func TestAnOverdueQueuedJobIsEndedInABoundedBatch(t *testing.T) {
	f := newFx(t)
	f.exec(t, `UPDATE ctrlz.filter_preview_jobs SET created_at = now() - interval '2 hours'`)
	st := f.db.Store(f.ctx, t, store.RoleWorker)
	end := func(limit int) (n int64) {
		err := st.WithTenant(f.ctx, f.A.Tenant, store.TxOpts{}, func(tx store.Tx) (e error) {
			n, e = tx.PreviewEndOverdue(time.Now().Add(-time.Hour), limit)
			return e
		})
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	if n := end(0); n != 0 {
		t.Fatalf("a batch of none ended %d", n)
	}
	if n := end(10); n != 1 {
		t.Fatalf("the overdue job ended %d rows", n)
	}
	if s, code := f.end(t, f.jobA); s != "failed" || code != "timeout" {
		t.Fatalf("A's job is %s %s", s, code)
	}
	if s, _ := f.end(t, f.jobB); s != "queued" {
		t.Fatalf("B's job is %s", s)
	}
}

// TestTheSourceRuleOfAnotherProfileIsFound: the country of the clients is asked for when any profile of the tenant has an enabled rule
// by source country, and one tenant's rule is not another's.
func TestTheSourceRuleOfAnotherProfileIsFound(t *testing.T) {
	f := newFx(t)
	f.exec(t, `INSERT INTO ctrlz.rules (tenant_id, profile_id, rule_key, match_kind, action) VALUES ($1, $2, '#IR', 'src_cc', 'block')`, f.B.Tenant, f.B.Profile)
	st := f.db.Store(f.ctx, t, store.RoleWorker)
	has := func(tenant uuid.UUID) (yes bool) {
		err := st.WithTenant(f.ctx, tenant, store.TxOpts{ReadOnly: true}, func(tx store.Tx) (e error) {
			yes, e = tx.PreviewHasSourceRule()
			return e
		})
		if err != nil {
			t.Fatal(err)
		}
		return yes
	}
	if has(f.A.Tenant) || !has(f.B.Tenant) {
		t.Fatalf("A has a source rule: %v, B: %v", has(f.A.Tenant), has(f.B.Tenant))
	}
	f.exec(t, `UPDATE ctrlz.rules SET enabled = false WHERE tenant_id = $1 AND match_kind = 'src_cc'`, f.B.Tenant)
	if has(f.B.Tenant) {
		t.Fatal("a rule that is off is asked for")
	}
}
