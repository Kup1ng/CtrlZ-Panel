package analytics

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	reader "github.com/Kup1ng/CtrlZ-Panel/internal/analytics"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// ---- fakes ---------------------------------------------------------------------------------------------------------------------

type fakeStore struct {
	mu      sync.Mutex
	open    []store.PurgeRow
	masked  []store.PurgeRow
	access  map[uuid.UUID]store.PurgeAccess // a tenant not in the map is gone
	judged  []store.IngestJudged
	maskOK  bool
	masks   []maskCall
	applied []appliedCall
	done    []uuid.UUID
	alerts  []alertCall

	deleting     []store.DeletingTenant
	seqSet       []uuid.UUID
	accountOpen  []uuid.UUID
	accountUntil time.Time
	purged       []uuid.UUID
	heldTenant   map[uuid.UUID]bool

	// The erasure record: the tenants whose nodes step was stamped, the times of the analytics pass, and the overdue ids to list.
	nodesCleared []uuid.UUID
	analyticsAt  []time.Time
	overdue      []uuid.UUID

	// stale is what the store answers to the backlog read, and staleBefore the cutoff it was asked with.
	stale       []store.PurgeRow
	staleBefore time.Time
	leases      []leaseCall
	leaseOK     func(call int) bool
	// onLease is told the number of lease calls so far, under the mutex of the fake, so a test waits on the call it needs and not on time.
	onLease func(calls int)
}

type leaseCall struct {
	name string
	secs int
}

type maskCall struct {
	id   uuid.UUID
	used time.Time
}
type appliedCall struct {
	id            uuid.UUID
	applied, flor time.Time
}
type alertCall struct {
	kind AlertKind
	id   uuid.UUID
}

func (f *fakeStore) Lease(_ context.Context, name, _ string, secs int) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.leases = append(f.leases, leaseCall{name, secs})
	if f.onLease != nil {
		f.onLease(len(f.leases))
	}
	if f.leaseOK != nil {
		return f.leaseOK(len(f.leases)), nil
	}
	return true, nil
}
func (f *fakeStore) StalePurges(_ context.Context, before time.Time, _ int) ([]store.PurgeRow, error) {
	f.staleBefore = before
	return f.stale, nil
}
func (f *fakeStore) OpenPurges(context.Context, int) ([]store.PurgeRow, error) {
	return append([]store.PurgeRow(nil), f.open...), nil
}
func (f *fakeStore) MaskedPurges(context.Context, int) ([]store.PurgeRow, error) {
	return append([]store.PurgeRow(nil), f.masked...), nil
}
func (f *fakeStore) Access(_ context.Context, t uuid.UUID) (store.PurgeAccess, bool, error) {
	a, ok := f.access[t]
	return a, ok, nil
}
func (f *fakeStore) JudgedFrom(context.Context) ([]store.IngestJudged, error) { return f.judged, nil }
func (f *fakeStore) Applied(_ context.Context, _ uuid.UUID, id uuid.UUID, applied, floor time.Time) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.applied = append(f.applied, appliedCall{id, applied, floor})
	return nil
}
func (f *fakeStore) Mask(_ context.Context, _ uuid.UUID, id uuid.UUID, _ time.Time, used time.Time) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.masks = append(f.masks, maskCall{id, used})
	return f.maskOK, nil
}
func (f *fakeStore) Done(_ context.Context, _ uuid.UUID, id uuid.UUID, _ time.Time) error {
	f.done = append(f.done, id)
	return nil
}
func (f *fakeStore) DeleteDone(context.Context, time.Time) (int, error) { return 0, nil }
func (f *fakeStore) Alert(_ context.Context, k AlertKind, id uuid.UUID) error {
	f.alerts = append(f.alerts, alertCall{k, id})
	return nil
}
func (f *fakeStore) DeletingTenants(_ context.Context, after uuid.UUID, _ int) ([]store.DeletingTenant, error) {
	var out []store.DeletingTenant
	for _, d := range f.deleting {
		if d.ID.String() > after.String() {
			out = append(out, d)
		}
	}
	return out, nil
}
func (f *fakeStore) PurgeSeqSet(_ context.Context, t uuid.UUID) (bool, error) {
	f.seqSet = append(f.seqSet, t)
	return true, nil
}
func (f *fakeStore) AccountPurgeOpen(_ context.Context, t uuid.UUID, before, _ time.Time) error {
	f.accountOpen = append(f.accountOpen, t)
	f.accountUntil = before
	return nil
}
func (f *fakeStore) TenantPurge(_ context.Context, t uuid.UUID) (bool, bool, error) {
	if f.heldTenant[t] {
		return false, true, nil
	}
	f.purged = append(f.purged, t)
	return true, false, nil
}

func (f *fakeStore) ErasureNodesCleared(_ context.Context, t uuid.UUID, _ time.Time) error {
	f.nodesCleared = append(f.nodesCleared, t)
	return nil
}
func (f *fakeStore) ErasureAnalytics(_ context.Context, at time.Time, _ int) (int, error) {
	f.analyticsAt = append(f.analyticsAt, at)
	return 0, nil
}
func (f *fakeStore) ErasuresOverdue(_ context.Context, after uuid.UUID, _ int) ([]uuid.UUID, error) {
	var out []uuid.UUID
	for _, id := range f.overdue {
		if id.String() > after.String() {
			out = append(out, id)
		}
	}
	return out, nil
}
func (f *fakeStore) ErasureOverdueAlert(_ context.Context, id uuid.UUID, _ time.Time) error {
	f.alerts = append(f.alerts, alertCall{AlertErasureOverdue, id})
	// The real store stamps the erasure, which takes it off the overdue list for good.
	for i, o := range f.overdue {
		if o == id {
			f.overdue = append(f.overdue[:i:i], f.overdue[i+1:]...)
			break
		}
	}
	return nil
}

type fakeCH struct {
	execs    []string
	args     [][]any
	failing  map[string]bool // table -> a mutation that keeps failing
	pending  map[string]int
	parts    []Part
	disk     Disk
	execFail map[string]bool
}

func (c *fakeCH) Exec(_ context.Context, q string, a ...any) error {
	c.execs = append(c.execs, q)
	c.args = append(c.args, a)
	for t := range c.execFail {
		if strings.Contains(q, "ctrlz."+t+" ") {
			return errors.New("refused")
		}
	}
	return nil
}
func (c *fakeCH) Mutations(_ context.Context, table string) (int, bool, error) {
	if c.failing[table] {
		return 1, true, nil
	}
	return c.pending[table], false, nil
}
func (c *fakeCH) MaskedParts(context.Context) ([]Part, error) { return c.parts, nil }
func (c *fakeCH) Disk(context.Context) (Disk, error)          { return c.disk, nil }

// A fixed night: 02:30 on 5 December 2026 in Tehran (UTC+3:30), which is 23:00 UTC on the 4th.
var night = time.Date(2026, 12, 4, 23, 0, 0, 0, time.UTC)

func newJanitor(t *testing.T, st *fakeStore, ch *fakeCH) *Janitor {
	t.Helper()
	j, err := New(Config{Store: st, CH: ch, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Now: func() time.Time { return night }, Poll: time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	return j
}

func clearPurge(tenant uuid.UUID, raised time.Time) store.PurgeRow {
	return store.PurgeRow{Tenant: tenant, ID: uuid.New(), Scope: "all", Reason: store.PurgeReasonClear, BeforeTS: raised, RaisedAt: raised}
}

func deletesOn(ch *fakeCH, table string) []string {
	var out []string
	for _, q := range ch.execs {
		if strings.HasPrefix(q, "DELETE FROM ctrlz."+table+" ") {
			out = append(out, q)
		}
	}
	return out
}

// ---- tests ---------------------------------------------------------------------------------------------------------------------

func TestTheDeleteNamesTheTenantTheEndpointAndTheBound(t *testing.T) {
	a, b := uuid.New(), uuid.New()
	e := uuid.New()
	bound := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	q, args := deleteStatement(reader.TableRaw, []cond{{tenant: a, bound: bound}, {tenant: b, endpoint: e, bound: bound}})
	want := "DELETE FROM ctrlz.dns_raw WHERE (tenant_id = {t0:UUID} AND ts < toDateTime({b0:UInt32}, 'UTC')) OR (tenant_id = {t1:UUID} AND endpoint_id = {e1:UUID} AND ts < toDateTime({b1:UInt32}, 'UTC'))"
	if q != want {
		t.Fatalf("statement:\n got %s\nwant %s", q, want)
	}
	if len(args) != 5 {
		t.Fatalf("args = %d, want 5 (two tenants, one Endpoint, two bounds)", len(args))
	}
	// agg_domain compares a Tehran day, as the reader does.
	q, _ = deleteStatement(reader.TableDomain, []cond{{tenant: a, bound: bound}})
	if !strings.Contains(q, "bucket < toDate(toDateTime({b0:UInt32}, 'UTC'), 'Asia/Tehran')") {
		t.Fatalf("agg_domain statement: %s", q)
	}
	// No value of a request is ever in the text: only the closed names and the placeholders.
	if strings.Contains(q, a.String()) {
		t.Fatal("a tenant id is in the statement text")
	}
}

func TestAClearWaitsUntilBothStreamsJudgedPastItsRaise(t *testing.T) {
	tenant := uuid.New()
	raised := night.Add(-time.Hour)
	p := clearPurge(tenant, raised)
	st := &fakeStore{open: []store.PurgeRow{p}, maskOK: true, judged: []store.IngestJudged{
		{Stream: "counters", JudgedFrom: raised.Add(10 * time.Minute)},
		{Stream: "logs", JudgedFrom: raised.Add(4 * time.Minute)}, // one minute short of 5
	}}
	ch := &fakeCH{}
	j := newJanitor(t, st, ch)
	if err := j.Night(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(ch.execs) != 0 || len(st.masks) != 0 {
		t.Fatalf("a clear ran before the logs stream had judged 5 minutes past it: %d statements, %d masks", len(ch.execs), len(st.masks))
	}
	st.judged[1].JudgedFrom = raised.Add(5 * time.Minute)
	if err := j.Night(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, table := range []string{"dns_raw", "counts_5m", "agg_counts", "agg_category", "agg_reason", "agg_geo", "agg_domain"} {
		if n := len(deletesOn(ch, table)); n != 1 {
			t.Fatalf("%s: %d deletes, want 1", table, n)
		}
	}
	if len(st.masks) != 1 || st.masks[0].id != p.ID || !st.masks[0].used.Equal(p.BeforeTS) {
		t.Fatalf("masks = %+v, want the one purge at its before_ts", st.masks)
	}
}

func TestAClearRaisedWhileItRanStaysOpen(t *testing.T) {
	// The store says the before_ts moved (Mask false). That is no error: the row stays and the next night removes the rest.
	st := &fakeStore{open: []store.PurgeRow{clearPurge(uuid.New(), night.Add(-time.Hour))}, maskOK: false}
	if err := newJanitor(t, st, &fakeCH{}).Night(context.Background()); err != nil {
		t.Fatalf("a purge raised meanwhile is an error: %v", err)
	}
}

func TestOnePurgeIsOneConditionOfEveryTable(t *testing.T) {
	a, b := uuid.New(), uuid.New()
	pa, pb := clearPurge(a, night.Add(-time.Hour)), clearPurge(b, night.Add(-2*time.Hour))
	pb.Endpoint = uuid.New()
	st := &fakeStore{open: []store.PurgeRow{pa, pb}, maskOK: true}
	ch := &fakeCH{}
	if err := newJanitor(t, st, ch).Night(context.Background()); err != nil {
		t.Fatal(err)
	}
	// Both tenants' conditions share one statement per table: "100 conditions a statement".
	got := deletesOn(ch, "agg_geo")
	if len(got) != 1 || strings.Count(got[0], "tenant_id = ") != 2 || strings.Count(got[0], "endpoint_id = ") != 1 {
		t.Fatalf("agg_geo: %v", got)
	}
}

func TestAHundredAndOnePurgesOfOneTenantWorkOnHundredAndAnotherTenantStillRuns(t *testing.T) {
	big := uuid.New()
	var open []store.PurgeRow
	for i := 0; i < 101; i++ {
		p := clearPurge(big, night.Add(-time.Duration(i+1)*time.Hour))
		p.Endpoint = uuid.New()
		open = append(open, p)
	}
	other := clearPurge(uuid.New(), night.Add(-time.Minute*20))
	open = append(open, other)
	st := &fakeStore{open: open, maskOK: true}
	ch := &fakeCH{}
	if err := newJanitor(t, st, ch).Night(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(st.masks) != 101 { // 100 of the big tenant and the other tenant's one
		t.Fatalf("masked %d purges, want 101", len(st.masks))
	}
	// 101 conditions of dns_raw are two statements (100 and 1).
	if n := len(deletesOn(ch, "dns_raw")); n != 2 {
		t.Fatalf("dns_raw statements = %d, want 2", n)
	}
}

func TestClearAndAccountPurgesGoBeforeRetention(t *testing.T) {
	tenant := uuid.New()
	ret := store.PurgeRow{Tenant: tenant, ID: uuid.New(), Scope: "raw", Reason: store.PurgeReasonRetention, BeforeTS: night.Add(-7 * 24 * time.Hour), RaisedAt: night.Add(-10 * time.Hour)}
	clr := clearPurge(tenant, night.Add(-time.Hour))
	st := &fakeStore{open: []store.PurgeRow{ret, clr}, maskOK: true, access: map[uuid.UUID]store.PurgeAccess{tenant: {Retention: store.Retention{RawDays: 7, AggMonths: 12}}}}
	if err := newJanitor(t, st, &fakeCH{}).Night(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(st.masks) < 1 || st.masks[0].id != clr.ID {
		t.Fatalf("the clear was not closed first: %+v", st.masks)
	}
}

func TestARetentionPurgeRunsAPartitionOnceWhenItsStartMoved(t *testing.T) {
	tenant := uuid.New()
	access := map[uuid.UUID]store.PurgeAccess{tenant: {Retention: store.Retention{RawDays: 7, AggMonths: 12}}}
	mk := func(applied time.Time) store.PurgeRow {
		return store.PurgeRow{Tenant: tenant, ID: uuid.New(), Scope: "raw", Reason: store.PurgeReasonRetention,
			BeforeTS: night.Add(-7 * 24 * time.Hour), RaisedAt: night.Add(-48 * time.Hour), RedoUntil: night.Add(20 * 24 * time.Hour), AppliedTS: applied}
	}
	// An hour ago the floor was in the same UTC day: nothing to do, but the pass still counts as complete.
	st := &fakeStore{open: []store.PurgeRow{mk(night.Add(-time.Hour))}, access: access, maskOK: true}
	ch := &fakeCH{}
	if err := newJanitor(t, st, ch).Night(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(ch.execs) != 0 {
		t.Fatalf("a retention purge whose partition did not move deleted: %v", ch.execs)
	}
	if len(st.applied) != 1 || len(st.masks) != 0 {
		t.Fatalf("applied=%d masks=%d: the pass should be recorded and the row left open until redo_until", len(st.applied), len(st.masks))
	}
	// A day ago the floor was a day earlier: the start of its partition moved, so dns_raw runs, with the new start as the bound.
	st = &fakeStore{open: []store.PurgeRow{mk(night.Add(-24 * time.Hour))}, access: access, maskOK: true}
	ch = &fakeCH{}
	if err := newJanitor(t, st, ch).Night(context.Background()); err != nil {
		t.Fatal(err)
	}
	if n := len(deletesOn(ch, "dns_raw")); n != 1 || len(ch.execs) != 1 {
		t.Fatalf("statements = %v, want one on dns_raw alone (scope raw)", ch.execs)
	}
	// At redo_until the purge is masked, with before_ts as it was after the pass.
	p := mk(night.Add(-time.Hour))
	p.RedoUntil = night.Add(-time.Minute)
	st = &fakeStore{open: []store.PurgeRow{p}, access: access, maskOK: true}
	if err := newJanitor(t, st, &fakeCH{}).Night(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(st.masks) != 1 {
		t.Fatalf("a retention purge past redo_until was not masked: %+v", st.masks)
	}
}

func TestAPurgeOfATenantThatIsGoneRunsAtItsStoredFloor(t *testing.T) {
	p := store.PurgeRow{Tenant: uuid.New(), ID: uuid.New(), Scope: "all", Reason: store.PurgeReasonRetention, BeforeTS: night.Add(-24 * time.Hour), RaisedAt: night.Add(-48 * time.Hour)}
	st := &fakeStore{open: []store.PurgeRow{p}, maskOK: true} // no access row: the tenant is gone
	ch := &fakeCH{}
	if err := newJanitor(t, st, ch).Night(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(deletesOn(ch, "agg_category")) != 1 {
		t.Fatalf("the purge of a gone tenant did not run: %v", ch.execs)
	}
	// Nothing can write a row of its old TTL class again, so the one pass ends it: it is masked now and not on redo_until, which is up to
	// a year away and would repeat the same DELETE every night (C3-r1-10).
	if len(st.masks) != 1 {
		t.Fatalf("a purge of a gone tenant was not masked after its first pass: %+v", st.masks)
	}
}

func TestAFailingMutationLeavesItsPurgesOpenAndTheOthersGoOn(t *testing.T) {
	tenant := uuid.New()
	all := clearPurge(tenant, night.Add(-time.Hour))
	rawOnly := store.PurgeRow{Tenant: uuid.New(), ID: uuid.New(), Scope: "raw", Reason: store.PurgeReasonRetention, BeforeTS: night.Add(-7 * 24 * time.Hour), RaisedAt: night.Add(-time.Hour), RedoUntil: night.Add(time.Hour)}
	st := &fakeStore{open: []store.PurgeRow{all, rawOnly}, maskOK: true, access: map[uuid.UUID]store.PurgeAccess{rawOnly.Tenant: {Retention: store.Retention{RawDays: 7, AggMonths: 12}}}}
	ch := &fakeCH{failing: map[string]bool{"agg_geo": true}}
	err := newJanitor(t, st, ch).Night(context.Background())
	if err == nil {
		t.Fatal("a failing mutation is not reported")
	}
	for _, m := range st.masks {
		if m.id == all.ID {
			t.Fatal("a purge with a failing table was closed")
		}
	}
	if len(deletesOn(ch, "agg_domain")) != 1 {
		t.Fatal("the tables after the failing one did not run")
	}
	if len(st.applied) != 1 || st.applied[0].id != rawOnly.ID {
		t.Fatalf("the unaffected purge was not worked: %+v", st.applied)
	}
}

func TestADeleteWaitsForTheTableToBeFree(t *testing.T) {
	st := &fakeStore{open: []store.PurgeRow{clearPurge(uuid.New(), night.Add(-time.Hour))}, maskOK: true}
	calls := 0
	ch := &countingCH{fakeCH: &fakeCH{}, until: 3, calls: &calls}
	j, _ := New(Config{Store: st, CH: ch, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Now: func() time.Time { return night }, Poll: time.Millisecond})
	if err := j.Night(context.Background()); err != nil {
		t.Fatal(err)
	}
	if calls < 3 {
		t.Fatalf("the mutation table was looked at %d times, want it polled", calls)
	}
}

type countingCH struct {
	*fakeCH
	until int
	calls *int
}

func (c *countingCH) Mutations(ctx context.Context, table string) (int, bool, error) {
	*c.calls++
	if *c.calls < c.until {
		return 1, false, nil
	}
	return c.fakeCH.Mutations(ctx, table)
}

func TestTheMaskPassRespectsTTLDiskAndBudget(t *testing.T) {
	gib := uint64(1 << 30)
	now := night
	parts := []Part{
		{Table: "agg_category", PartitionID: "12-202511", Bytes: 2 * gib, MinTime: now.AddDate(0, -13, 0), TTLEnd: now.AddDate(0, 0, 10)}, // drops by itself
		{Table: "agg_category", PartitionID: "12-202601", Bytes: 2 * gib, MinTime: now.AddDate(0, -11, 0), TTLEnd: now.AddDate(0, 0, 90)}, // old, ordinary
		{Table: "agg_geo", PartitionID: "90-20261102", Bytes: 2 * gib, MinTime: now.AddDate(0, -1, 0), TTLEnd: now.AddDate(0, 0, 60)},     // new, but a clear's
		{Table: "agg_counts", PartitionID: "12-202612", Bytes: 30 * gib, MinTime: now.AddDate(0, -3, 0), TTLEnd: now.AddDate(0, 0, 200)},  // over the budget
		{Table: "agg_reason", PartitionID: "bad id; DROP", Bytes: gib, MinTime: now.AddDate(0, -2, 0), TTLEnd: now.AddDate(0, 0, 200)},    // not a partition id
		{Table: "dns_raw", PartitionID: "7-20261101", Bytes: gib, MinTime: now.AddDate(0, -2, 0), TTLEnd: now.AddDate(0, 0, 200)},         // not an aggregate
	}
	clr := store.PurgeRow{Tenant: uuid.New(), ID: uuid.New(), Scope: "all", Reason: store.PurgeReasonClear, BeforeTS: now.AddDate(0, 0, -1), RaisedAt: now.AddDate(0, 0, -1)}
	st := &fakeStore{masked: []store.PurgeRow{{Tenant: clr.Tenant, ID: clr.ID, Reason: clr.Reason, BeforeTS: clr.BeforeTS, MaskedAt: clr.BeforeTS}}}
	ch := &fakeCH{parts: parts, disk: Disk{Free: 100 * gib, Total: 200 * gib}}
	j := newJanitor(t, st, ch)
	if err := j.maskPass(context.Background(), now, nil, st.masked); err != nil {
		t.Fatal(err)
	}
	var alters []string
	for _, q := range ch.execs {
		if strings.HasPrefix(q, "ALTER TABLE") {
			alters = append(alters, q)
		}
	}
	// Both ordinary partitions under the clear's floor (a day ago) are before it; agg_geo's min_time is a month ago and so are the
	// others, all "of the clear", and so the order is by age: the oldest first.
	want := []string{
		"ALTER TABLE ctrlz.agg_category APPLY DELETED MASK IN PARTITION ID '12-202601'",
		"ALTER TABLE ctrlz.agg_geo APPLY DELETED MASK IN PARTITION ID '90-20261102'",
	}
	if fmt.Sprint(alters) != fmt.Sprint(want) {
		t.Fatalf("alters:\n got %v\nwant %v", alters, want)
	}

	// A disk that would be under 20 percent free with the copy takes none.
	ch = &fakeCH{parts: parts, disk: Disk{Free: 41 * gib, Total: 200 * gib}}
	if err := newJanitor(t, st, ch).maskPass(context.Background(), now, nil, nil); err != nil {
		t.Fatal(err)
	}
	if len(ch.execs) != 0 {
		t.Fatalf("a disk with 41 of 200 GiB free took a copy of 2 GiB: %v", ch.execs)
	}
}

func TestAPurgeIsDoneAfter31DaysWhenNoOlderMaskedPartIsLeft(t *testing.T) {
	maskedAt := night.AddDate(0, 0, -32)
	p := store.PurgeRow{Tenant: uuid.New(), ID: uuid.New(), Reason: store.PurgeReasonClear, MaskedAt: maskedAt}
	young := store.PurgeRow{Tenant: uuid.New(), ID: uuid.New(), Reason: store.PurgeReasonClear, MaskedAt: night.AddDate(0, 0, -5)}
	st := &fakeStore{}
	ch := &fakeCH{parts: []Part{{Table: "agg_geo", PartitionID: "90-1", MaskedModified: maskedAt.Add(time.Hour)}}} // newer than the purge
	j := newJanitor(t, st, ch)
	if err := j.donePass(context.Background(), night, []store.PurgeRow{p, young}); err != nil {
		t.Fatal(err)
	}
	if len(st.done) != 1 || st.done[0] != p.ID {
		t.Fatalf("done = %v, want the old purge only", st.done)
	}
	st = &fakeStore{}
	ch = &fakeCH{parts: []Part{{Table: "agg_geo", PartitionID: "90-1", MaskedModified: maskedAt.Add(-time.Hour)}}} // a masked part from before it
	if err := newJanitor(t, st, ch).donePass(context.Background(), night, []store.PurgeRow{p}); err != nil {
		t.Fatal(err)
	}
	if len(st.done) != 0 {
		t.Fatal("a purge was done while an older masked partition is left")
	}
}

func TestBacklogRaisesAfter35Days(t *testing.T) {
	old := store.PurgeRow{ID: uuid.New(), Reason: store.PurgeReasonClear, RaisedAt: night.AddDate(0, 0, -36)}
	stuck := store.PurgeRow{ID: uuid.New(), Reason: store.PurgeReasonRetention, RaisedAt: night.AddDate(0, 0, -200), AppliedTS: night.AddDate(0, 0, -36)}
	never := store.PurgeRow{ID: uuid.New(), Reason: store.PurgeReasonRetention, RaisedAt: night.AddDate(0, 0, -36)}
	// The store decides which purges are late (SQL, tested at the store); the job asks with the cutoff of 35 days and raises one alert
	// for each that comes back, whatever else the night read.
	st := &fakeStore{stale: []store.PurgeRow{old, stuck, never}}
	newJanitor(t, st, &fakeCH{}).backlog(context.Background(), night)
	if !st.staleBefore.Equal(night.Add(-backlogAfter)) {
		t.Fatalf("the backlog was read with the cutoff %s, want 35 days before the night", st.staleBefore)
	}
	got := map[uuid.UUID]bool{}
	for _, a := range st.alerts {
		if a.kind != AlertPurgeBacklog {
			t.Fatalf("kind %q", a.kind)
		}
		got[a.id] = true
	}
	if !got[old.ID] || !got[stuck.ID] || !got[never.ID] || len(got) != 3 {
		t.Fatalf("alerts = %v", got)
	}
}

func TestTheWindowIs0200To0600InTehran(t *testing.T) {
	for _, c := range []struct {
		utc  time.Time
		want bool
	}{
		{time.Date(2026, 12, 4, 22, 29, 0, 0, time.UTC), false}, // 01:59
		{time.Date(2026, 12, 4, 22, 30, 0, 0, time.UTC), true},  // 02:00
		{time.Date(2026, 12, 5, 2, 29, 0, 0, time.UTC), true},   // 05:59
		{time.Date(2026, 12, 5, 2, 30, 0, 0, time.UTC), false},  // 06:00
	} {
		if _, _, in := nightWindow(c.utc); in != c.want {
			t.Errorf("%s: in = %v, want %v", c.utc, in, c.want)
		}
	}
}

// ---- Delete Account ------------------------------------------------------------------------------------------------------------

func TestTheAccountStepsRunInOrderAndEachWaitsForItsTurn(t *testing.T) {
	a, b, c, d := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	st := &fakeStore{deleting: []store.DeletingTenant{
		{ID: a},                                 // (a): no sequence yet
		{ID: b, HasPurgeSeq: true, PurgeSeq: 5}, // sequence set, a day not passed
		{ID: c, HasPurgeSeq: true, PurgeSeq: 5, Aged: true, Applied: true, DeleteAnalytics: true},  // ready
		{ID: d, HasPurgeSeq: true, PurgeSeq: 5, Aged: true, Applied: true, DeleteAnalytics: false}, // ready, kept analytics
	}}
	j := newJanitor(t, st, nil)
	if err := j.AccountStep(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(st.seqSet) != 1 || st.seqSet[0] != a {
		t.Fatalf("seqSet = %v", st.seqSet)
	}
	if fmt.Sprint(st.purged) != fmt.Sprint([]uuid.UUID{c, d}) && fmt.Sprint(st.purged) != fmt.Sprint([]uuid.UUID{d, c}) {
		t.Fatalf("purged = %v, want c and d", st.purged)
	}
	if len(st.accountOpen) != 1 || st.accountOpen[0] != c {
		t.Fatalf("accountOpen = %v: only the tenant that did not keep its analytics opens an account purge", st.accountOpen)
	}
	if !st.accountUntil.Equal(night.Add(24 * time.Hour)) {
		t.Fatalf("before_ts = %s, want a day ahead", st.accountUntil)
	}
}

func TestANodeThatNeverAppliesHoldsTheAccountForADayAndNoLonger(t *testing.T) {
	id := uuid.New()
	st := &fakeStore{deleting: []store.DeletingTenant{{ID: id, HasPurgeSeq: true, PurgeSeq: 5, Aged: true, Applied: false}}}
	clock := night
	j, _ := New(Config{Store: st, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Now: func() time.Time { return clock }})
	if err := j.AccountStep(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(st.purged) != 0 {
		t.Fatal("purged while an active node had not applied the sequence")
	}
	clock = night.Add(23 * time.Hour)
	_ = j.AccountStep(context.Background())
	if len(st.purged) != 0 {
		t.Fatal("purged before the day after the sequence was seen")
	}
	clock = night.Add(24 * time.Hour)
	_ = j.AccountStep(context.Background())
	if len(st.purged) != 1 {
		t.Fatal("a node that never applies held the account for more than a day")
	}
}

func TestAHeldAccountStaysAndRaisesAnAlert(t *testing.T) {
	id := uuid.New()
	st := &fakeStore{
		deleting:   []store.DeletingTenant{{ID: id, HasPurgeSeq: true, PurgeSeq: 5, Aged: true, Applied: true, DeleteAnalytics: true}},
		heldTenant: map[uuid.UUID]bool{id: true},
	}
	if err := newJanitor(t, st, nil).AccountStep(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(st.purged) != 0 || len(st.alerts) != 1 || st.alerts[0].kind != AlertAccountPurgeHeld || st.alerts[0].id != id {
		t.Fatalf("purged=%v alerts=%v", st.purged, st.alerts)
	}
}

func TestTheAlertKeysAreClosedAndDistinct(t *testing.T) {
	id := uuid.New()
	a, b := alertKey(AlertPurgeBacklog, id), alertKey(AlertAccountPurgeHeld, id)
	if a.String() == "" || b.String() == "" || a.String() == b.String() {
		t.Fatalf("keys %q %q", a.String(), b.String())
	}
	if alertKey(AlertKind("other"), id).String() != "" {
		t.Fatal("an alert kind off the list made a key")
	}
}

// A held account asks for its account purge at every run: whether one is opened is the store's decision (once for each ending of the account,
// store.TestAccountPurgeOpensOncePerEndingAndAgainAfterTheSweep), because a process that remembered the hold would not open the purge again
// after the 30-day sweep removed it during a hold longer than that (P7B2F-r2-2). The purge goes through when the admin ends the hold.
func TestAHeldAccountAsksForItsPurgeAtEveryRunAndIsPurgedWhenTheHoldEnds(t *testing.T) {
	id := uuid.New()
	st := &fakeStore{
		deleting:   []store.DeletingTenant{{ID: id, HasPurgeSeq: true, PurgeSeq: 5, Aged: true, Applied: true, DeleteAnalytics: true}},
		heldTenant: map[uuid.UUID]bool{id: true},
	}
	j := newJanitor(t, st, nil)
	for i := 0; i < 3; i++ {
		if err := j.AccountStep(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if len(st.accountOpen) != 3 || len(st.purged) != 0 {
		t.Fatalf("a held account asked %d times in three runs (want 3) and was purged %v", len(st.accountOpen), st.purged)
	}
	st.heldTenant = nil
	if err := j.AccountStep(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(st.purged) != 1 {
		t.Fatalf("purged = %v after the hold ended", st.purged)
	}
}

func lease(t *testing.T, st *fakeStore) *Janitor {
	t.Helper()
	j, err := New(Config{Store: st, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Now: func() time.Time { return night }, Tick: 20 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	return j
}

// A night runs for hours and its lease lasts twenty minutes: the lease is renewed while the job runs, so a second process finds it
// taken (C3-r1-2).
func TestTheLeaseIsRenewedWhileTheNightRuns(t *testing.T) {
	var once sync.Once
	renewed := make(chan struct{})
	// The run ends when the take and two renewals have been seen: the condition, not a stretch of time.
	st := &fakeStore{onLease: func(n int) {
		if n >= 3 {
			once.Do(func() { close(renewed) })
		}
	}}
	j := lease(t, st)
	j.attempt(context.Background(), jobNight, func(context.Context) time.Time {
		select {
		case <-renewed:
		case <-time.After(10 * time.Second):
			t.Fatal("the lease was not renewed twice while the job ran")
		}
		return time.Time{}
	})
	st.mu.Lock()
	defer st.mu.Unlock()
	if len(st.leases) < 3 {
		t.Fatalf("%d lease calls over five periods of the job, want the take and at least two renewals", len(st.leases))
	}
	for _, c := range st.leases {
		if c.name != string(jobNight) {
			t.Fatalf("lease call for %q", c.name)
		}
	}
}

// A lease another process took ends the run: two nights on the same tables would issue the same mutations twice.
func TestAJobStopsWhenItsLeaseIsTaken(t *testing.T) {
	st := &fakeStore{leaseOK: func(call int) bool { return call < 2 }} // the take succeeds, the first renewal finds another holder
	j := lease(t, st)
	j.attempt(context.Background(), jobNight, func(ctx context.Context) time.Time {
		select {
		case <-ctx.Done():
		case <-time.After(10 * time.Second):
			t.Fatal("the run was not cancelled when the lease was lost")
		}
		return time.Time{}
	})
}

// A night that finished cleanly keeps its lease to the end of its window, so a second process whose memory has not seen the night
// finish does not run it again.
func TestACleanNightKeepsItsLeaseToTheEndOfTheWindow(t *testing.T) {
	st := &fakeStore{}
	j := lease(t, st)
	_, end, _ := nightWindow(night)
	j.attempt(context.Background(), jobNight, func(context.Context) time.Time { return end })
	st.mu.Lock()
	defer st.mu.Unlock()
	last := st.leases[len(st.leases)-1]
	if want := int(end.Sub(night) / time.Second); last.secs < want || last.secs > want+2 {
		t.Fatalf("the last lease call asks for %d s, want the %d s to the end of the window", last.secs, want)
	}
}

func TestOnlyTheTwoJobsAreNamed(t *testing.T) {
	if !jobNight.Valid() || !jobAccount.Valid() || jobName("other").Valid() || jobName("").Valid() {
		t.Fatal("jobName.Valid is not the membership of the two jobs")
	}
}

// The take of the next tick would set the expiry to twenty minutes from now and cut the hold of a clean night short, so a second
// process with an empty memory could run the night again inside the window (C3-r2-1, C3-r2-3). The tick takes nothing while the hold
// lasts, and takes again when it is over.
func TestTheNextTickAfterACleanNightDoesNotShortenItsLease(t *testing.T) {
	st := &fakeStore{}
	clock := night
	j, err := New(Config{Store: st, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Now: func() time.Time { return clock }, Tick: 20 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	_, end, _ := nightWindow(night)
	j.attempt(context.Background(), jobNight, func(context.Context) time.Time { return end })
	calls := func() int {
		st.mu.Lock()
		defer st.mu.Unlock()
		return len(st.leases)
	}
	held := calls()
	ran := false
	clock = night.Add(10 * time.Minute)
	j.attempt(context.Background(), jobNight, func(context.Context) time.Time { ran = true; return time.Time{} })
	if calls() != held || ran {
		t.Fatalf("the tick inside the hold made %d lease calls (ran=%v); it must take nothing", calls()-held, ran)
	}
	clock = end.Add(time.Second)
	j.attempt(context.Background(), jobNight, func(context.Context) time.Time { ran = true; return time.Time{} })
	if calls() == held || !ran {
		t.Fatal("the tick after the hold did not take the lease again")
	}
}

// P7B2F: step (b) of the erasure record is stamped for an account whose purge is due, and for one that is held too (it has passed the step
// even when the purge is refused); an account that is not ready is not stamped.
func TestTheNodesStepOfTheErasureRecordIsStampedWhenItsTurnComes(t *testing.T) {
	waiting, ready, held := uuid.New(), uuid.New(), uuid.New()
	st := &fakeStore{
		deleting: []store.DeletingTenant{
			{ID: waiting, HasPurgeSeq: true, PurgeSeq: 5, Aged: true, Applied: false},
			{ID: ready, HasPurgeSeq: true, PurgeSeq: 5, Aged: true, Applied: true},
			{ID: held, HasPurgeSeq: true, PurgeSeq: 5, Aged: true, Applied: true},
		},
		heldTenant: map[uuid.UUID]bool{held: true},
	}
	if err := newJanitor(t, st, nil).AccountStep(context.Background()); err != nil {
		t.Fatal(err)
	}
	got := map[uuid.UUID]bool{}
	for _, id := range st.nodesCleared {
		got[id] = true
	}
	if got[waiting] || !got[ready] || !got[held] {
		t.Fatalf("stamped %v: want the ready and the held account, not the one a node has not caught up to", st.nodesCleared)
	}
}

// P7B2F: an erasure still open 40 days after its request raises erasure_overdue by its own id, and the analytics pass runs on every tick
// with the clock of the janitor.
func TestAnOverdueErasureRaisesItsAlertByItsOwnID(t *testing.T) {
	a, b := uuid.New(), uuid.New()
	st := &fakeStore{overdue: []uuid.UUID{a, b}}
	if err := newJanitor(t, st, nil).ErasureStep(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(st.alerts) != 2 {
		t.Fatalf("alerts = %v, want one for each overdue erasure", st.alerts)
	}
	for _, al := range st.alerts {
		if al.kind != AlertErasureOverdue || (al.id != a && al.id != b) {
			t.Fatalf("alert %+v", al)
		}
	}
	if len(st.analyticsAt) != 1 || !st.analyticsAt[0].Equal(night) {
		t.Fatalf("the analytics pass ran at %v, want once at the clock of the janitor", st.analyticsAt)
	}
	if k := alertKey(AlertErasureOverdue, a); k.String() == "" || k.String() == alertKey(AlertErasureOverdue, b).String() {
		t.Fatalf("the key of an erasure alert is %q", k.String())
	}
}

// P7B2F-r1-1: the alert comes once for each erasure. An admin's acknowledgement closes the alert in the database, where the worker cannot
// look, so the memory is the erasure's own stamp: a second run finds nothing to raise however long the erasure stays open.
func TestAnOverdueErasureRaisesItsAlertOnlyOnce(t *testing.T) {
	a := uuid.New()
	st := &fakeStore{overdue: []uuid.UUID{a}}
	j := newJanitor(t, st, nil)
	for i := 0; i < 3; i++ {
		if err := j.ErasureStep(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if len(st.alerts) != 1 || st.alerts[0].id != a {
		t.Fatalf("alerts = %v after three runs, want the one", st.alerts)
	}
}
