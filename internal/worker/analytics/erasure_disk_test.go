package analytics

// When an erasure is called done (7.3, T407-admin-C1): the nights of a month and more, on a clock that moves, over a store whose rows
// change as the real ones do and a ClickHouse that keeps a delete mask until a rewrite takes it off.

import (
	"context"
	"io"
	"log/slog"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// nightStore is fakeStore whose purges move: open to masked to done, with applied_ts, and whose backlog is judged by the rule of 7.3.
type nightStore struct {
	*fakeStore
	rows map[uuid.UUID]*store.PurgeRow
}

func (s *nightStore) add(p store.PurgeRow) uuid.UUID { s.rows[p.ID] = &p; return p.ID }

func (s *nightStore) list(want func(store.PurgeRow) bool) (out []store.PurgeRow) {
	for _, p := range s.rows {
		if want(*p) {
			out = append(out, *p)
		}
	}
	sort.Slice(out, func(a, b int) bool { return out[a].RaisedAt.Before(out[b].RaisedAt) })
	return out
}

func (s *nightStore) OpenPurges(context.Context, int) ([]store.PurgeRow, error) {
	return s.list(func(p store.PurgeRow) bool { return p.MaskedAt.IsZero() }), nil
}

func (s *nightStore) MaskedPurges(context.Context, int) ([]store.PurgeRow, error) {
	return s.list(func(p store.PurgeRow) bool { return !p.MaskedAt.IsZero() && p.DoneAt.IsZero() }), nil
}

func (s *nightStore) DuePurges(_ context.Context, cutoff time.Time, _ int) ([]store.PurgeRow, error) {
	return s.list(func(p store.PurgeRow) bool {
		return !p.MaskedAt.IsZero() && p.DoneAt.IsZero() && !p.MaskedAt.After(cutoff)
	}), nil
}

func (s *nightStore) StalePurges(_ context.Context, before time.Time, _ int) ([]store.PurgeRow, error) {
	return s.list(func(p store.PurgeRow) bool { return p.DoneAt.IsZero() && p.RaisedAt.Before(before) }), nil
}

// Mask and Done are keyed by tenant and id, as their statements are.
func (s *nightStore) row(tenant, id uuid.UUID) *store.PurgeRow {
	if p := s.rows[id]; p != nil && p.Tenant == tenant {
		return p
	}
	return &store.PurgeRow{}
}

func (s *nightStore) Mask(_ context.Context, tenant, id uuid.UUID, at, _ time.Time) (bool, error) {
	s.row(tenant, id).MaskedAt = at
	return true, nil
}

func (s *nightStore) Settle(_ context.Context, maskedBy, at time.Time) error {
	for _, p := range s.rows {
		if p.Reason != store.PurgeReasonRetention && !p.MaskedAt.IsZero() && !p.MaskedAt.After(maskedBy) && p.DoneAt.IsZero() && p.AppliedTS.IsZero() {
			p.AppliedTS = at
		}
	}
	return nil
}

func (s *nightStore) Done(_ context.Context, tenant, id uuid.UUID, at time.Time) error {
	s.row(tenant, id).DoneAt = at
	return nil
}

// ledgerCH holds one partition of each aggregate table. A DELETE leaves a mask in it and, as a mutation of the whole table does, gives
// its parts the time of the DELETE; APPLY DELETED MASK takes the mask off.
type ledgerCH struct {
	*fakeCH
	now    func() time.Time
	masked map[string]time.Time // table -> modification_time of its masked parts
	keys   map[string]string    // table -> the partition id it holds
}

// longKeys are partitions that drop long after the nights of these tests.
func longKeys() map[string]string {
	return map[string]string{"agg_counts": "12-202610", "agg_category": "12-202610", "agg_reason": "90-20261228",
		"agg_geo": "90-20261228", "agg_domain": "90-20261228"}
}

func (c *ledgerCH) Exec(ctx context.Context, q string, a ...any) error {
	for _, t := range []string{"agg_counts", "agg_category", "agg_reason", "agg_geo", "agg_domain"} {
		if strings.HasPrefix(q, "DELETE FROM ctrlz."+t+" ") {
			c.masked[t] = c.now()
		}
		if strings.HasPrefix(q, "ALTER TABLE ctrlz."+t+" ") {
			delete(c.masked, t)
		}
	}
	return c.fakeCH.Exec(ctx, q, a...)
}

func (c *ledgerCH) MaskedParts(context.Context) (out []Part, _ error) {
	for t, mod := range c.masked {
		out = append(out, Part{Table: t, PartitionID: c.keys[t], Bytes: 1 << 30, MinTime: night.AddDate(0, -11, 0), MaskedModified: mod})
	}
	return out, nil
}

type ledger struct {
	t  *testing.T
	st *nightStore
	ch *ledgerCH
	j  *Janitor
	at time.Time
}

func newLedger(t *testing.T) *ledger {
	t.Helper()
	l := &ledger{t: t, st: &nightStore{fakeStore: &fakeStore{}, rows: map[uuid.UUID]*store.PurgeRow{}}, at: night}
	// Every look at the clock is a second later, so what happens in a night happens after its start.
	now := func() time.Time { l.at = l.at.Add(time.Second); return l.at }
	l.ch = &ledgerCH{fakeCH: &fakeCH{disk: Disk{Free: 1 << 30, Total: 200 << 30}}, now: now, masked: map[string]time.Time{}, keys: longKeys()}
	j, err := New(Config{Store: l.st, CH: l.ch, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Now: now, Poll: time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	l.j = j
	return l
}

// run runs the night of day d.
func (l *ledger) run(d int) {
	l.t.Helper()
	l.at = night.AddDate(0, 0, d)
	if err := l.j.Night(context.Background()); err != nil {
		l.t.Fatalf("the night of day %d: %v", d, err)
	}
}

func (l *ledger) freeDisk() { l.ch.disk = Disk{Free: 150 << 30, Total: 200 << 30} }
func (l *ledger) backlogOf(id uuid.UUID) bool {
	for _, a := range l.st.alerts {
		if a == (alertCall{AlertPurgeBacklog, id}) {
			return true
		}
	}
	return false
}

// A disk too full to rewrite holds the partitions that hold the erased account's counters. The purge is not done at day 31 or 32, although
// a second tenant's DELETE on day 10 gave those partitions a newer modification_time, and purge_backlog is raised at day 35. Once the
// disk has room the night rewrites them, and both purges are done 31 days after that night and no earlier.
//
// Mutations it catches: masked_at taken before the DELETE (the first check); done counted from masked_at, with the parts' own times as
// the only guard (done on day 31, the DELETE of day 10 having made every part look newer); maskPass calling a night clean that left a
// partition for the disk (done on day 31); applied_ts written again by each clean night (never done); done counted from the night before
// the rewrite, or the record of the clean night missing the second tenant's purge.
func TestAnErasureIsDoneOnlyAfterTheRowsAreOffTheDisk(t *testing.T) {
	l := newLedger(t)
	a := l.st.add(store.PurgeRow{Tenant: uuid.New(), ID: uuid.New(), Scope: "all", Reason: store.PurgeReasonAccount,
		BeforeTS: night.Add(time.Hour), RaisedAt: night.Add(-time.Hour)})
	l.run(0)
	p := l.st.rows[a]
	if p.MaskedAt.IsZero() {
		t.Fatal("the account purge was not masked")
	}
	for table, mod := range l.ch.masked {
		if p.MaskedAt.Before(mod) {
			t.Fatalf("masked_at %v is before the DELETE on %s at %v: its own parts read as rows of a later purge", p.MaskedAt, table, mod)
		}
	}
	for d := 1; d <= 9; d++ {
		l.run(d)
	}
	b := l.st.add(clearPurge(uuid.New(), night.AddDate(0, 0, 10).Add(-time.Hour)))
	for d := 10; d <= 32; d++ {
		l.run(d)
		if !l.st.rows[a].DoneAt.IsZero() {
			t.Fatalf("done on day %d with the counters still on the disk", d)
		}
	}
	if l.backlogOf(a) {
		t.Fatal("purge_backlog before day 35")
	}
	for d := 33; d <= 36; d++ {
		l.run(d)
	}
	if !l.backlogOf(a) {
		t.Error("no purge_backlog for an account purge that is not done after 35 days")
	}
	if !l.st.rows[a].AppliedTS.IsZero() || !l.st.rows[a].DoneAt.IsZero() {
		t.Fatalf("a night that left partitions was counted: %+v", l.st.rows[a])
	}

	l.freeDisk()
	l.run(40)
	clean := l.st.rows[a].AppliedTS
	if clean.IsZero() || l.st.rows[b].AppliedTS.IsZero() {
		t.Fatalf("the night that rewrote everything is not recorded: account %+v, clear %+v", l.st.rows[a], l.st.rows[b])
	}
	for d := 41; d <= 70; d++ {
		l.run(d)
	}
	if !l.st.rows[a].AppliedTS.Equal(clean) {
		t.Errorf("applied_ts moved from %v to %v with a later clean night", clean, l.st.rows[a].AppliedTS)
	}
	if !l.st.rows[a].DoneAt.IsZero() || !l.st.rows[b].DoneAt.IsZero() {
		t.Fatal("done before 31 days had passed since the rewrite")
	}
	l.run(72)
	if l.st.rows[a].DoneAt.IsZero() || l.st.rows[b].DoneAt.IsZero() {
		t.Errorf("not done 32 days after the night that rewrote everything: account %+v, clear %+v", l.st.rows[a], l.st.rows[b])
	}
}

// With one month of retention the partition of the month that is still open holds rows that expire within 31 days, and drops only 31 days
// after the month ends: it still receives rows. The night rewrites it, so the erasure is done only with its rows off the disk, and no
// backlog is raised on a healthy server, whether or not another tenant's Clear touches the table in between.
//
// Mutations it catches: the drop of a partition judged from its start, or from the rows present and not from its period's end (no rewrite
// on the first night; done with the mask still there after another tenant's DELETE, purge_backlog without one).
func TestAnOpenMonthIsRewrittenAndNotLeftToItsTTL(t *testing.T) {
	const april9 = 126 // days after night: 9 April 2027
	for name, otherTenant := range map[string]bool{"alone": false, "with another tenant's Clear": true} {
		t.Run(name, func(t *testing.T) {
			l := newLedger(t)
			l.freeDisk()
			l.ch.keys = map[string]string{"agg_counts": "1-202704", "agg_category": "1-202704", "agg_reason": "30-20270405",
				"agg_geo": "30-20270405", "agg_domain": "30-20270405"}
			raised := night.AddDate(0, 0, april9).Add(-time.Hour)
			a := l.st.add(store.PurgeRow{Tenant: uuid.New(), ID: uuid.New(), Scope: "all", Reason: store.PurgeReasonAccount,
				BeforeTS: raised, RaisedAt: raised})
			l.run(april9)
			for _, table := range []string{"agg_counts", "agg_category"} {
				if _, still := l.ch.masked[table]; still {
					t.Fatalf("the open month of %s was left to its TTL with the erased rows in it", table)
				}
			}
			for d := april9 + 1; d <= april9+33; d++ {
				if otherTenant && d == april9+10 {
					l.st.add(clearPurge(uuid.New(), night.AddDate(0, 0, d).Add(-time.Hour)))
				}
				l.run(d)
				if !l.st.rows[a].DoneAt.IsZero() && len(l.ch.masked) > 0 {
					// The weekly partition has dropped by now; only the months matter.
					for _, table := range []string{"agg_counts", "agg_category"} {
						if _, still := l.ch.masked[table]; still {
							t.Fatalf("done on day %d with rows masked in the open month of %s", d-april9, table)
						}
					}
				}
			}
			if l.st.rows[a].DoneAt.IsZero() {
				t.Error("not done 33 days after the night that rewrote everything")
			}
			if l.backlogOf(a) {
				t.Error("purge_backlog on a healthy server")
			}
		})
	}
}

// The time a partition drops by is the end of its month or week plus its TTL, whatever rows it holds.
//
// Mutations it catches: the period's start used for its end; a month's TTL counted in days; a key of another form read as a time.
func TestAPartitionDropsByTheEndOfItsPeriodPlusItsTTL(t *testing.T) {
	day := func(y int, m time.Month, d int) time.Time { return time.Date(y, m, d, 0, 0, 0, 0, time.UTC) }
	for _, c := range []struct {
		table, id string
		want      time.Time // zero: not of the form
	}{
		{"agg_counts", "1-202704", day(2027, 6, 2)},
		{"agg_category", "12-202612", day(2028, 1, 2)},
		{"agg_reason", "30-20270405", day(2027, 5, 13)},
		{"agg_geo", "90-20261102", day(2027, 2, 8)},
		{"agg_domain", "30-20270405", day(2027, 5, 13)},
		{"agg_counts", "30-20270405", time.Time{}},
		{"agg_reason", "1-202704", time.Time{}},
		{"agg_counts", "202704", time.Time{}},
		{"dns_raw", "7-20261101", time.Time{}},
		{"agg_counts", "bad id", time.Time{}},
	} {
		got, ok := DropsBy(c.table, c.id)
		if ok == c.want.IsZero() || !got.Equal(c.want) {
			t.Errorf("%s %q: %v %v, want %v", c.table, c.id, got, ok, c.want)
		}
	}
}

// Only a night that left no masked partition for a reason other than its TTL lets the 31 days begin.
//
// Mutations it catches: any one of the reasons not counted as left.
func TestOnlyANightThatLeftNothingIsClean(t *testing.T) {
	gib := uint64(1 << 30)
	part := Part{Table: "agg_counts", PartitionID: "12-202601", Bytes: gib, MinTime: night.AddDate(0, -11, 0)}
	big, odd, dying := part, part, part
	big.Bytes = 30 * gib
	odd.PartitionID = "bad id"
	dying.PartitionID = "12-202511" // November 2025 with 12 months: gone on 2 December 2026
	room := Disk{Free: 150 * gib, Total: 200 * gib}
	for _, c := range []struct {
		name  string
		ch    *fakeCH
		stuck givenUp
		clean bool
	}{
		{"nothing masked", &fakeCH{disk: room}, givenUp{}, true},
		{"rewritten", &fakeCH{parts: []Part{part}, disk: room}, givenUp{}, true},
		{"left to its TTL", &fakeCH{parts: []Part{dying}, disk: room}, givenUp{}, true},
		{"over the budget", &fakeCH{parts: []Part{big}, disk: room}, givenUp{}, false},
		{"no room on the disk", &fakeCH{parts: []Part{part}, disk: Disk{Free: gib, Total: 200 * gib}}, givenUp{}, false},
		{"a table given up", &fakeCH{parts: []Part{part}, disk: room}, givenUp{"agg_counts": true}, false},
		{"a refused rewrite", &fakeCH{parts: []Part{part}, disk: room, execFail: map[string]bool{"agg_counts": true}}, givenUp{}, false},
		{"a failing mutation", &fakeCH{parts: []Part{part}, disk: room, failing: map[string]bool{"agg_counts": true}}, givenUp{}, false},
		{"an id that is not one", &fakeCH{parts: []Part{odd}, disk: room}, givenUp{}, false},
	} {
		clean, _ := newJanitor(t, &fakeStore{}, c.ch).maskPass(context.Background(), night, nil, nil, c.stuck)
		if clean != c.clean {
			t.Errorf("%s: clean = %v, want %v", c.name, clean, c.clean)
		}
	}
	ended, cancel := context.WithCancel(context.Background())
	cancel()
	if clean, _ := newJanitor(t, &fakeStore{}, &fakeCH{parts: []Part{part}, disk: room}).maskPass(ended, night, nil, nil, givenUp{}); clean {
		t.Error("a window that ended before the rewrite is called clean")
	}
}
