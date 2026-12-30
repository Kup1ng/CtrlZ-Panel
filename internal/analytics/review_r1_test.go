package analytics

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	chdriver "github.com/ClickHouse/clickhouse-go/v2/lib/driver"
	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/admission"
)

// scopeAt makes a Scope whose own clock and Access are at now, so that the raw retention cut is at a chosen instant.
func scopeAt(t *testing.T, now time.Time, conn Conn, adm *admission.Analytics, deadline time.Duration) (*Scope, *fakeDir) {
	t.Helper()
	dir := newDir()
	dir.access.Now = now
	if adm == nil {
		adm = admission.NewAnalytics(admission.AnalyticsConfig{})
	}
	r, err := New(Config{Conn: conn, Dir: dir, Adm: adm, Now: func() time.Time { return now }, Deadline: deadline})
	if err != nil {
		t.Fatal(err)
	}
	return r.Open(context.Background(), tenA, dir.access), dir
}

// A series over a raw-only range that was cut to the retention places its points on the keys the statement returns: the edges of
// the step, not of 30 minutes (B3-r1-1).
func TestSeriesOfACutRangeUsesTheKeysOfTheStatement(t *testing.T) {
	// 13:30 UTC: the raw retention starts at 13:30 seven days before, which is not an edge of 3 hours or of a day.
	now := time.Date(2026, 12, 3, 13, 30, 0, 0, time.UTC)
	for _, tc := range []struct {
		name string
		span time.Duration
		step Step
	}{
		{"30 days is a 3 hour step", 30 * 24 * time.Hour, Step3h},
		{"90 days is a day step", 90 * 24 * time.Hour, StepDay},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var firstKey uint32
			conn := scripted(func(r recorded) [][]any {
				if !strings.Contains(r.sql, "AS t,") {
					return nil
				}
				// The statement answers with the key the test names.
				return [][]any{{firstKey, 7, 0, 0}}
			})
			s, _ := scopeAt(t, now, conn, nil, 0)
			f := Filters{Domain: "x.example"}
			probe, err := s.Series(context.Background(), Range{From: now.Add(-tc.span), To: now}, f)
			if err != nil {
				t.Fatal(err)
			}
			if probe.Range.Step != tc.step {
				t.Fatalf("step %v, want %v", probe.Range.Step, tc.step)
			}
			if len(probe.Points) == 0 {
				t.Fatal("no points")
			}
			// Every point of the cut range is an edge of the step: that is where the SQL keys fall.
			for _, p := range probe.Points {
				if tc.step == Step3h && (p.T.Unix()%(3*3600) != 0) {
					t.Fatalf("point %v is not an edge of 3 hours", p.T)
				}
				if tc.step == StepDay && !startOfDay(p.T, probe.Range.TZ).Equal(p.T) {
					t.Fatalf("point %v is not the start of a day of %v", p.T, probe.Range.TZ)
				}
			}
			// And a row at the second point is found on it.
			firstKey = uint32(probe.Points[1].T.Unix())
			conn.reset()
			got, err := s.Series(context.Background(), Range{From: now.Add(-tc.span), To: now}, f)
			if err != nil {
				t.Fatal(err)
			}
			var sum uint64
			for _, p := range got.Points {
				sum += p.Block
			}
			if sum != 7 || got.Points[1].Block != 7 {
				t.Errorf("the row of the key %d was not found on a point: %+v", firstKey, got.Points[:3])
			}
			if !got.Range.From.After(now.Add(-7 * 24 * time.Hour).Add(-time.Second)) {
				t.Errorf("the range was not cut to the retention: %v", got.Range.From)
			}
		})
	}
}

// A destination filter alone, over a range past the raw retention, fits the five statements of 6.1: the counters go to the raw
// log with a cut range, the home widget keeps the geography rollup, and both take one share of raw rows (B3-r1-2, B3-r1-11).
func TestDestinationOnlyFilterOverALongRangeFitsFiveStatements(t *testing.T) {
	for _, f := range []Filters{{DestinationCountry: "US"}, {DestinationASN: 2}} {
		conn := &fakeConn{}
		s := scopeFor(t, tenA, conn, newDir())
		sum, err := s.Summary(context.Background(), Range{From: testNow.Add(-30 * 24 * time.Hour), To: testNow}, f)
		if err != nil {
			t.Fatalf("%+v: %v", f, err)
		}
		checkStatements(t, "Summary", conn, tenA, maxStatements)
		if !contains(sum.Coverage.Reasons, ReasonRawOnly) {
			t.Errorf("the counters do not say raw_only: %v", sum.Coverage.Reasons)
		}
	}
}

// A list over 30 minute rollups takes the bucket that holds From at a five minute step, so it is not a bucket short of the
// counters (B3-r1-3).
func TestFiveMinuteStepWidensToTheBucketsOfAThirtyMinuteTable(t *testing.T) {
	from, to := time.Date(2026, 12, 3, 12, 5, 0, 0, time.UTC), time.Date(2026, 12, 3, 13, 5, 0, 0, time.UTC)
	for _, tb := range []Table{TableCategory, TableReason, TableGeo, TableDomain} {
		lo, hi := bucketBounds(from, to, Step5m, tb)
		if !lo.Equal(time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)) || !hi.Equal(time.Date(2026, 12, 3, 13, 30, 0, 0, time.UTC)) {
			t.Errorf("%s: %v to %v", tb, lo, hi)
		}
	}
	for _, tb := range []Table{TableRaw, TableCounts5m} {
		if lo, hi := bucketBounds(from, to, Step5m, tb); !lo.Equal(from) || !hi.Equal(to) {
			t.Errorf("%s: %v to %v, want the edges as they are", tb, lo, hi)
		}
	}
	// Through a request: Benign Blocks over the last hour sends the bucket of 12:00 and not the one after it.
	conn := &fakeConn{}
	s := scopeFor(t, tenA, conn, newDir())
	if _, err := s.Summary(context.Background(), Range{From: testNow.Add(-55 * time.Minute), To: testNow.Add(5 * time.Minute)}, Filters{}); err != nil {
		t.Fatal(err)
	}
	var seen bool
	for _, r := range conn.seen {
		if !strings.Contains(r.sql, "FROM ctrlz.agg_category") {
			continue
		}
		seen = true
		var lo, hi bool
		for _, a := range r.args {
			if v, ok := a.Value.(uint32); ok {
				lo = lo || v == uint32(testNow.Add(-time.Hour).Unix())
				hi = hi || v == uint32(testNow.Add(30*time.Minute).Unix())
			}
		}
		if !lo || !hi {
			t.Errorf("Benign Blocks does not send the buckets that hold the range: %+v", r.args)
		}
	}
	if !seen {
		t.Error("no statement read agg_category")
	}
}

// An export holds no analytics turn and charges no wall time: it is a heavy operation of the `place` pool (B3-r1-5), and the
// preview reader's user has no quota (B3-r1-6).
func TestExportAndPreviewTakeNoTurnAndNoBudget(t *testing.T) {
	clk := &stepClock{t: testNow}
	adm := admission.NewAnalytics(admission.AnalyticsConfig{TenantTurns: 1, Wait: 20 * time.Millisecond, Budget: time.Second, Now: clk.now})
	conn, dir := &fakeConn{}, newDir()
	s := newTestReader(t, conn, dir, adm).Open(context.Background(), tenA, dir.access)
	hold, err := adm.Turn(context.Background(), tenA.String())
	if err != nil {
		t.Fatal(err)
	}
	q := LogQuery{From: day().From, To: day().To}
	if _, err := s.Export(context.Background(), q, func(LogRow) error { return nil }); err != nil {
		t.Errorf("an export while the tenant holds its only turn: %v", err)
	}
	if _, err := s.PreviewNames(context.Background(), profA, day().From, day().To, false, func(PreviewName) error { return nil }); err != nil {
		t.Errorf("a preview while the tenant holds its only turn: %v", err)
	}
	clk.t = clk.t.Add(time.Hour)
	hold() // the tenant is far over its budget now
	if _, err := s.Export(context.Background(), q, func(LogRow) error { return nil }); err != nil {
		t.Errorf("an export of a tenant over its budget: %v", err)
	}
	if _, err := s.PreviewCoverage(context.Background(), profA, day().From, day().To); err != nil {
		t.Errorf("a preview coverage of a tenant over its budget: %v", err)
	}
	if p, of := adm.Held(tenA.String()); p != 0 || of != 0 {
		t.Errorf("turns held after the calls: %d %d", p, of)
	}
	if spent := adm.Spent(tenA.String()); spent > time.Hour {
		t.Errorf("the calls were charged: %v", spent)
	}
	// A request that does take a turn is still refused over the budget.
	if _, err := s.Series(context.Background(), day(), Filters{}); !errors.Is(err, admission.ErrAnalyticsBudget) {
		t.Errorf("a Series over the budget: %v", err)
	}
}

// deadlineConn records the deadline each statement carries and, when block is set, answers by waiting for the context to end,
// as a query that does not finish.
type deadlineConn struct {
	mu        sync.Mutex
	deadlines []time.Time
	block     bool
}

func (c *deadlineConn) Query(ctx context.Context, _ string, _ ...any) (chdriver.Rows, error) {
	d, _ := ctx.Deadline()
	c.mu.Lock()
	c.deadlines = append(c.deadlines, d)
	c.mu.Unlock()
	if c.block {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	return &fakeRows{}, nil
}

// A call has one deadline for all its statements, so five statements of 10 s cannot hold a turn for 50 s (B3-r1-10).
func TestACallHasOneDeadlineForAllItsStatements(t *testing.T) {
	conn := &deadlineConn{}
	s, _ := scopeAt(t, testNow, conn, nil, time.Minute)
	// Raw-only filters, so that the Summary sends all five statements.
	if _, err := s.Summary(context.Background(), Range{From: testNow.Add(-24 * time.Hour), To: testNow}, Filters{Domain: "x.example"}); err != nil {
		t.Fatal(err)
	}
	if len(conn.deadlines) < 4 {
		t.Fatalf("%d statements", len(conn.deadlines))
	}
	for i, d := range conn.deadlines {
		if !d.Equal(conn.deadlines[0]) {
			t.Errorf("statement %d has the deadline %v, the first has %v: each statement got a fresh one", i, d, conn.deadlines[0])
		}
	}
}

// A query that runs out of its time is analytics_too_heavy, whether the limit is the reader's or the caller's own deadline; a
// client that left is not (B3-r1-7).
func TestDeadlinesAreTooHeavyAndACancelIsNot(t *testing.T) {
	s, _ := scopeAt(t, testNow, &deadlineConn{block: true}, nil, 20*time.Millisecond)
	if _, err := s.Series(context.Background(), day(), Filters{}); !errors.Is(err, ErrTooHeavy) {
		t.Errorf("the reader's deadline: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	s2, _ := scopeAt(t, testNow, &deadlineConn{block: true}, nil, time.Minute)
	if _, err := s2.Series(ctx, day(), Filters{}); !errors.Is(err, ErrTooHeavy) {
		t.Errorf("the caller's deadline: %v", err)
	}
	ctx3, cancel3 := context.WithCancel(context.Background())
	s3, _ := scopeAt(t, testNow, &deadlineConn{block: true}, nil, time.Minute)
	go cancel3()
	if _, err := s3.Series(ctx3, day(), Filters{}); !errors.Is(err, context.Canceled) {
		t.Errorf("a client that left: %v", err)
	}
}

// The client filter of the log names the client's own Endpoint, so a label two Endpoints share selects one of them, and the
// client `default` takes only its Endpoint's unlabelled rows (B3-r1-12).
func TestLogClientFilterIsPerEndpoint(t *testing.T) {
	cid := uuid.MustParse("c0000000-0000-4000-8000-0000000000a3")
	did := uuid.MustParse("c0000000-0000-4000-8000-0000000000a4")
	hash := uuid.MustParse("11111111-2222-4333-8444-555555555555")
	for name, ref := range map[string]ClientRef{
		"a label":           {ID: cid, EndpointID: epA, Hash: hash, Label: "phone"},
		"the default label": {ID: did, EndpointID: epA, Hash: defaultClientHash(), Label: "default"},
	} {
		conn, dir := &fakeConn{}, newDir()
		dir.clients[ref.ID] = ref
		s := scopeFor(t, tenA, conn, dir)
		q := LogQuery{From: day().From, To: day().To, Limit: 25, ClientIDs: []uuid.UUID{ref.ID}}
		if _, err := s.Logs(context.Background(), q); err != nil {
			t.Fatal(err)
		}
		st := conn.seen[0]
		var endpoint bool
		var hashes []string
		for _, a := range st.args {
			switch v := a.Value.(type) {
			case string:
				endpoint = endpoint || v == epA.String()
			case []string:
				if len(v) > 0 && v[0] == ref.Hash.String() {
					hashes = v
				}
			}
		}
		if !endpoint || !strings.Contains(st.sql, "(endpoint_id = {") || len(hashes) == 0 {
			t.Errorf("%s: the filter does not name the Endpoint of the client: %s %+v", name, st.sql, st.args)
		}
		if ref.Label == defaultLabel && (len(hashes) != 2 || hashes[1] != uuid.Nil.String()) {
			t.Errorf("%s: the default client's values are %v", name, hashes)
		}
	}
}

// An export block with more than 1,000 names of a kind resolves them all, in more statements, instead of showing the rest as
// deleted (B3-r1-13).
func TestNamesPastAThousandAreResolvedNotDropped(t *testing.T) {
	dir := newDir()
	conn := &fakeConn{}
	s := scopeFor(t, tenA, conn, dir)
	var rows []LogRow
	for i := 0; i < 2500; i++ {
		id := uuid.New()
		dir.profiles[id] = "p"
		rows = append(rows, LogRow{ProfileID: id})
	}
	c, err := s.beginUnmetered(context.Background(), 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.attachNames(c, rows, newNameCache()); err != nil {
		t.Fatal(err)
	}
	for i, r := range rows {
		if r.ProfileDeleted || r.ProfileName != "p" {
			t.Fatalf("row %d: profile shown as deleted or unnamed: %+v", i, r)
		}
	}
	if len(dir.nameCalls) != 3 {
		t.Errorf("%d name statements for 2,500 ids, want 3: %v", len(dir.nameCalls), dir.nameCalls)
	}
	for _, n := range dir.nameCalls {
		if n > maxNames {
			t.Errorf("a statement of %d keys", n)
		}
	}
}
