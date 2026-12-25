package hubingest

import (
	"context"
	"errors"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/admission"
	"github.com/Kup1ng/CtrlZ-Panel/internal/analytics"
	"github.com/Kup1ng/CtrlZ-Panel/internal/secret"
)

// readEnv is one run of the measures over the loaded accounts: the real reader, as ctrlz_api, behind the meter.
type readEnv struct {
	shape   readShape
	tenants []readTenant
	now     time.Time
	meter   *readMeter
	reader  *analytics.Reader
	// reference reads every account as ctrlz_migrator, the truth the answers are compared with.
	reference func(query string, args ...any) uint64
}

func newReadEnv(t *testing.T, lab *chLab, s readShape, tenants []readTenant, now time.Time) *readEnv {
	t.Helper()
	conn, err := analytics.Connect(analytics.ConnConfig{Addr: lab.addr, User: "ctrlz_api", Password: secret.New(lab.pw["api"])})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	meter := newReadMeter(conn)
	// The process's turns are the profile's: they are what bounds the queries the server runs at once. A tenant's own turns, line
	// and time budget are widened, because the pages of this run stand for that many accounts of the heavy one's size.
	adm := admission.NewAnalytics(admission.AnalyticsConfig{TenantTurns: s.turns, ProcessTurns: s.turns, Line: 1 << 20, Budget: time.Hour})
	r, err := analytics.New(analytics.Config{Conn: meter, Dir: readDirectory{tenants}, Adm: adm})
	if err != nil {
		t.Fatal(err)
	}
	mig := lab.reader()
	return &readEnv{shape: s, tenants: tenants, now: now, meter: meter, reader: r,
		reference: func(query string, args ...any) uint64 { t.Helper(); return lab.count(mig, query, args...) }}
}

// pageRequest is one request of a page.
type pageRequest struct {
	name string
	run  func(ctx context.Context, tn readTenant, sc *analytics.Scope, rng analytics.Range) error
}

var errEmptyAnswer = errors.New("an answer with nothing in it")

func topRequest(name string, req analytics.TopRequest) pageRequest {
	return pageRequest{name, func(ctx context.Context, tn readTenant, sc *analytics.Scope, rng analytics.Range) error {
		req.Range = rng
		top, err := sc.Top(ctx, req)
		if err != nil {
			return err
		}
		if len(top.Items) == 0 {
			return errEmptyAnswer
		}
		if req.By == analytics.ByEndpoint {
			for _, it := range top.Items {
				if e, err := uuid.Parse(it.Key); err != nil || !tn.hasEndpoint(e) {
					return errors.New("the list of endpoints holds one that is not the account's")
				}
			}
		}
		return nil
	}}
}

// statisticsPage is what one load of the Statistics page asks, with its default tabs (8.5): the two series of the head, the
// lists of endpoints and categories, the four lists of the tab Blocked and the first map.
var statisticsPage = []pageRequest{
	{"summary", func(ctx context.Context, _ readTenant, sc *analytics.Scope, rng analytics.Range) error {
		s, err := sc.Summary(ctx, rng, analytics.Filters{})
		if err == nil && s.Current.Queries == 0 {
			return errEmptyAnswer
		}
		return err
	}},
	{"series", func(ctx context.Context, _ readTenant, sc *analytics.Scope, rng analytics.Range) error {
		s, err := sc.Series(ctx, rng, analytics.Filters{})
		if err == nil && len(s.Points) == 0 {
			return errEmptyAnswer
		}
		return err
	}},
	topRequest("top_endpoint", analytics.TopRequest{By: analytics.ByEndpoint, Sort: analytics.SortDesc, Limit: 10}),
	topRequest("top_category", analytics.TopRequest{By: analytics.ByCategory, Sort: analytics.SortDesc, Limit: 100}),
	topRequest("top_filter", analytics.TopRequest{By: analytics.ByFilter, Sort: analytics.SortDesc, Limit: 10, Filters: analytics.Filters{Action: "block"}}),
	topRequest("top_service", analytics.TopRequest{By: analytics.ByService, Sort: analytics.SortDesc, Limit: 10, Filters: analytics.Filters{Action: "block"}}),
	topRequest("top_domain", analytics.TopRequest{By: analytics.ByDomain, Sort: analytics.SortDesc, Limit: 10, Filters: analytics.Filters{Action: "block"}}),
	topRequest("top_rule", analytics.TopRequest{By: analytics.ByRule, Sort: analytics.SortDesc, Limit: 10, Filters: analytics.Filters{Action: "block"}}),
	topRequest("top_country", analytics.TopRequest{By: analytics.BySourceCountry, Sort: analytics.SortDesc, Limit: 100}),
}

// logRequest is one page of the Activity Log over the last 7 days.
func (e *readEnv) logRequest(name, q string) pageRequest {
	return pageRequest{name, func(ctx context.Context, tn readTenant, sc *analytics.Scope, _ analytics.Range) error {
		p, err := sc.Logs(ctx, analytics.LogQuery{From: e.now.AddDate(0, 0, -7), To: e.now, Q: q, Limit: 50})
		if err != nil {
			return err
		}
		if len(p.Rows) == 0 {
			return errEmptyAnswer
		}
		for _, r := range p.Rows {
			if !tn.hasEndpoint(r.EndpointID) {
				return errors.New("the log holds a row of another account")
			}
		}
		return nil
	}}
}

// pages opens n pages of the heavy account at once, each sending its requests together as a browser does, and logs the times of the
// pages and of each request. A page waits for the process's turns like every request, so its time is what a user sees.
func (e *readEnv) pages(t *testing.T, kind, span string, rng analytics.Range, n int, reqs []pageRequest) {
	t.Helper()
	tn := e.tenants[0]
	var whole latencies
	each := make([]latencies, len(reqs))
	var failed, busy atomic.Int64
	var first sync.Once
	var firstErr error
	var wg sync.WaitGroup
	for i := range n {
		wg.Go(func() {
			ctx := context.Background()
			acc, err := e.reader.LoadAccess(ctx, tn.id)
			if err != nil {
				failed.Add(1)
				first.Do(func() { firstErr = err })
				return
			}
			sc := e.reader.Open(ctx, tn.id, acc)
			from := time.Now()
			var page sync.WaitGroup
			for k, q := range reqs {
				page.Go(func() {
					rctx := asRequest(ctx, q.name+"/"+span, "page-"+strconv.Itoa(i))
					started := time.Now()
					if err := q.run(rctx, tn, sc, rng); err != nil {
						failed.Add(1)
						if errors.Is(err, admission.ErrAnalyticsBusy) {
							busy.Add(1)
						}
						first.Do(func() { firstErr = err })
						return
					}
					each[k].add(time.Since(started))
				})
			}
			page.Wait()
			whole.add(time.Since(from))
		})
	}
	wg.Wait()
	// A run at the full size records a refusal as a result, which the lab judges; a CI run has no reason for one.
	if failed.Load() > 0 && (!e.shape.full || !errors.Is(firstErr, admission.ErrAnalyticsBusy) && !errors.Is(firstErr, analytics.ErrTooHeavy)) {
		t.Errorf("%s %s: %d requests failed, the first: %v", kind, span, failed.Load(), firstErr)
	}
	t.Logf("LOAD pages kind=%s range=%s pages=%d requests=%d errors=%d busy=%d turns=%d %s", kind, span, n, n*len(reqs),
		failed.Load(), busy.Load(), e.shape.turns, whole.line())
	for k, q := range reqs {
		t.Logf("LOAD request kind=%s range=%s name=%s %s%s", kind, span, q.name, each[k].line(), e.meter.tables(q.name+"/"+span))
	}
}

// statisticsRanges are the four ranges of the Statistics page of 11.6.
var statisticsRanges = []struct {
	name string
	back time.Duration
}{{"24h", 24 * time.Hour}, {"7d", 7 * 24 * time.Hour}, {"30d", 30 * 24 * time.Hour}, {"12mo", 365 * 24 * time.Hour}}

// sameAsRaw holds the page's total against the rows the server holds for the account, over the same range: the counters of the
// loaded data are the counts of its raw rows, so an answer that took another account's rows, or lost some, shows here.
func (e *readEnv) sameAsRaw(t *testing.T, tn readTenant) {
	t.Helper()
	ctx := context.Background()
	acc, err := e.reader.LoadAccess(ctx, tn.id)
	if err != nil {
		t.Fatal(err)
	}
	s, err := e.reader.Open(ctx, tn.id, acc).Summary(ctx, analytics.Range{From: e.now.Add(-24 * time.Hour), To: e.now}, analytics.Filters{})
	if err != nil {
		t.Fatal(err)
	}
	want := e.reference("SELECT count() FROM ctrlz.dns_raw WHERE tenant_id = ? AND ts >= toDateTime(?, 'UTC') AND ts < toDateTime(?, 'UTC')",
		tn.id, u32Time(s.Range.From), u32Time(s.Range.To))
	if s.Current.Queries != want || want == 0 {
		t.Errorf("the 24 h total of account %v is %d, the server holds %d rows of it", tn.id, s.Current.Queries, want)
	}
}

// searchPlan holds the plan of the log's search against what its answer needs (11.6): a rare text is found by reading a small part
// of the account's range, because the ngram index of qname_norm is asked, and the newest page reads in order and stops early. The
// three planted names also prove on the real server that the characters LIKE reads as its own match as written.
//
// Mutations: the search written with position() again (the server reads every granule of the range); `_` or `\` not escaped in the
// pattern; the newest page sorted instead of read in order.
func (e *readEnv) searchPlan(t *testing.T) {
	t.Helper()
	tn := e.tenants[0]
	ctx := context.Background()
	from := e.now.AddDate(0, 0, -7)
	inRange := e.reference("SELECT count() FROM ctrlz.dns_raw WHERE tenant_id = ? AND ts >= toDateTime(?, 'UTC')", tn.id, u32Time(from))
	acc, err := e.reader.LoadAccess(ctx, tn.id)
	if err != nil {
		t.Fatal(err)
	}
	sc := e.reader.Open(ctx, tn.id, acc)
	e.meter.reset()
	for _, c := range []struct {
		name, q string
		rows    int
		only    string
	}{
		{"rare", "needle-q7f3", needleRows, ""},
		{"underscore", "x_dmarc", 1, needleUnder},
		{"backslash", `a\032b`, 1, needleBackslash},
		{"newest", "", 50, ""},
	} {
		p, err := sc.Logs(asRequest(ctx, "plan_"+c.name, "plan"), analytics.LogQuery{From: from, To: e.now, Q: c.q, Limit: 50})
		if err != nil {
			t.Fatalf("the search %s: %v", c.name, err)
		}
		if len(p.Rows) != c.rows || c.only != "" && p.Rows[0].Qname != c.only {
			t.Errorf("the search %s found %d rows, want %d (%s)", c.name, len(p.Rows), c.rows, c.only)
		}
		read, n := e.meter.rowsRead("plan_"+c.name, "dns_raw")
		t.Logf("LOAD plan search=%s rows_in_range=%d rows_read=%d answer=%d", c.name, inRange, read, len(p.Rows))
		if n == 0 || read > inRange/2 {
			t.Errorf("the search %s read %d rows of dns_raw (in %d statements) for %d, of %d in the range", c.name, read, n, len(p.Rows), inRange)
		}
	}
}

// TestReadersOverLoadedTables measures the lines of the analytics budget (p5 11.6, T-375) that no other run does, over tables loaded
// with the history of one heavy account and others: Statistics and Activity Log pages at once, live streams with the CPU of
// ClickHouse, and a night of purges; it also logs the bytes per row of every table. It asserts what must hold on any machine (the
// answers, the isolation of accounts, the rows a plan reads, a night that removes what was cleared and nothing else) and no time,
// which is the server's to say: the LOAD lines are what the server run (serverlab/lab.sh run read, CTRLZ_READ_FULL=1) records and
// judges.
//
// Mutations: see searchPlan, streams and nightOfPurges; an answer that mixes accounts fails in sameAsRaw and in every page.
func TestReadersOverLoadedTables(t *testing.T) {
	s := readShapeFromEnv()
	lab := startCHLab(t)
	// The clock of the run: the reader's and the data's.
	now := time.Now().UTC()
	tenants := readTenants(s)
	loadReadData(t, lab, s, tenants, now)
	logParts(t, lab.janitor(), "readers")
	e := newReadEnv(t, lab, s, tenants, now)
	e.sameAsRaw(t, tenants[0])
	e.sameAsRaw(t, tenants[1])

	for _, r := range statisticsRanges {
		e.meter.reset()
		e.pages(t, "statistics", r.name, analytics.Range{From: now.Add(-r.back), To: now}, s.pages, statisticsPage)
	}
	// The Activity Log: the newest page, a common text and a rare one.
	for _, q := range []struct{ name, q string }{{"newest", ""}, {"substring", "h1a"}, {"rare", "needle-q7f3"}} {
		e.meter.reset()
		e.pages(t, "log_"+q.name, "7d", analytics.Range{}, s.pages, []pageRequest{e.logRequest("log_"+q.name, q.q)})
	}
	e.searchPlan(t)
	e.streams(t, lab)
	// Last: it removes rows.
	e.nightOfPurges(t, lab)
}
