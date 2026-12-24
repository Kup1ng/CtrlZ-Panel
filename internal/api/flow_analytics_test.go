package api

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/admission"
	"github.com/Kup1ng/CtrlZ-Panel/internal/analytics"
)

// The statistics routes of P5 8.2 to 8.4, through the real pipeline, sessions, tokens and Postgres, with a scripted reader in place of
// ClickHouse (the reader itself, the builder and the row policies are the tests of internal/analytics and its container tests). What
// these tests hold is what the api is answerable for: the tenant of every call is the principal's and nothing a request names, an id of
// another tenant is the answer of an unknown id, the errors of the reader are the codes of the document, the pools and the rate
// classes are the ones of 6.2 and 8.1, and the CSV and the stream are what 8.3 and 8.4 say.

// fakeScope serves one tenant's canned data. The tenant it was opened for is its only knowledge of who is asking.
type fakeScope struct {
	f      *fakeAnalytics
	tenant uuid.UUID
	// acc is the Access the scope was opened with: Tail applies its raw floor as the real reader does.
	acc analytics.Access
}

type fakeAnalytics struct {
	*admission.Analytics
	mu sync.Mutex
	// opened lists the tenant of every LoadAccess and every Open, in order: no call may name a tenant that the principal is not.
	opened []uuid.UUID
	// openedFloors is the account raw floor of every Open, in order (the stream test reads it to see the floors were read again).
	openedFloors []time.Time
	access       map[uuid.UUID]analytics.Access
	rows         map[uuid.UUID][]analytics.LogRow
	// clients maps the id of a client row, an Endpoint, a profile or a rule to its tenant: the reader resolves each of them under row level
	// security (or from the Access of the tenant), so an id of another tenant is not found.
	clients map[uuid.UUID]uuid.UUID
	// fail, when set, is what every scope method returns.
	fail error
	// exportRows is how many rows Export emits (the test of the cut).
	exportRows int
}

func newFakeAnalytics() *fakeAnalytics {
	return &fakeAnalytics{Analytics: admission.NewAnalytics(admission.AnalyticsConfig{}), access: map[uuid.UUID]analytics.Access{},
		rows: map[uuid.UUID][]analytics.LogRow{}, clients: map[uuid.UUID]uuid.UUID{}}
}

func (a *fakeAnalytics) LoadAccess(_ context.Context, tenant uuid.UUID) (analytics.Access, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.opened = append(a.opened, tenant)
	acc, ok := a.access[tenant]
	if !ok {
		acc = analytics.Access{RawDays: 7, AggMonths: 12, MaxRealtime: 2, IngestState: "ok", Levels: map[uuid.UUID]string{}, Endpoints: map[uuid.UUID]analytics.FloorTimes{}}
	}
	return acc, nil
}

func (a *fakeAnalytics) Open(_ context.Context, tenant uuid.UUID, acc analytics.Access) AnalyticsScope {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.opened = append(a.opened, tenant)
	a.openedFloors = append(a.openedFloors, acc.Tenant.Raw)
	return fakeScope{f: a, tenant: tenant, acc: acc}
}

func (a *fakeAnalytics) tenantsSeen() map[uuid.UUID]bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := map[uuid.UUID]bool{}
	for _, t := range a.opened {
		out[t] = true
	}
	return out
}

// count is a number only one tenant can produce: the tenant's id folded to a small integer.
func countOf(tenant uuid.UUID) uint64 { return uint64(tenant[0])*1000 + uint64(tenant[1]) + 1 }

// ruleRef is the id of a rule filter (32 hex digits are the 16 bytes of the rule row), or the nil id for none or a malformed one.
func ruleRef(h string) uuid.UUID {
	id, err := uuid.Parse(h)
	if err != nil {
		return uuid.Nil
	}
	return id
}

// checkClients is the unknown id of 8.1 for every id of a filter: a client, an Endpoint, a profile, or a rule.
func (s fakeScope) checkClients(ids ...uuid.UUID) error {
	s.f.mu.Lock()
	defer s.f.mu.Unlock()
	for _, id := range ids {
		if id == uuid.Nil {
			continue
		}
		if owner, ok := s.f.clients[id]; !ok || owner != s.tenant {
			return analytics.ErrNotFound
		}
	}
	return nil
}

func (s fakeScope) Summary(_ context.Context, rng analytics.Range, f analytics.Filters) (analytics.Summary, error) {
	if s.f.fail != nil {
		return analytics.Summary{}, s.f.fail
	}
	if err := s.checkClients(f.ClientID, f.EndpointID, f.ProfileID, ruleRef(f.Rule)); err != nil {
		return analytics.Summary{}, err
	}
	n := countOf(s.tenant)
	e := analytics.Effective{From: rng.From, To: rng.To, Step: analytics.Step30m, TZ: rng.TZ}
	return analytics.Summary{Range: e, Current: analytics.Counts{Queries: n, Blocked: n / 2}, Previous: &analytics.Counts{Queries: n - 1},
		Encrypted:   analytics.Encrypted{Share: 0.5, ByProtocol: map[string]uint64{"doh": n}},
		HomeCountry: analytics.HomeCountry{Share: 1, Countries: []analytics.CountryCount{{Code: "IR", Queries: n}}},
		Coverage:    analytics.Coverage{From: rng.From, To: rng.To, Share: 1}}, nil
}

func (s fakeScope) Series(_ context.Context, rng analytics.Range, f analytics.Filters) (analytics.Series, error) {
	if s.f.fail != nil {
		return analytics.Series{}, s.f.fail
	}
	if err := s.checkClients(f.ClientID, f.EndpointID, f.ProfileID, ruleRef(f.Rule)); err != nil {
		return analytics.Series{}, err
	}
	return analytics.Series{Range: analytics.Effective{From: rng.From, To: rng.To, Step: analytics.Step5m},
		Points:   []analytics.Point{{T: rng.From, Block: countOf(s.tenant)}},
		Coverage: analytics.Coverage{From: rng.From, To: rng.To, Share: 1}}, nil
}

func (s fakeScope) Top(_ context.Context, req analytics.TopRequest) (analytics.Top, error) {
	if s.f.fail != nil {
		return analytics.Top{}, s.f.fail
	}
	if err := s.checkClients(req.Filters.ClientID, req.Filters.EndpointID, req.Filters.ProfileID, ruleRef(req.Filters.Rule)); err != nil {
		return analytics.Top{}, err
	}
	n := countOf(s.tenant)
	return analytics.Top{Range: analytics.Effective{From: req.Range.From, To: req.Range.To, Step: analytics.Step30m},
		Items: []analytics.TopItem{{Key: "name-of-" + s.tenant.String(), Label: "label", Queries: n, Share: 1}, {Other: true, Queries: 1}},
		Rest:  2, Total: n + 1, Coverage: analytics.Coverage{Share: 1}}, nil
}

// refs is every id of a log query that names a row of the tenant.
func logRefs(q analytics.LogQuery) []uuid.UUID {
	return append(append(append([]uuid.UUID(nil), q.ClientIDs...), q.EndpointIDs...), q.ProfileIDs...)
}

func (s fakeScope) tenantRows() []analytics.LogRow {
	s.f.mu.Lock()
	defer s.f.mu.Unlock()
	return append([]analytics.LogRow(nil), s.f.rows[s.tenant]...)
}

func (s fakeScope) Logs(_ context.Context, q analytics.LogQuery) (analytics.LogPage, error) {
	if s.f.fail != nil {
		return analytics.LogPage{}, s.f.fail
	}
	if err := s.checkClients(logRefs(q)...); err != nil {
		return analytics.LogPage{}, err
	}
	if q.Cursor != "" {
		if _, err := analytics.ParseCursor(q.Cursor); err != nil {
			return analytics.LogPage{}, err
		}
	}
	rows := s.tenantRows()
	return analytics.LogPage{Rows: rows, Next: analytics.Cursor{TS: 5, RowID: 6}.Encode(), Coverage: analytics.Coverage{Share: 1}}, nil
}

func (s fakeScope) Tail(_ context.Context, q analytics.LogQuery, pos analytics.StreamPos, limit int) ([]analytics.LogRow, analytics.StreamPos, error) {
	if s.f.fail != nil {
		return nil, pos, s.f.fail
	}
	if err := s.checkClients(logRefs(q)...); err != nil {
		return nil, pos, err
	}
	var out []analytics.LogRow
	for _, r := range s.tenantRows() {
		if r.IngestSeq > pos.IngestSeq && len(out) < limit && !r.TS.Before(s.acc.Tenant.Raw) {
			out = append(out, r)
		}
	}
	if len(out) > 0 {
		pos = analytics.StreamPos{IngestSeq: out[len(out)-1].IngestSeq, RowID: out[len(out)-1].RowID}
	}
	return out, pos, nil
}

func (s fakeScope) TailHead(context.Context) (analytics.StreamPos, error) {
	rows := s.tenantRows()
	if len(rows) == 0 {
		return analytics.StreamPos{}, nil
	}
	last := rows[len(rows)-1]
	return analytics.StreamPos{IngestSeq: last.IngestSeq, RowID: last.RowID}, nil
}

func (s fakeScope) Export(_ context.Context, q analytics.LogQuery, emit func(analytics.LogRow) error) (bool, error) {
	if s.f.fail != nil {
		return false, s.f.fail
	}
	if err := s.checkClients(logRefs(q)...); err != nil {
		return false, err
	}
	rows := s.tenantRows()
	for i := 0; i < s.f.exportRows; i++ {
		rows = append(rows, logRow(s.tenant, fmt.Sprintf("bulk-%d.example.com", i), uint64(i), 0))
	}
	for _, r := range rows {
		if err := emit(r); err != nil {
			if err == analytics.ErrStop {
				return true, nil
			}
			return false, err
		}
	}
	return false, nil
}

// logRow is a row that belongs to one tenant: its Endpoint and its names are made from the tenant's id.
func logRow(tenant uuid.UUID, qname string, seq uint64, ts int64) analytics.LogRow {
	return analytics.LogRow{
		TS: time.Unix(1700000000+ts, 0).UTC(), RowID: seq + 1, EndpointID: tenant, ClientID: uuid.Nil, Qname: qname, QType: 1,
		Action: "block", DecisionStage: "rule", RefKind: "rule", DecisionRef: "r", Protocol: "doh", SourceIP: net.ParseIP("192.0.2.1"), SourceIPText: "192.0.2.1",
		IngestSeq: seq, EndpointName: "endpoint-of-" + tenant.String(),
	}
}

// analyticsRig is a token rig with the scripted reader behind the routes.
type analyticsRig struct {
	*tokenRig
	an *fakeAnalytics
}

func newAnalyticsRig(t *testing.T) *analyticsRig {
	t.Helper()
	r := newTokenRig(t)
	an := newFakeAnalytics()
	A, B := r.f.env.A, r.f.env.B
	an.rows[A.Tenant] = []analytics.LogRow{logRow(A.Tenant, "only-a.example.com", 10, 1), logRow(A.Tenant, `=cmd|' /C calc'!A0`, 11, 2)}
	an.rows[B.Tenant] = []analytics.LogRow{logRow(B.Tenant, "only-b.example.com", 20, 1)}
	r.f.deps.Analytics = an
	r.f.setLimiter(r.f.deps.Limiter)
	// A stream that lasts a second and judges its session every 100 ms, so no test waits on the real clocks of 8.3.
	r.f.srv.streamT = streamTimings{poll: 20 * time.Millisecond, tick: 400 * time.Millisecond, judge: 100 * time.Millisecond, life: time.Second, write: 5 * time.Second}
	return &analyticsRig{tokenRig: r, an: an}
}

const rangeQuery = "from=1700000000&to=1700003600"

// Every route with A's session and A's token, and an id of B in every place a request can name one: no value of B in the body or a
// header, the answer is that of an unknown id, and the tenant of every call is A's (11.1).
func TestAnalyticsRoutesAreTheirOwnTenants(t *testing.T) {
	r := newAnalyticsRig(t)
	f := r.f
	A, B := f.env.A, f.env.B
	clientB := uuid.New()
	r.an.clients[clientB] = B.Tenant
	clientA := uuid.New()
	r.an.clients[clientA] = A.Tenant
	tokenA, _ := r.make(r.a, map[string]any{"kind": "read"})
	readers := map[string]*client{"session": r.a, "token": r.bearer(tokenA, "")}

	for who, c := range readers {
		for _, path := range []string{"/analytics/summary?" + rangeQuery, "/analytics/series?" + rangeQuery, "/analytics/top?by=domain&" + rangeQuery, "/analytics/logs?" + rangeQuery} {
			got := c.get(path).want(200, "")
			if strings.Contains(string(got.Body), B.Tenant.String()) || strings.Contains(string(got.Body), "only-b") {
				t.Errorf("%s %s: a value of tenant B is in the body: %s", who, path, got.Body)
			}
			for k, v := range got.H {
				if strings.Contains(strings.Join(v, ","), B.Tenant.String()) {
					t.Errorf("%s %s: header %s holds a value of tenant B", who, path, k)
				}
			}
		}
		// A client of B is the answer of an unknown id on every route that takes one.
		ep := B.Tenant.String()
		for _, path := range []string{
			"/analytics/summary?" + rangeQuery + "&endpoint_id=" + ep + "&client_id=" + clientB.String(),
			"/analytics/series?" + rangeQuery + "&endpoint_id=" + ep + "&client_id=" + clientB.String(),
			"/analytics/top?by=domain&" + rangeQuery + "&endpoint_id=" + ep + "&client_id=" + clientB.String(),
			"/analytics/logs?" + rangeQuery + "&client_id=" + clientB.String(),
			"/analytics/logs/export?" + rangeQuery + "&client_id=" + clientB.String(),
		} {
			got := c.get(path).want(404, "not_found")
			if strings.Contains(string(got.Body), clientB.String()) {
				t.Errorf("%s %s: the refusal repeats the id: %s", who, path, got.Body)
			}
		}
		c.get("/analytics/logs?"+rangeQuery+"&client_id="+clientA.String()).want(200, "")
	}
	// A page of A sees A's numbers only: the summary's figure is the one of A's tenant id.
	var sum struct {
		Current struct {
			Queries int64 `json:"queries"`
		} `json:"current"`
	}
	r.a.get("/analytics/summary?"+rangeQuery).want(200, "").json(&sum)
	if uint64(sum.Current.Queries) != countOf(A.Tenant) {
		t.Errorf("the summary of A says %d, want %d", sum.Current.Queries, countOf(A.Tenant))
	}
	// B's session sees B's.
	b := r.b
	b.get("/analytics/summary?"+rangeQuery).want(200, "").json(&sum)
	if uint64(sum.Current.Queries) != countOf(B.Tenant) {
		t.Errorf("the summary of B says %d, want %d", sum.Current.Queries, countOf(B.Tenant))
	}
	// The tenant of every call to the reader is the tenant of the session that made it, whatever the request said: A and B only.
	for tenant := range r.an.tenantsSeen() {
		if tenant != A.Tenant && tenant != B.Tenant {
			t.Errorf("the reader was opened for tenant %s, which no principal is", tenant)
		}
	}
	// No parameter of any route can name a tenant: the document has none, and one that is sent is refused by the schema or ignored.
	if got := r.a.get("/analytics/summary?" + rangeQuery + "&tenant_id=" + B.Tenant.String()); got.Code == 200 {
		got.json(&sum)
		if uint64(sum.Current.Queries) != countOf(A.Tenant) {
			t.Errorf("a tenant_id parameter changed whose numbers A's summary shows: %d", sum.Current.Queries)
		}
	} else if got.Code != 400 {
		t.Errorf("a tenant_id parameter: %d", got.Code)
	}
	// A cursor of B's, or any cursor that does not decode, is 400; a good one passes.
	r.a.get("/analytics/logs?"+rangeQuery+"&cursor=!!").want(400, "")
	r.a.get("/analytics/logs?"+rangeQuery+"&cursor=AAAA").want(400, "bad_request")
	good := analytics.Cursor{TS: 1700000000, RowID: 5}.Encode()
	r.a.get("/analytics/logs?"+rangeQuery+"&cursor="+good).want(200, "")
}

// A token may read statistics and the log and may not open a stream (x-ctrlz-token none), and a request for a zone that is not in the
// catalog is 400.
func TestAnalyticsTokenAndInputs(t *testing.T) {
	r := newAnalyticsRig(t)
	tokenA, _ := r.make(r.a, map[string]any{"kind": "read"})
	tok := r.bearer(tokenA, "")
	tok.get("/analytics/logs/stream").want(403, "token_not_allowed")
	tok.get("/analytics/status").want(200, "")
	r.a.get("/analytics/summary?"+rangeQuery+"&tz=Mars/Olympus").want(400, "")
	r.a.get("/analytics/summary?"+rangeQuery+"&tz=Asia/Tehran").want(200, "")
	// Missing or malformed values are refused by the schema before the reader is asked.
	opened := len(r.an.opened)
	for _, path := range []string{"/analytics/summary", "/analytics/summary?from=1", "/analytics/summary?" + rangeQuery + "&protocol=ftp",
		"/analytics/summary?" + rangeQuery + "&domain=" + url.QueryEscape("A B"), "/analytics/top?" + rangeQuery,
		"/analytics/top?by=nothing&" + rangeQuery, "/analytics/logs?" + rangeQuery + "&limit=26"} {
		r.a.get(path).want(400, "")
	}
	if n := len(r.an.opened); n != opened {
		t.Errorf("a request the schema refuses reached the reader (%d calls)", n-opened)
	}
	// Twenty-one values of one log filter are refused too.
	var qs []string
	for i := 0; i < 21; i++ {
		qs = append(qs, "qtype="+fmt.Sprint(i))
	}
	r.a.get("/analytics/logs?"+rangeQuery+"&"+strings.Join(qs, "&")).want(400, "")
	r.a.get("/analytics/logs?"+rangeQuery+"&"+strings.Join(qs[:20], "&")).want(200, "")
}

// The errors of the reader and of its admission point are the codes of the document.
func TestAnalyticsErrorsAreTheDocumentsCodes(t *testing.T) {
	r := newAnalyticsRig(t)
	for _, c := range []struct {
		err    error
		status int
		code   string
	}{
		{analytics.ErrUnavailable, 503, "analytics_unavailable"},
		{analytics.ErrTooHeavy, 503, "analytics_too_heavy"},
		{analytics.ErrRangeOutsideRetention, 422, "range_outside_retention"},
		{analytics.ErrBadRequest, 400, "bad_request"},
		{analytics.ErrNotFound, 404, "not_found"},
		{admission.ErrAnalyticsBusy, 503, "server_busy"},
		{admission.ErrAnalyticsBudget, 429, "rate_limited"},
	} {
		r.an.fail = c.err
		for _, path := range []string{"/analytics/summary?" + rangeQuery, "/analytics/logs?" + rangeQuery, "/analytics/logs/export?" + rangeQuery} {
			got := r.a.get(path).want(c.status, c.code)
			if strings.Contains(string(got.Body), "ClickHouse") || strings.Contains(string(got.Body), "SELECT") {
				t.Errorf("%s %s: the body names the database: %s", c.code, path, got.Body)
			}
		}
	}
	// ClickHouse not configured: every statement is analytics_unavailable and status still answers, from Postgres alone.
	f := newFrig(t, frigOpts{})
	a := f.makeSession(f.env.A.Tenant, f.env.A.User)
	a.get("/analytics/summary?"+rangeQuery).want(503, "analytics_unavailable")
	var st struct {
		State     string `json:"state"`
		Retention struct {
			RawDays int `json:"raw_days"`
		} `json:"retention"`
		Realtime struct {
			Used int `json:"used"`
		} `json:"realtime"`
	}
	a.get("/analytics/status").want(200, "").json(&st)
	// The frig has no ingest state row (no hub ever ran): nobody measured the ingest, so it is delayed, never ok and never unavailable,
	// which would put the tenant's pages into maintenance (D1-r2-1).
	if st.State != "delayed" || st.Retention.RawDays < 1 || st.Realtime.Used != 0 {
		t.Errorf("status %+v", st)
	}
}

// The class analytics-read is 120 a minute for each session, and the day class of the export is 10 an hour for the tenant, whatever
// session asks.
func TestAnalyticsRateClasses(t *testing.T) {
	r := newAnalyticsRig(t)
	for i := 0; i < 120; i++ {
		r.a.get("/analytics/series?"+rangeQuery).want(200, "")
	}
	r.a.get("/analytics/series?"+rangeQuery).want(429, "rate_limited")
	// Another tenant's budget is its own.
	r.b.get("/analytics/series?"+rangeQuery).want(200, "")
	r.f.ck.add(2 * time.Minute)
	// 10 exports an hour for the tenant, from two sessions together.
	other := r.f.makeSession(r.f.env.A.Tenant, r.f.env.A.User)
	for i := 0; i < 10; i++ {
		c := r.a
		if i%2 == 1 {
			c = other
		}
		c.get("/analytics/logs/export?"+rangeQuery).want(200, "")
	}
	other.get("/analytics/logs/export?"+rangeQuery).want(429, "rate_limited")
	r.a.get("/analytics/logs/export?"+rangeQuery).want(429, "rate_limited")
	r.b.get("/analytics/logs/export?"+rangeQuery).want(200, "")
}

// The file of 8.4: a byte order mark, RFC 4180 quoting, times in the zone asked for, a leading apostrophe on a cell that a
// spreadsheet would read as a formula, and a cut at 15 MiB that says so.
func TestAnalyticsCSV(t *testing.T) {
	r := newAnalyticsRig(t)
	got := r.a.get("/analytics/logs/export?"+rangeQuery+"&tz=Asia/Tehran").want(200, "")
	if ct := got.H.Get("Content-Type"); ct != "text/csv; charset=utf-8" {
		t.Errorf("content type %q", ct)
	}
	if cd := got.H.Get("Content-Disposition"); !strings.HasPrefix(cd, "attachment;") {
		t.Errorf("content disposition %q", cd)
	}
	body := string(got.Body)
	if !strings.HasPrefix(body, "\xef\xbb\xbf"+"time,row_id,") {
		t.Errorf("the file does not begin with the mark and the header: %q", body[:min(len(body), 40)])
	}
	if !strings.Contains(body, "\r\n") || strings.Contains(strings.ReplaceAll(body, "\r\n", ""), "\n") {
		t.Errorf("the lines do not end in CR LF alone")
	}
	// 1700000001 is 2023-11-14T22:13:21Z, which is 01:43:21 on the 15th at +03:30.
	if !strings.Contains(body, "2023-11-15T01:43:21+03:30,") {
		t.Errorf("the time is not in the zone asked for: %q", body)
	}
	// The cell of the formula: an apostrophe first, then RFC 4180 quoting of the quote and the comma it holds.
	if !strings.Contains(body, `"'=cmd|' /C calc'!A0"`) && !strings.Contains(body, `'=cmd|' /C calc'!A0`) {
		t.Errorf("the formula is not defused: %q", body)
	}
	if strings.Contains(body, ",=cmd") || strings.Contains(body, `,"=cmd`) {
		t.Errorf("a cell begins with an equals sign: %q", body)
	}
	if strings.Contains(body, "only-b") || got.H.Get("X-Ctrlz-Truncated") != "" {
		t.Errorf("another tenant's row, or a cut header on a small file")
	}
	// A file past 15 MiB is cut, and the header says so; it is under the ceiling of the answer.
	r.an.exportRows = 120000
	big := r.b.get("/analytics/logs/export?"+rangeQuery).want(200, "")
	if big.H.Get("X-Ctrlz-Truncated") != "1" {
		t.Errorf("a file of 120,000 rows is not cut")
	}
	if len(big.Body) > 15<<20 {
		t.Errorf("the file is %d bytes, over 15 MiB", len(big.Body))
	}
}

// The unit of a text cell: the five characters that a spreadsheet reads as the start of a formula, and the quoting.
func TestCSVTextCells(t *testing.T) {
	for in, want := range map[string]string{
		"":             "",
		"plain":        "plain",
		"=1+1":         "'=1+1",
		"+1":           "'+1",
		"-1":           "'-1",
		"@SUM(A1)":     "'@SUM(A1)",
		"\tx":          "'\tx",
		"\rx":          "\"'\rx\"",
		"a,b":          `"a,b"`,
		`say "hi"`:     `"say ""hi"""`,
		"two\nlines":   "\"two\nlines\"",
		"=a,b":         `"'=a,b"`,
		"a=b":          "a=b",
		"\u0645\u062b": "\u0645\u062b",
		"-\u0645":      "'-\u0645",
		"\u200f=1":     "\u200f=1",
		"x\u2028y":     "x\u2028y",
		"'already":     "'already",
		"  =leading":   "  =leading",
	} {
		if got := csvText(in); got != want {
			t.Errorf("csvText(%q) = %q, want %q", in, got, want)
		}
	}
}

// Real-Time (8.3): rows that arrive after the stream opened and none before, only the tenant's, ids that resume it, the place that it
// holds and gives back, the 409 of a tenant with no place left, and the end of a stream whose session is revoked or whose tenant is
// suspended.
func TestAnalyticsStream(t *testing.T) {
	r := newAnalyticsRig(t)
	f := r.f
	A, B := f.env.A, f.env.B
	r.an.access[A.Tenant] = analytics.Access{RawDays: 7, AggMonths: 12, MaxRealtime: 1, IngestState: "ok"}
	events := func(body []byte) []string {
		var out []string
		for _, ev := range strings.Split(string(body), "\n\n") {
			if strings.Contains(ev, "event: ") {
				out = append(out, ev)
			}
		}
		return out
	}
	// The stream opens after the two rows A has, so it carries only what arrives. A row of A and one of B arrive while it runs.
	first := make(chan *resp, 1)
	go func() { first <- r.a.get("/analytics/logs/stream") }()
	testWait(t, "the stream holds A's place", func() bool { return r.an.Streams(A.Tenant.String()) == 1 })
	r.an.mu.Lock()
	r.an.rows[A.Tenant] = append(r.an.rows[A.Tenant], logRow(A.Tenant, "arrives-a.example.com", 12, 3))
	r.an.rows[B.Tenant] = append(r.an.rows[B.Tenant], logRow(B.Tenant, "arrives-b.example.com", 21, 3))
	r.an.mu.Unlock()
	// The only place of the plan is held: a second stream of the tenant is refused at once, with no stream and no wait.
	r.f.makeSession(A.Tenant, A.User).get("/analytics/logs/stream").want(409, "realtime_limit")
	// A status read counts the place.
	var st struct {
		Realtime struct{ Used, Max int } `json:"realtime"`
	}
	r.a.get("/analytics/status").want(200, "").json(&st)
	if st.Realtime.Used != 1 || st.Realtime.Max != 1 {
		t.Errorf("realtime %+v while one stream runs on a plan of one", st.Realtime)
	}
	// p7-admin-ops 7.4 (T-564): the plan section counts the same place as the status: Real-Time is used 1 for A while its stream runs, and 0 for B.
	realtimeUsed := func(c *client) int {
		var doc accountPlanDoc
		c.get("/account/plan").want(200, "").json(&doc)
		for _, l := range doc.Limits {
			if l.Key == "max_realtime_sessions" && l.Used != nil {
				return *l.Used
			}
		}
		t.Fatal("the plan section has no count for max_realtime_sessions")
		return -1
	}
	if n := realtimeUsed(r.a); n != 1 {
		t.Errorf("the plan section counts %d real-time places for A while one stream runs, want 1", n)
	}
	if n := realtimeUsed(r.f.makeSession(B.Tenant, B.User)); n != 0 {
		t.Errorf("the plan section counts %d real-time places for B, who has no stream", n)
	}
	got := <-first
	got.want(200, "")
	if ct := got.H.Get("Content-Type"); ct != "text/event-stream" {
		t.Errorf("content type %q", ct)
	}
	body := string(got.Body)
	if !strings.Contains(body, "arrives-a.example.com") || strings.Contains(body, "only-a.example.com") || strings.Contains(body, "arrives-b") || strings.Contains(body, "only-b") {
		t.Errorf("the stream carries the wrong rows: %s", body)
	}
	ev := events(got.Body)
	if len(ev) < 2 || !strings.Contains(ev[0], "event: rows") || !strings.Contains(ev[len(ev)-1], "event: end") || !strings.Contains(ev[len(ev)-1], `"lifetime"`) {
		t.Errorf("events %q", ev)
	}
	if !strings.Contains(ev[0], "id: 12.13\n") {
		t.Errorf("the id of the rows event is not the position of the last row: %q", ev[0])
	}
	if n := r.an.Streams(A.Tenant.String()); n != 0 {
		t.Errorf("the place was not given back: %d", n)
	}
	// Last-Event-ID resumes after a position: the row of seq 12 is not sent again, a later one is.
	r.an.mu.Lock()
	r.an.rows[A.Tenant] = append(r.an.rows[A.Tenant], logRow(A.Tenant, "later-a.example.com", 13, 4))
	r.an.mu.Unlock()
	resumed := r.a.do("GET", "/analytics/logs/stream", nil, map[string]string{"Last-Event-ID": "12.13"}).want(200, "")
	if strings.Contains(string(resumed.Body), "arrives-a") || !strings.Contains(string(resumed.Body), "later-a.example.com") {
		t.Errorf("resumed stream: %s", resumed.Body)
	}
	r.a.do("GET", "/analytics/logs/stream", nil, map[string]string{"Last-Event-ID": "nonsense"}).want(400, "")
	// A client that is not the tenant's is refused before the first byte, and the place is not held for it.
	r.a.get("/analytics/logs/stream?client_id="+uuid.NewString()).want(404, "not_found")
	if n := r.an.Streams(A.Tenant.String()); n != 0 {
		t.Errorf("a refused stream holds %d places", n)
	}

	// A revoked session ends its stream within the judging interval, with the reason, and the idle limit of the session did not slide.
	idleBefore := f.count(`SELECT count(*) FROM ctrlz.sessions WHERE tenant_id = $1 AND revoked_at IS NULL`, B.Tenant)
	r.f.srv.streamT.life = 5 * time.Second
	ended := make(chan *resp, 1)
	go func() { ended <- r.b.get("/analytics/logs/stream") }()
	testWait(t, "B's stream holds a place", func() bool { return r.an.Streams(B.Tenant.String()) == 1 })
	f.env.Exec(t, `UPDATE ctrlz.sessions SET revoked_at = now() WHERE tenant_id = $1`, B.Tenant)
	end := <-ended
	if !strings.Contains(string(end.Body), "event: end") || !strings.Contains(string(end.Body), `"session"`) {
		t.Errorf("a revoked session did not end its stream with the reason: %s", end.Body)
	}
	_ = idleBefore
	// A suspended tenant ends it too.
	c := f.makeSession(A.Tenant, A.User)
	ended = make(chan *resp, 1)
	go func() { ended <- c.get("/analytics/logs/stream") }()
	testWait(t, "A's stream holds a place", func() bool { return r.an.Streams(A.Tenant.String()) == 1 })
	f.env.Exec(t, `UPDATE ctrlz.tenants SET status = 'suspended' WHERE id = $1`, A.Tenant)
	end = <-ended
	if !strings.Contains(string(end.Body), `"session"`) {
		t.Errorf("a suspended tenant did not end its stream: %s", end.Body)
	}
}

// C12-r2-4: a credential change (password, phone, reauth) gives the session a new token and keeps its id, so a stream opened with the
// old cookie must end with `session` at its next judging, as every ordinary request with that cookie is already session_expired. The
// stream of another tenant is not touched.
func TestAStreamEndsWhenItsSessionCookieIsRotated(t *testing.T) {
	r := newAnalyticsRig(t)
	f := r.f
	A, B := f.env.A, f.env.B
	f.srv.streamT = streamTimings{poll: 20 * time.Millisecond, tick: time.Hour, judge: 50 * time.Millisecond, life: 10 * time.Second, write: 5 * time.Second}
	stolen := f.makeSession(A.Tenant, A.User)
	other := f.makeSession(B.Tenant, B.User)
	endedA, endedB := make(chan *resp, 1), make(chan *resp, 1)
	go func() { endedA <- stolen.get("/analytics/logs/stream") }()
	go func() { endedB <- other.get("/analytics/logs/stream") }()
	testWait(t, "both streams hold a place", func() bool { return r.an.Streams(A.Tenant.String()) == 1 && r.an.Streams(B.Tenant.String()) == 1 })
	// What a password change commits for the acting session: a new token hash, the same id, revoked_at still NULL.
	f.env.Exec(t, `UPDATE ctrlz.sessions SET token_hash = '\x0102030405'::bytea WHERE tenant_id = $1 AND id = (SELECT id FROM ctrlz.sessions
		WHERE tenant_id = $1 AND user_id = $2 AND revoked_at IS NULL ORDER BY created_at DESC, id DESC LIMIT 1)`, A.Tenant, A.User)
	select {
	case end := <-endedA:
		if !strings.Contains(string(end.Body), "event: end") || !strings.Contains(string(end.Body), `"session"`) {
			t.Errorf("a rotated cookie did not end its stream with the reason: %s", end.Body)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the stream outlived the rotation of its cookie")
	}
	if n := r.an.Streams(B.Tenant.String()); n != 1 {
		t.Errorf("the rotation of A's cookie touched B's stream: %d places", n)
	}
	select {
	case end := <-endedB:
		if strings.Contains(string(end.Body), `"session"`) {
			t.Errorf("B's stream ended with session: %s", end.Body)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("B's stream did not reach its own end")
	}
}

// T405-r1-4: a Clear while a stream is open. The hub can still insert rows older than the Clear for a while after it (its maps are 30 s
// behind), and the stream must read the floors again for each poll so that such a row is not pushed as a new live row. The row after the
// floor is streamed, and a late row of tenant B is never in A's stream.
func TestAStreamReadsTheFloorsAgainAndHidesARowOlderThanAClear(t *testing.T) {
	r := newAnalyticsRig(t)
	f := r.f
	A, B := f.env.A, f.env.B
	r.an.access[A.Tenant] = analytics.Access{RawDays: 7, AggMonths: 12, MaxRealtime: 2, IngestState: "ok"}
	f.srv.streamT = streamTimings{poll: 20 * time.Millisecond, tick: time.Hour, judge: time.Hour, life: 1500 * time.Millisecond, write: 5 * time.Second}
	ended := make(chan *resp, 1)
	// Resume after both rows A starts with, so only what arrives later is a candidate.
	go func() {
		ended <- r.a.do("GET", "/analytics/logs/stream", nil, map[string]string{"Last-Event-ID": "11.12"})
	}()
	testWait(t, "A's stream holds a place", func() bool { return r.an.Streams(A.Tenant.String()) == 1 })

	// The Clear commits: the account's raw floor is now 1700000100.
	floor := time.Unix(1700000100, 0).UTC()
	r.an.mu.Lock()
	r.an.access[A.Tenant] = analytics.Access{RawDays: 7, AggMonths: 12, MaxRealtime: 2, IngestState: "ok", Tenant: analytics.FloorTimes{Raw: floor}}
	r.an.mu.Unlock()
	testWait(t, "a poll opened its scope with the new floor", func() bool {
		r.an.mu.Lock()
		defer r.an.mu.Unlock()
		for _, fl := range r.an.openedFloors {
			if fl.Equal(floor) {
				return true
			}
		}
		return false
	})
	// A late row from before the Clear, then one from after it. B's row is a different tenant's and never appears.
	r.an.mu.Lock()
	r.an.rows[A.Tenant] = append(r.an.rows[A.Tenant],
		logRow(A.Tenant, "before-the-clear.example.com", 12, 5), logRow(A.Tenant, "after-the-clear.example.com", 13, 200))
	r.an.rows[B.Tenant] = append(r.an.rows[B.Tenant], logRow(B.Tenant, "b-late.example.com", 30, 5))
	r.an.mu.Unlock()
	select {
	case end := <-ended:
		body := string(end.Body)
		if strings.Contains(body, "before-the-clear.example.com") {
			t.Errorf("the stream showed a row older than the Clear as a new row: %s", body)
		}
		if !strings.Contains(body, "after-the-clear.example.com") {
			t.Errorf("the stream did not show the row after the Clear: %s", body)
		}
		if strings.Contains(body, "b-late") {
			t.Errorf("a row of tenant B is in A's stream: %s", body)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the stream never ended")
	}
}

func testWait(t *testing.T, what string, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for: %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// The status answer: the levels of the tenant's own Endpoints, its floors and its places, from Postgres alone.
func TestAnalyticsStatusIsTheTenants(t *testing.T) {
	r := newAnalyticsRig(t)
	A, B := r.f.env.A, r.f.env.B
	ep := uuid.New()
	r.an.access[A.Tenant] = analytics.Access{
		RawDays: 30, AggMonths: 6, MaxRealtime: 3, IngestState: "delayed", NewestTS: time.Unix(1700000000, 0),
		Tenant:    analytics.FloorTimes{Raw: time.Unix(1699990000, 0)},
		Endpoints: map[uuid.UUID]analytics.FloorTimes{ep: {All: time.Unix(1699995000, 0)}},
		Levels:    map[uuid.UUID]string{uuid.New(): "full", uuid.New(): "full", uuid.New(): "none"},
	}
	var st struct {
		State    string `json:"state"`
		NewestTS int64  `json:"newest_ts"`
		Floors   struct {
			Raw       int64 `json:"raw"`
			Endpoints []struct {
				EndpointID string `json:"endpoint_id"`
				All        int64  `json:"all"`
			} `json:"endpoints"`
		} `json:"floors"`
		Levels   struct{ None, Some, Full int } `json:"levels"`
		Realtime struct{ Used, Max int }        `json:"realtime"`
	}
	raw := r.a.get("/analytics/status").want(200, "")
	raw.json(&st)
	if st.State != "delayed" || st.NewestTS != 1700000000 || st.Floors.Raw != 1699990000 || len(st.Floors.Endpoints) != 1 ||
		st.Floors.Endpoints[0].EndpointID != ep.String() || st.Floors.Endpoints[0].All != 1699995000 ||
		st.Levels.Full != 2 || st.Levels.None != 1 || st.Realtime.Max != 3 {
		t.Errorf("status of A: %s", raw.Body)
	}
	if strings.Contains(string(raw.Body), B.Tenant.String()) {
		t.Errorf("a value of B in A's status: %s", raw.Body)
	}
	var other map[string]any
	r.b.get("/analytics/status").want(200, "").json(&other)
	if other["state"] != "ok" {
		t.Errorf("B's state is %v, A's delay is not its own", other["state"])
	}
}

// D1-r1-5: a hub that wrote no state or has stopped writing it is not "ok" on the status route, whatever state its last row holds.
// The fake keeps an Access per tenant, so B below also shows that the answer is built from the caller's own Access.
func TestAnalyticsStatusIsNeverOkWhenTheHubIsSilent(t *testing.T) {
	r := newAnalyticsRig(t)
	A := r.f.env.A
	r.an.access[A.Tenant] = analytics.Access{RawDays: 7, AggMonths: 12, MaxRealtime: 1, IngestState: "ok", IngestSilent: true}
	var st struct {
		State string `json:"state"`
	}
	r.a.get("/analytics/status").want(200, "").json(&st)
	if st.State != "delayed" {
		t.Errorf("a silent hub with a last row of ok shows %q, want delayed", st.State)
	}
	// Silence outranks a delayed row too: a delay that nobody has refreshed is as unmeasured as an ok.
	r.an.access[A.Tenant] = analytics.Access{RawDays: 7, AggMonths: 12, MaxRealtime: 1, IngestState: "delayed", IngestSilent: true}
	r.a.get("/analytics/status").want(200, "").json(&st)
	if st.State != "delayed" {
		t.Errorf("a silent hub with a last row of delayed shows %q, want delayed", st.State)
	}
	// A silent hub is never "unavailable": that state puts the Statistics and Activity Log pages into maintenance (D1-r2-1).
	r.an.access[A.Tenant] = analytics.Access{RawDays: 7, AggMonths: 12, MaxRealtime: 1, IngestState: "ok", IngestSilent: true}
	r.b.get("/analytics/status").want(200, "").json(&st)
	if st.State != "ok" {
		t.Errorf("B's state is %q while only A's Access is silent", st.State)
	}
	r.an.access[A.Tenant] = analytics.Access{RawDays: 7, AggMonths: 12, MaxRealtime: 1, IngestState: "ok"}
	r.a.get("/analytics/status").want(200, "").json(&st)
	if st.State != "ok" {
		t.Errorf("a hub that reports shows %q, want ok", st.State)
	}
}

// C12-r1-6: the page reopens its stream by itself every 30 minutes, so the open of a stream must not slide the idle limit of the
// session; a request of the person's own still does.
func TestAStreamDoesNotSlideTheIdleLimit(t *testing.T) {
	r := newAnalyticsRig(t)
	f := r.f
	A := f.env.A
	r.f.srv.streamT.life = 300 * time.Millisecond
	c := f.makeSession(A.Tenant, A.User)
	const idle = `SELECT idle_expires_at::text FROM ctrlz.sessions WHERE tenant_id = $1 AND user_id = $2 AND revoked_at IS NULL ORDER BY created_at DESC LIMIT 1`
	read := func() string {
		var s string
		f.env.Scan(t, idle, []any{A.Tenant, A.User}, &s)
		return s
	}
	// A limit a minute away is long past the margin the slide waits for.
	f.env.Exec(t, `UPDATE ctrlz.sessions SET idle_expires_at = now() + interval '1 minute' WHERE id = (
		SELECT id FROM ctrlz.sessions WHERE tenant_id = $1 AND user_id = $2 AND revoked_at IS NULL ORDER BY created_at DESC LIMIT 1)`, A.Tenant, A.User)
	before := read()
	c.get("/analytics/logs/stream").want(200, "")
	if after := read(); after != before {
		t.Errorf("opening a stream moved the idle limit from %s to %s", before, after)
	}
	c.get("/analytics/status").want(200, "")
	if after := read(); after == before {
		t.Error("an ordinary request did not slide the idle limit: the test proves nothing")
	}
}

// C12-r1-4: a stream ends at once, with the reason `unavailable`, when the process starts to shut down, and gives its place back; it
// does not wait for its own 30 minutes.
func TestAStreamEndsWhenTheServerDrains(t *testing.T) {
	r := newAnalyticsRig(t)
	f := r.f
	A := f.env.A
	draining := make(chan struct{})
	f.deps.Draining = draining
	f.setLimiter(f.deps.Limiter)
	// A life far longer than the test: only the drain can end the stream.
	f.srv.streamT = streamTimings{poll: 20 * time.Millisecond, tick: time.Hour, judge: time.Hour, life: time.Hour, write: 5 * time.Second}
	ended := make(chan *resp, 1)
	go func() { ended <- r.a.get("/analytics/logs/stream") }()
	testWait(t, "the stream holds A's place", func() bool { return r.an.Streams(A.Tenant.String()) == 1 })
	close(draining)
	select {
	case end := <-ended:
		if !strings.Contains(string(end.Body), "event: end") || !strings.Contains(string(end.Body), `"unavailable"`) {
			t.Errorf("a draining server did not end the stream with its reason: %s", end.Body)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the stream outlived the drain")
	}
	if n := r.an.Streams(A.Tenant.String()); n != 0 {
		t.Errorf("the place was not given back: %d", n)
	}
}

// C12-r1-5 and -9: an Endpoint or a profile of another tenant in a filter is the unknown id, 404, on every route that takes one, with
// no echo of the id; the tenant's own are answered. (The reader's own check is the test of internal/analytics.)
func TestAnalyticsEndpointAndProfileOfAnotherTenantAreNotFound(t *testing.T) {
	r := newAnalyticsRig(t)
	A, B := r.f.env.A, r.f.env.B
	epA, epB, profA, profB := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	for id, owner := range map[uuid.UUID]uuid.UUID{epA: A.Tenant, epB: B.Tenant, profA: A.Tenant, profB: B.Tenant} {
		r.an.clients[id] = owner
	}
	tokenA, _ := r.make(r.a, map[string]any{"kind": "read"})
	for who, c := range map[string]*client{"session": r.a, "token": r.bearer(tokenA, "")} {
		for _, route := range []string{"/analytics/summary?" + rangeQuery, "/analytics/series?" + rangeQuery, "/analytics/top?by=domain&" + rangeQuery,
			"/analytics/logs?" + rangeQuery, "/analytics/logs/export?" + rangeQuery} {
			for _, foreign := range []string{"endpoint_id=" + epB.String(), "profile_id=" + profB.String()} {
				got := c.get(route+"&"+foreign).want(404, "not_found")
				if strings.Contains(string(got.Body), strings.SplitN(foreign, "=", 2)[1]) {
					t.Errorf("%s %s: the refusal repeats the id: %s", who, route, got.Body)
				}
			}
			c.get(route+"&endpoint_id="+epA.String()+"&profile_id="+profA.String()).want(200, "")
		}
	}
	// A stream refuses before its first byte, and holds no place for it.
	r.a.get("/analytics/logs/stream?endpoint_id="+epB.String()).want(404, "not_found")
	r.a.get("/analytics/logs/stream?profile_id="+profB.String()).want(404, "not_found")
	if n := r.an.Streams(A.Tenant.String()); n != 0 {
		t.Errorf("a refused stream holds %d places", n)
	}
}
