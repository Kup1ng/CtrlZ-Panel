package analytics

import (
	"context"
	"errors"
	"net"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/admission"
)

var (
	tenA  = uuid.MustParse("aaaaaaaa-0000-4000-8000-00000000000a")
	tenB  = uuid.MustParse("bbbbbbbb-0000-4000-8000-00000000000b")
	epA   = uuid.MustParse("e0000000-0000-4000-8000-0000000000a1")
	epB   = uuid.MustParse("e0000000-0000-4000-8000-0000000000b1")
	profA = uuid.MustParse("f0000000-0000-4000-8000-0000000000a1")
)

func day() Range { return Range{From: testNow.Add(-24 * time.Hour), To: testNow} }

// scopeFor makes a Scope of the tenant over the fakes.
func scopeFor(t *testing.T, tenant uuid.UUID, conn *fakeConn, dir *fakeDir) *Scope {
	t.Helper()
	r := newTestReader(t, conn, dir, nil)
	return r.Open(context.Background(), tenant, dir.access)
}

func newDir() *fakeDir {
	return &fakeDir{access: testAccess(), clients: map[uuid.UUID]ClientRef{}, endpoints: map[uuid.UUID]string{}, profiles: map[uuid.UUID]string{},
		rules: map[uuid.UUID]string{}, byKey: map[ClientKey]ClientRef{}}
}

var placeholder = regexp.MustCompile(`\{([a-z0-9]+):`)

// checkStatements holds the rules of 6.1 over what a request sent: the outer FROM is a ctrlz table with the tenant line, there
// is no UNION and no FROM-less SELECT, every placeholder has a parameter and every parameter a placeholder, the tenant is the
// scope's, and there are at most max statements.
func checkStatements(t *testing.T, what string, conn *fakeConn, tenant uuid.UUID, max int) {
	t.Helper()
	if n := len(conn.seen); n > max {
		t.Errorf("%s: %d statements, the bound is %d", what, n, max)
	}
	for _, r := range conn.seen {
		if !strings.HasPrefix(r.sql, "SELECT ") {
			t.Errorf("%s: a statement does not start with SELECT: %.40s", what, r.sql)
		}
		if !hasTable(r.sql) {
			t.Errorf("%s: no ctrlz table with the tenant line in %.120s", what, r.sql)
		}
		if strings.Contains(strings.ToUpper(r.sql), "UNION") || strings.Count(r.sql, "FROM ") != 1 {
			t.Errorf("%s: the statement has a UNION or more than one FROM: %.120s", what, r.sql)
		}
		if v, ok := r.param("tenant"); !ok || v != tenant.String() {
			t.Errorf("%s: the tenant parameter is %v, want %v", what, v, tenant)
		}
		used := map[string]bool{}
		for _, m := range placeholder.FindAllStringSubmatch(r.sql, -1) {
			used[m[1]] = true
			if _, ok := r.param(m[1]); !ok {
				t.Errorf("%s: placeholder %s has no parameter", what, m[1])
			}
		}
		for _, a := range r.args {
			if !used[a.Name] {
				t.Errorf("%s: parameter %s is not used", what, a.Name)
			}
		}
	}
}

// Every Scope method, with a spread of filters, obeys the rules of 6.1.
func TestEveryStatementObeysTheRulesOfTheReader(t *testing.T) {
	ten := uint16(14)
	svc := uint32(3)
	flt := uint16(7)
	filters := []Filters{
		{},
		{EndpointID: epA, ProfileID: profA, Protocol: "doh", Action: "block"},
		{Domain: "canary.example"},
		{Category: &ten},
		{Filter: &flt, Service: &svc, Rule: strings.Repeat("ab", 16)},
		{SourceCountry: "DE", DestinationCountry: "US", SourceASN: 1, DestinationASN: 2},
		// A destination filter alone sends the counters to the raw log, cut to its retention, and keeps the geography rollup for
		// the home widget, over the whole range (B3-r1-2).
		{DestinationCountry: "US"},
		{DestinationASN: 2},
	}
	ranges := []Range{
		day(),
		{From: testNow.Add(-time.Hour), To: testNow},
		{From: testNow.Add(-10 * 24 * time.Hour), To: testNow},
		{From: testNow.Add(-100 * 24 * time.Hour), To: testNow},
	}
	for fi, f := range filters {
		for ri, rg := range ranges {
			conn, dir := &fakeConn{}, newDir()
			dir.profiles[profA] = "p"
			if id, ok := ruleID(strings.Repeat("ab", 16)); ok {
				dir.rules[id] = "r"
			}
			s := scopeFor(t, tenA, conn, dir)
			if _, err := s.Summary(context.Background(), rg, f); err != nil {
				t.Fatalf("Summary %d/%d: %v", fi, ri, err)
			}
			checkStatements(t, "Summary", conn, tenA, maxStatements)
			conn.reset()
			if _, err := s.Series(context.Background(), rg, f); err != nil {
				t.Fatalf("Series %d/%d: %v", fi, ri, err)
			}
			checkStatements(t, "Series", conn, tenA, maxStatements)
			for _, by := range []By{ByEndpoint, ByClient, ByCategory, ByFilter, ByService, ByRule, ByDomain, BySourceCountry, ByDestinationCountry, BySourceNetwork, ByDestNetwork} {
				for _, so := range []SortOrder{SortDesc, SortAsc, SortTrending} {
					if so == SortTrending && by != ByEndpoint && by != ByClient {
						continue
					}
					conn.reset()
					if _, err := s.Top(context.Background(), TopRequest{By: by, Sort: so, Limit: 10, Range: rg, Filters: f}); err != nil {
						t.Fatalf("Top %s %s %d/%d: %v", by, so, fi, ri, err)
					}
					checkStatements(t, "Top "+string(by), conn, tenA, maxStatements)
				}
			}
		}
	}
	// The log methods.
	conn, dir := &fakeConn{}, newDir()
	dir.profiles[profA] = "p"
	s := scopeFor(t, tenA, conn, dir)
	q := LogQuery{From: testNow.Add(-24 * time.Hour), To: testNow, EndpointIDs: []uuid.UUID{epA}, ProfileIDs: []uuid.UUID{profA}, Actions: []string{"block"},
		Protocols: []string{"doh"}, RCodes: []string{"NXDOMAIN", "other"}, QTypes: []uint16{1, 28}, Filters: []uint16{7}, Services: []uint32{3}, Locations: []uint16{2},
		Q: ".canary.example", Limit: 25}
	if _, err := s.Logs(context.Background(), q); err != nil {
		t.Fatal(err)
	}
	checkStatements(t, "Logs", conn, tenA, maxStatements)
	conn.reset()
	if _, _, err := s.Tail(context.Background(), q, StreamPos{IngestSeq: 5, RowID: 9}, 200); err != nil {
		t.Fatal(err)
	}
	checkStatements(t, "Tail", conn, tenA, maxStatements)
	conn.reset()
	if _, err := s.Export(context.Background(), q, func(LogRow) error { return nil }); err != nil {
		t.Fatal(err)
	}
	checkStatements(t, "Export", conn, tenA, exportStatements)
	conn.reset()
	if _, err := s.PreviewNames(context.Background(), profA, testNow.Add(-24*time.Hour), testNow, true, func(PreviewName) error { return nil }); err != nil {
		t.Fatal(err)
	}
	checkStatements(t, "PreviewNames", conn, tenA, 1)
	conn.reset()
	if _, err := s.PreviewSeries(context.Background(), profA, []string{"a.example"}, testNow.Add(-24*time.Hour), testNow); err != nil {
		t.Fatal(err)
	}
	checkStatements(t, "PreviewSeries", conn, tenA, 1)
	conn.reset()
	if _, err := s.PreviewCoverage(context.Background(), profA, testNow.Add(-24*time.Hour), testNow); err != nil {
		t.Fatal(err)
	}
	checkStatements(t, "PreviewCoverage", conn, tenA, maxStatements)
}

// A name, a domain or a search text goes to the server as a parameter and never into the text of a statement, so it reaches no
// server log of a failed query (3.4) and cannot change the statement.
func TestNoValueInTheStatementText(t *testing.T) {
	const canary = "canary-9f3a.example"
	conn, dir := &fakeConn{}, newDir()
	// A rule filter is judged against the tenant's own rules before it is used (C12-r1-9), so the rule of the canary is the tenant's here.
	ruleHex := strings.Repeat("cd", 16)
	rid, _ := ruleID(ruleHex)
	dir.rules[rid] = "r"
	s := scopeFor(t, tenA, conn, dir)
	ctx := context.Background()
	if _, err := s.Summary(ctx, day(), Filters{Domain: canary, SourceCountry: "ZZ", Rule: strings.Repeat("cd", 16)}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Top(ctx, TopRequest{By: ByDomain, Sort: SortDesc, Limit: 5, Range: day(), Filters: Filters{Domain: canary}}); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{canary, "." + canary, `"` + canary + `"`} {
		if _, err := s.Logs(ctx, LogQuery{From: day().From, To: day().To, Q: q, Limit: 25}); err != nil {
			t.Fatal(err)
		}
	}
	if len(conn.seen) == 0 {
		t.Fatal("nothing was sent")
	}
	for _, r := range conn.seen {
		for _, bad := range []string{canary, "ZZ", strings.Repeat("cd", 16), tenA.String()} {
			if strings.Contains(r.sql, bad) {
				t.Errorf("the statement holds a value: %q in %.120s", bad, r.sql)
			}
		}
	}
	// And the three forms of the search reach the server as what they are.
	got := map[string]bool{}
	for _, r := range conn.seen {
		switch {
		case strings.Contains(r.sql, "endsWith("):
			got["suffix"] = true
		case strings.Contains(r.sql, "qname_norm = {"):
			got["exact"] = true
		case strings.Contains(r.sql, "qname_norm LIKE {"):
			got["substring"] = true
		}
	}
	for _, k := range []string{"suffix", "exact", "substring"} {
		if !got[k] {
			t.Errorf("no statement of the form %s", k)
		}
	}
}

// Two tenants: a Scope sends its own tenant on every statement and every call to Postgres, whoever's ids the request holds.
func TestAScopeSendsOnlyItsOwnTenant(t *testing.T) {
	conn, dir := &fakeConn{}, newDir()
	// The fake directory answers for both tenants alike, so the ids pass the check of 8.1 here and the test can look at what the
	// statements carry; TestAnEndpointOrProfileOfAnotherTenantIsNotFound is the test of the check itself.
	dir.profiles[uuid.MustParse("f0000000-0000-4000-8000-0000000000b1")] = "other"
	dir.clients[uuid.MustParse("c0000000-0000-4000-8000-0000000000b1")] = ClientRef{ID: uuid.MustParse("c0000000-0000-4000-8000-0000000000b1"), EndpointID: epB, Hash: defaultClientHash(), Label: "default"}
	r := newTestReader(t, conn, dir, nil)
	a := r.Open(context.Background(), tenA, dir.access)
	b := r.Open(context.Background(), tenB, dir.access)
	ctx := context.Background()
	// A holds B's Endpoint, profile and client in its request. The answer is the tenant line's, so the statement is A's.
	f := Filters{EndpointID: epB, ProfileID: uuid.MustParse("f0000000-0000-4000-8000-0000000000b1"), ClientID: uuid.MustParse("c0000000-0000-4000-8000-0000000000b1")}
	_, errA := a.Summary(ctx, day(), f)
	_, errB := b.Summary(ctx, day(), f)
	if errA != nil || errB != nil {
		t.Fatalf("summary: %v %v", errA, errB)
	}
	for i, rec := range conn.seen {
		want := tenA
		if i >= len(conn.seen)/2 {
			want = tenB
		}
		if v, _ := rec.param("tenant"); v != want.String() {
			t.Fatalf("statement %d carried tenant %v, want %v", i, v, want)
		}
	}
	for _, got := range dir.tenants {
		if got != tenA && got != tenB {
			t.Errorf("a directory call for tenant %v", got)
		}
	}
	// A scope with no tenant answers nothing.
	nobody := r.Open(context.Background(), uuid.Nil, dir.access)
	if _, err := nobody.Summary(ctx, day(), Filters{}); !errors.Is(err, ErrBadRequest) {
		t.Errorf("a Scope with no tenant: %v", err)
	}
	if _, err := r.LoadAccess(ctx, uuid.Nil); !errors.Is(err, ErrBadRequest) {
		t.Errorf("LoadAccess with no tenant: %v", err)
	}
}

func TestClientFilterOfAnotherEndpointOrTenantIsUnknown(t *testing.T) {
	conn, dir := &fakeConn{}, newDir()
	cid := uuid.MustParse("c0000000-0000-4000-8000-0000000000a1")
	dir.clients[cid] = ClientRef{ID: cid, EndpointID: epA, Hash: uuid.MustParse("11111111-1111-4111-8111-111111111111"), Label: "phone"}
	s := scopeFor(t, tenA, conn, dir)
	ctx := context.Background()
	if _, err := s.Summary(ctx, day(), Filters{EndpointID: epA, ClientID: cid}); err != nil {
		t.Fatal(err)
	}
	// The client of another tenant is not in the directory's answer; the client of another Endpoint does not match.
	if _, err := s.Summary(ctx, day(), Filters{EndpointID: epA, ClientID: uuid.New()}); !errors.Is(err, ErrNotFound) {
		t.Errorf("an unknown client: %v", err)
	}
	if _, err := s.Summary(ctx, day(), Filters{EndpointID: epB, ClientID: cid}); !errors.Is(err, ErrNotFound) {
		t.Errorf("a client of another Endpoint: %v", err)
	}
	if _, err := s.Summary(ctx, day(), Filters{ClientID: cid}); !errors.Is(err, ErrBadRequest) {
		t.Errorf("a client with no Endpoint: %v", err)
	}
}

// The client `default` owns the rows with no label, so its filter holds the hash and the zero id.
func TestDefaultClientFilterHoldsUnlabelledRows(t *testing.T) {
	conn, dir := &fakeConn{}, newDir()
	cid := uuid.MustParse("c0000000-0000-4000-8000-0000000000a2")
	dir.clients[cid] = ClientRef{ID: cid, EndpointID: epA, Hash: defaultClientHash(), Label: "default"}
	s := scopeFor(t, tenA, conn, dir)
	if _, err := s.Series(context.Background(), day(), Filters{EndpointID: epA, ClientID: cid}); err != nil {
		t.Fatal(err)
	}
	var found bool
	for _, a := range conn.seen[0].args {
		if arr, ok := a.Value.([]string); ok && len(arr) == 2 && arr[0] == defaultClientHash().String() && arr[1] == uuid.Nil.String() {
			found = true
		}
	}
	if !found {
		t.Errorf("the client filter of `default` is not [hash, zero]: %+v", conn.seen[0].args)
	}
}

func TestPlanStepsAndEdges(t *testing.T) {
	kath, _ := time.LoadLocation("Asia/Kathmandu")
	teh := tehran()
	cases := []struct {
		name     string
		r        Range
		step     Step
		snapped  bool
		from, to time.Time
	}{
		{"an hour", Range{From: testNow.Add(-time.Hour), To: testNow}, Step5m, false, testNow.Add(-time.Hour), testNow},
		{"widened to 5 minutes", Range{From: testNow.Add(-time.Hour - 90*time.Second), To: testNow.Add(-30 * time.Second)}, Step5m, false, testNow.Add(-time.Hour - 5*time.Minute), testNow},
		{"an old hour has no 5 minute table", Range{From: testNow.Add(-4 * 24 * time.Hour), To: testNow.Add(-4*24*time.Hour + time.Hour)}, Step30m, false, testNow.Add(-4 * 24 * time.Hour), testNow.Add(-4*24*time.Hour + time.Hour)},
		{"a day", day(), Step30m, false, day().From, day().To},
		{"10 days", Range{From: testNow.Add(-10 * 24 * time.Hour), To: testNow}, Step3h, false, testNow.Add(-10 * 24 * time.Hour), testNow},
		{"40 days in Tehran", Range{From: testNow.Add(-40 * 24 * time.Hour), To: testNow, TZ: teh}, StepDay, false,
			time.Date(2026, 10, 24, 0, 0, 0, 0, teh).UTC(), time.Date(2026, 12, 4, 0, 0, 0, 0, teh).UTC()},
		{"40 days in Kathmandu is snapped", Range{From: testNow.Add(-40 * 24 * time.Hour), To: testNow, TZ: kath}, StepDay, true,
			time.Date(2026, 10, 24, 0, 0, 0, 0, kath).UTC(), time.Date(2026, 12, 4, 0, 0, 0, 0, kath).UTC()},
	}
	for _, c := range cases {
		e, err := plan(c.r, testNow)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if e.Step != c.step || e.TZSnapped != c.snapped || !e.From.Equal(c.from) || !e.To.Equal(c.to) {
			t.Errorf("%s: got step %v snapped %v %v..%v, want %v %v %v..%v", c.name, e.Step, e.TZSnapped, e.From, e.To, c.step, c.snapped, c.from, c.to)
		}
	}
	for _, bad := range []Range{{}, {From: testNow, To: testNow}, {From: testNow.Add(-367 * 24 * time.Hour), To: testNow}} {
		if _, err := plan(bad, testNow); !errors.Is(err, ErrBadRequest) {
			t.Errorf("range %v..%v: %v", bad.From, bad.To, err)
		}
	}
	// The day edge of Tehran at 20:30 UTC: a range that ends at 20:29 UTC of one day ends at that day's midnight, and one that
	// ends at 20:31 takes the next day.
	e1, _ := plan(Range{From: time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC), To: time.Date(2026, 11, 20, 20, 29, 0, 0, time.UTC), TZ: teh}, testNow)
	e2, _ := plan(Range{From: time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC), To: time.Date(2026, 11, 20, 20, 31, 0, 0, time.UTC), TZ: teh}, testNow)
	if !e2.To.After(e1.To) || e2.To.Sub(e1.To) != 24*time.Hour {
		t.Errorf("day edges: %v then %v", e1.To, e2.To)
	}
}

func TestFloorRounding(t *testing.T) {
	at := func(h, m, s int) time.Time { return time.Date(2026, 12, 3, h, m, s, 0, time.UTC) }
	cases := []struct {
		t        Table
		in, want time.Time
	}{
		{TableRaw, at(10, 0, 0), at(10, 0, 0)},
		{TableRaw, at(10, 0, 1).Add(time.Millisecond), at(10, 0, 2)},
		{TableCounts5m, at(10, 1, 0), at(10, 5, 0)},
		{TableCounts, at(10, 1, 0), at(10, 30, 0)},
		{TableCategory, at(10, 30, 0), at(10, 30, 0)},
		{TableReason, at(10, 30, 1), at(11, 0, 0)},
		{TableGeo, at(23, 59, 59), time.Date(2026, 12, 4, 0, 0, 0, 0, time.UTC)},
		// Tehran midnight is 20:30 UTC.
		{TableDomain, at(10, 0, 0), at(20, 30, 0)},
		{TableDomain, at(20, 30, 0), at(20, 30, 0)},
		{TableDomain, at(20, 30, 1), time.Date(2026, 12, 4, 20, 30, 0, 0, time.UTC)},
	}
	for _, c := range cases {
		if got := Floor(c.t, c.in); !got.Equal(c.want) {
			t.Errorf("Floor(%s, %v) = %v, want %v", c.t, c.in, got, c.want)
		}
	}
}

// A clear hides a table's rows from its rounded floor, and an Endpoint's own floor goes in two array parameters.
func TestFloorsReachTheStatement(t *testing.T) {
	conn, dir := &fakeConn{}, newDir()
	dir.access.Tenant = FloorTimes{All: testNow.Add(-2*time.Hour + time.Minute)}
	dir.access.Endpoints = map[uuid.UUID]FloorTimes{epA: {All: testNow.Add(-time.Hour + time.Minute)}, epB: {Raw: testNow.Add(-time.Hour)}}
	s := scopeFor(t, tenA, conn, dir)
	if _, err := s.Series(context.Background(), day(), Filters{}); err != nil {
		t.Fatal(err)
	}
	st := conn.seen[0]
	if !strings.Contains(st.sql, "indexOf({") {
		t.Fatalf("no endpoint floor in %s", st.sql)
	}
	// The table is agg_counts: the account's floor is rounded up to 30 minutes, and epB's raw-only floor does not apply.
	wantBase := uint32(Floor(TableCounts, testNow.Add(-2*time.Hour+time.Minute)).Unix())
	if v, _ := st.param("p1"); v != wantBase {
		t.Errorf("base floor %v, want %v", v, wantBase)
	}
	var ids []string
	for _, a := range st.args {
		if arr, ok := a.Value.([]string); ok {
			ids = arr
		}
	}
	if len(ids) != 1 || ids[0] != epA.String() {
		t.Errorf("endpoint floors %v, want only %v (a raw-only floor is not a rollup's)", ids, epA)
	}
	// On the raw log both scopes apply, so the log of epB is cut too.
	conn.reset()
	if _, err := s.Logs(context.Background(), LogQuery{From: day().From, To: day().To, Limit: 25}); err != nil {
		t.Fatal(err)
	}
	ids = nil
	for _, a := range conn.seen[0].args {
		if arr, ok := a.Value.([]string); ok {
			ids = arr
		}
	}
	if len(ids) != 2 {
		t.Errorf("raw log endpoint floors %v, want both Endpoints", ids)
	}
}

func scripted(f func(r recorded) [][]any) *fakeConn { return &fakeConn{answer: f} }

func TestSummaryAssembly(t *testing.T) {
	conn := scripted(func(r recorded) [][]any {
		switch {
		case strings.Contains(r.sql, "AS proto"):
			return [][]any{
				{"doh", 80, 30, 40, 10, 5, 40, 10, 20, 10, 2},
				{"udp", 20, 10, 10, 0, 0, 10, 5, 5, 0, 0},
			}
		case strings.Contains(r.sql, "AS blocked"):
			return [][]any{{100, 60}}
		case strings.Contains(r.sql, "AS country"):
			return [][]any{{"IR", 30}, {"DE", 70}}
		case strings.Contains(r.sql, "FROM ctrlz.agg_reason") && strings.Contains(r.sql, "AS n"):
			return [][]any{{90}}
		case strings.Contains(r.sql, "AS n"):
			return [][]any{{100}}
		}
		return nil
	})
	dir := newDir()
	s := scopeFor(t, tenA, conn, dir)
	got, err := s.Summary(context.Background(), day(), Filters{})
	if err != nil {
		t.Fatal(err)
	}
	if got.Current != (Counts{100, 40, 50, 10, 5}) || got.Previous == nil || *got.Previous != (Counts{50, 15, 25, 10, 2}) {
		t.Errorf("counts %+v / %+v", got.Current, got.Previous)
	}
	if got.Encrypted.Share != 0.8 || got.Encrypted.ByProtocol["doh"] != 80 {
		t.Errorf("encrypted %+v", got.Encrypted)
	}
	if got.BenignBlocks.Count != 60 || got.BenignBlocks.Share != 0.6 {
		t.Errorf("benign %+v", got.BenignBlocks)
	}
	if got.HomeCountry.Share != 0.3 || len(got.HomeCountry.Countries) != 1 || got.HomeCountry.Countries[0] != (CountryCount{"IR", 30}) {
		t.Errorf("home %+v", got.HomeCountry)
	}
	if got.Coverage.Share != 1 || len(got.Coverage.Reasons) != 0 {
		t.Errorf("counter coverage %+v", got.Coverage)
	}
	if got.HomeCountry.Coverage.Share != 0.9 || strings.Join(got.HomeCountry.Coverage.Reasons, ",") != ReasonShed {
		t.Errorf("home coverage %+v", got.HomeCountry.Coverage)
	}
	checkStatements(t, "Summary", conn, tenA, maxStatements)
}

// A Refine outside the key of the rollups reads the raw log, says so, and still fits five statements.
func TestRawOnlyRefineIsNamedAndBounded(t *testing.T) {
	conn := &fakeConn{}
	s := scopeFor(t, tenA, conn, newDir())
	got, err := s.Summary(context.Background(), Range{From: testNow.Add(-30 * 24 * time.Hour), To: testNow}, Filters{Domain: "x.example", Category: new(uint16)})
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range conn.seen {
		if !strings.Contains(r.sql, "FROM ctrlz.dns_raw") && !strings.Contains(r.sql, "FROM ctrlz.agg_reason") && !strings.Contains(r.sql, "FROM ctrlz.agg_counts") {
			t.Errorf("unexpected table: %.100s", r.sql)
		}
	}
	if len(conn.seen) > maxStatements {
		t.Errorf("%d statements", len(conn.seen))
	}
	if !contains(got.Coverage.Reasons, ReasonRawOnly) {
		t.Errorf("reasons %v lack raw_only", got.Coverage.Reasons)
	}
	// The range is cut to the raw retention (7 days).
	if got.Range.From.Before(testNow.Add(-7 * 24 * time.Hour)) {
		t.Errorf("the range was not cut to the raw retention: %v", got.Range.From)
	}
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

func TestSeriesFillsEveryStep(t *testing.T) {
	first := uint32(day().From.Unix())
	conn := scripted(func(r recorded) [][]any {
		if strings.Contains(r.sql, "AS t,") {
			return [][]any{{first, 3, 2, 1}, {first + 1800*10, 5, 0, 0}}
		}
		return nil
	})
	s := scopeFor(t, tenA, conn, newDir())
	got, err := s.Series(context.Background(), day(), Filters{})
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Points) != 48 || got.Range.Step != Step30m {
		t.Fatalf("%d points of %v", len(got.Points), got.Range.Step)
	}
	if got.Points[0].Block != 3 || got.Points[10].Block != 5 || got.Points[11].Block != 0 {
		t.Errorf("points %+v", got.Points[:12])
	}
	// The KPI total is the sum of the series (the builder takes both from one table and one range).
	var sum uint64
	for _, p := range got.Points {
		sum += p.Block
	}
	if sum != 8 {
		t.Errorf("sum %d", sum)
	}
}

func TestTopAssemblyNamesRestAndOther(t *testing.T) {
	hA, hB, hC := uuid.New(), uuid.New(), uuid.New()
	cid := uuid.New()
	dir := newDir()
	dir.endpoints[epA] = "Home"
	dir.byKey[ClientKey{EndpointID: epA, Hash: hA}] = ClientRef{ID: cid, EndpointID: epA, Hash: hA, Label: "phone", Alias: "Ali's phone"}
	rule := uuid.New()
	dir.rules[rule] = "ads.example"
	conn := scripted(func(r recorded) [][]any {
		switch {
		case strings.Contains(r.sql, "AS total"):
			return [][]any{{100}}
		case strings.Contains(r.sql, "AS k1, toString(if("):
			return [][]any{{epA.String(), hA.String(), 50}, {epA.String(), hB.String(), 10}, {epA.String(), hC.String(), 5}}
		case strings.Contains(r.sql, "AS k1"):
			if strings.Contains(r.sql, "decision_ref AS k1") {
				return [][]any{{"rule:" + strings.ReplaceAll(rule.String(), "-", ""), 40}, {"rule:" + strings.Repeat("0", 32), 10}}
			}
			return [][]any{{epA.String(), 70, 40}, {epB.String(), 20, 30}}
		}
		return nil
	})
	s := scopeFor(t, tenA, conn, dir)
	ctx := context.Background()
	ep, err := s.Top(ctx, TopRequest{By: ByEndpoint, Sort: SortTrending, Limit: 10, Range: day()})
	if err != nil {
		t.Fatal(err)
	}
	if len(ep.Items) != 2 || ep.Items[0].Label != "Home" || ep.Items[0].Deleted || !ep.Items[1].Deleted || ep.Rest != 10 {
		t.Errorf("endpoints %+v rest %d", ep.Items, ep.Rest)
	}
	if ep.Items[0].Previous == nil || *ep.Items[0].Previous != 40 || ep.Items[0].Share != 0.7 {
		t.Errorf("trending item %+v", ep.Items[0])
	}
	cl, err := s.Top(ctx, TopRequest{By: ByClient, Sort: SortDesc, Limit: 10, Range: day()})
	if err != nil {
		t.Fatal(err)
	}
	if len(cl.Items) != 2 || cl.Items[0].Label != "Ali's phone" || cl.Items[0].Key != cid.String() || !cl.Items[1].Other || cl.Items[1].Queries != 15 || cl.Rest != 35 {
		t.Errorf("clients %+v rest %d", cl.Items, cl.Rest)
	}
	ru, err := s.Top(ctx, TopRequest{By: ByRule, Sort: SortDesc, Limit: 10, Range: day()})
	if err != nil {
		t.Fatal(err)
	}
	if ru.Items[0].Label != "ads.example" || !ru.Items[1].Deleted {
		t.Errorf("rules %+v", ru.Items)
	}
	for _, bad := range []TopRequest{
		{By: "nope", Sort: SortDesc, Limit: 10, Range: day()},
		{By: ByEndpoint, Sort: SortDesc, Limit: 0, Range: day()},
		{By: ByEndpoint, Sort: SortDesc, Limit: 101, Range: day()},
		{By: ByDomain, Sort: SortTrending, Limit: 10, Range: day()},
		{By: ByEndpoint, Sort: "up", Limit: 10, Range: day()},
	} {
		if _, err := s.Top(ctx, bad); !errors.Is(err, ErrBadRequest) {
			t.Errorf("%+v: %v", bad, err)
		}
	}
}

func TestCoverageReasons(t *testing.T) {
	dir := newDir()
	dir.access.Tenant = FloorTimes{All: testNow.Add(-6 * time.Hour)}
	dir.access.Levels = map[uuid.UUID]string{epA: "some"}
	dir.access.Gaps = []time.Time{testNow.Add(-3 * time.Hour)}
	dir.access.IngestState = "delayed"
	conn := scripted(func(r recorded) [][]any {
		if strings.Contains(r.sql, "AS n") {
			return [][]any{{100}}
		}
		return nil
	})
	s := scopeFor(t, tenA, conn, dir)
	got, err := s.Top(context.Background(), TopRequest{By: ByFilter, Sort: SortDesc, Limit: 5, Range: day(), Filters: Filters{EndpointID: epA}})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{ReasonCleared, ReasonLevel, ReasonLost, ReasonDelayed}
	if strings.Join(got.Coverage.Reasons, ",") != strings.Join(want, ",") {
		t.Errorf("reasons %v, want %v", got.Coverage.Reasons, want)
	}
	// A range that starts before the first kept time of the table.
	old, err := s.Series(context.Background(), Range{From: testNow.Add(-380 * 24 * time.Hour), To: testNow.Add(-30 * 24 * time.Hour)}, Filters{})
	if err != nil {
		t.Fatal(err)
	}
	if !contains(old.Coverage.Reasons, ReasonRetention) {
		t.Errorf("reasons %v lack retention", old.Coverage.Reasons)
	}
}

func logValues(i int, ep uuid.UUID, ts time.Time) []any {
	return []any{uint32(ts.Unix()), uint64(1000 - i), ep, uuid.Nil, profA, uuid.Nil, uuid.Nil, "a.example", uint16(1), uint16(0), "block", "filter", "filter", "filter:7",
		uint16(0), "doh", net.ParseIP("192.0.2.7").To16(), "IR", uint32(1), "DE", uint32(2), []string{}, uint64(1), uint64(1), uint16(3), uint32(100), uint64(i + 1)}
}

func TestLogsPageCursorAndNames(t *testing.T) {
	dir := newDir()
	dir.endpoints[epA] = "Home"
	conn := scripted(func(r recorded) [][]any {
		if strings.Contains(r.sql, "ORDER BY ts DESC") {
			var rows [][]any
			for i := 0; i < 26; i++ { // one past the page
				rows = append(rows, logValues(i, epA, testNow.Add(-time.Duration(i)*time.Minute)))
			}
			return rows
		}
		return nil
	})
	s := scopeFor(t, tenA, conn, dir)
	page, err := s.Logs(context.Background(), LogQuery{From: day().From, To: day().To, Limit: 25})
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Rows) != 25 || page.Next == "" {
		t.Fatalf("%d rows, next %q", len(page.Rows), page.Next)
	}
	c, err := ParseCursor(page.Next)
	if err != nil || c.RowID != page.Rows[24].RowID || c.TS != uint32(page.Rows[24].TS.Unix()) {
		t.Errorf("cursor %+v %v", c, err)
	}
	r0 := page.Rows[0]
	if r0.EndpointName != "Home" || r0.EndpointDeleted || r0.ProfileName != "" || !r0.ProfileDeleted || r0.ClientLabel != "default" || r0.SourceIP.String() != "192.0.2.7" || len(r0.SourceIP) != 4 {
		t.Errorf("row %+v", r0)
	}
	// The next page's statement carries the cursor.
	conn.reset()
	if _, err := s.Logs(context.Background(), LogQuery{From: day().From, To: day().To, Limit: 25, Cursor: page.Next}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(conn.seen[0].sql, "row_id < {") {
		t.Errorf("the cursor is not in the statement")
	}
	for _, bad := range []LogQuery{
		{From: day().From, To: day().To, Limit: 10},
		{From: day().From, To: day().To, Limit: 25, Cursor: "!!"},
		{From: day().From, To: day().To, Limit: 25, Cursor: "AAAA"},
		{From: day().From, To: day().To, Limit: 25, Actions: []string{"nope"}},
		{From: day().From, To: day().To, Limit: 25, RCodes: []string{"BOGUS"}},
		{From: day().From, To: day().To, Limit: 25, Q: strings.Repeat("a", maxNameText+1)},
		{From: day().From, To: day().To, Limit: 25, Q: "bad name"},
		{From: day().From, To: day().To, Limit: 25, EndpointIDs: make([]uuid.UUID, 21)},
	} {
		if _, err := s.Logs(context.Background(), bad); err == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
	if _, err := s.Logs(context.Background(), LogQuery{From: testNow.Add(-8 * 24 * time.Hour), To: testNow, Limit: 25}); !errors.Is(err, ErrRangeOutsideRetention) {
		t.Errorf("a range before the raw retention: %v", err)
	}
}

func TestCursorRoundTripAndRefusals(t *testing.T) {
	in := Cursor{TS: 1_800_000_000, RowID: 1<<63 + 7}
	out, err := ParseCursor(in.Encode())
	if err != nil || out != in {
		t.Fatalf("%+v %v", out, err)
	}
	for _, bad := range []string{"", "x", in.Encode() + "A", strings.Repeat("A", 40)} {
		if _, err := ParseCursor(bad); !errors.Is(err, ErrBadCursor) {
			t.Errorf("%q: %v", bad, err)
		}
	}
}

// An export reads blocks of 2,000 rows, stops at 50,000, and says whether it was cut.
func TestExportBoundsAndTruncation(t *testing.T) {
	for _, tc := range []struct {
		name      string
		available int
		wantRows  int
		wantCut   bool
	}{
		{"short", 4321, 4321, false},
		{"exactly the bound", MaxExportRows, MaxExportRows, false},
		{"one past the bound", MaxExportRows + 1, MaxExportRows, true},
		{"empty", 0, 0, false},
	} {
		served := 0
		conn := scripted(func(r recorded) [][]any {
			limit := int(r.args[len(r.args)-1].Value.(uint32))
			n := min(limit, tc.available-served)
			var rows [][]any
			for i := 0; i < n; i++ {
				rows = append(rows, logValues(served+i, epA, testNow.Add(-time.Duration(served+i)*time.Second)))
			}
			served += n
			return rows
		})
		s := scopeFor(t, tenA, conn, newDir())
		got := 0
		cut, err := s.Export(context.Background(), LogQuery{From: day().From, To: day().To}, func(LogRow) error { got++; return nil })
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if got != tc.wantRows || cut != tc.wantCut {
			t.Errorf("%s: %d rows cut %v, want %d %v", tc.name, got, cut, tc.wantRows, tc.wantCut)
		}
		for _, r := range conn.seen {
			if n := r.args[len(r.args)-1].Value.(uint32); n > exportBlock {
				t.Errorf("%s: a block of %d rows", tc.name, n)
			}
		}
	}
	// The writer says it has enough.
	conn := scripted(func(r recorded) [][]any {
		var rows [][]any
		for i := 0; i < 10; i++ {
			rows = append(rows, logValues(i, epA, testNow))
		}
		return rows
	})
	s := scopeFor(t, tenA, conn, newDir())
	n := 0
	cut, err := s.Export(context.Background(), LogQuery{From: day().From, To: day().To}, func(LogRow) error {
		n++
		if n == 3 {
			return ErrStop
		}
		return nil
	})
	if err != nil || !cut || n != 3 {
		t.Errorf("stop: %d rows cut %v %v", n, cut, err)
	}
}

func TestTailMovesThePosition(t *testing.T) {
	conn := scripted(func(r recorded) [][]any {
		if strings.Contains(r.sql, "ORDER BY ingest_seq ASC") {
			return [][]any{logValues(4, epA, testNow), logValues(5, epA, testNow)}
		}
		return nil
	})
	s := scopeFor(t, tenA, conn, newDir())
	rows, pos, err := s.Tail(context.Background(), LogQuery{}, StreamPos{IngestSeq: 3}, 200)
	if err != nil || len(rows) != 2 || pos.IngestSeq != 6 || pos.RowID != rows[1].RowID {
		t.Fatalf("%d rows pos %+v %v", len(rows), pos, err)
	}
	// With nothing new the position stays.
	s2 := scopeFor(t, tenA, &fakeConn{}, newDir())
	_, pos2, err := s2.Tail(context.Background(), LogQuery{}, StreamPos{IngestSeq: 9, RowID: 9}, 200)
	if err != nil || pos2 != (StreamPos{IngestSeq: 9, RowID: 9}) {
		t.Errorf("pos %+v %v", pos2, err)
	}
	if _, _, err := s2.Tail(context.Background(), LogQuery{}, StreamPos{}, 201); !errors.Is(err, ErrBadRequest) {
		t.Errorf("a poll of 201 rows: %v", err)
	}
	// The poll reads the last 15 minutes of ts.
	var since uint32
	for _, a := range conn.seen[0].args {
		if v, ok := a.Value.(uint32); ok && a.Name == "p2" {
			since = v
		}
	}
	if want := uint32(testNow.Add(-RealTimeWindow).Unix()); since != want {
		t.Errorf("since %d, want %d", since, want)
	}
}

func TestStatementErrorsAreClassed(t *testing.T) {
	conn := &fakeConn{err: errors.New("dial tcp 10.0.0.1:9000: connect: refused with a name canary.example")}
	s := scopeFor(t, tenA, conn, newDir())
	_, err := s.Series(context.Background(), day(), Filters{})
	if !errors.Is(err, ErrUnavailable) || strings.Contains(err.Error(), "canary") || strings.Contains(err.Error(), "10.0.0.1") {
		t.Errorf("error %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := s.Series(ctx, day(), Filters{}); !errors.Is(err, context.Canceled) {
		t.Errorf("a client that left: %v", err)
	}
}

// A tenant that holds its turns, or has spent its time, gets the refusals of the admission point and sends nothing.
func TestScopeTakesATurnAndTheBudget(t *testing.T) {
	clk := &stepClock{t: testNow}
	adm := admission.NewAnalytics(admission.AnalyticsConfig{TenantTurns: 1, Wait: 20 * time.Millisecond, Budget: time.Second, Now: clk.now})
	conn, dir := &fakeConn{}, newDir()
	r := newTestReader(t, conn, dir, adm)
	s := r.Open(context.Background(), tenA, dir.access)
	hold, err := adm.Turn(context.Background(), tenA.String())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Series(context.Background(), day(), Filters{}); !errors.Is(err, admission.ErrAnalyticsBusy) {
		t.Errorf("no turn: %v", err)
	}
	if len(conn.seen) != 0 {
		t.Error("a request with no turn reached ClickHouse")
	}
	clk.t = clk.t.Add(2 * time.Second) // the turn ran for longer than the budget
	hold()
	if _, err := s.Series(context.Background(), day(), Filters{}); !errors.Is(err, admission.ErrAnalyticsBudget) {
		t.Errorf("a spent budget: %v", err)
	}
	if len(conn.seen) != 0 {
		t.Error("a request over its budget reached ClickHouse")
	}
}

// stepClock is the application clock of a test, moved by hand.
type stepClock struct{ t time.Time }

func (c *stepClock) now() time.Time { return c.t }

func TestACategoryIsInOneGroup(t *testing.T) {
	cases := map[uint16]Group{0: GroupUncategorized, 1: GroupContent, 14: GroupSecurity, 15: GroupSecurity, 16: GroupSecurity, 17: GroupContent, 20: GroupContent,
		21: GroupUncategorized, 100: GroupUncategorized, 101: GroupServices, 112: GroupServices, 113: GroupUncategorized, 65535: GroupUncategorized}
	for c, g := range cases {
		if got := CategoryGroup(c); got != g {
			t.Errorf("category %d: %s, want %s", c, got, g)
		}
	}
}
