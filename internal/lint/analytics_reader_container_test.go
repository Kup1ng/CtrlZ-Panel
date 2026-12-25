package lint_test

import (
	"context"
	"errors"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/admission"
	"github.com/Kup1ng/CtrlZ-Panel/internal/analytics"
	"github.com/Kup1ng/CtrlZ-Panel/internal/migrate"
	"github.com/Kup1ng/CtrlZ-Panel/internal/secret"
	"github.com/Kup1ng/CtrlZ-Shared/identity"
)

// The reader of P5 B3 against the pinned ClickHouse image (D69: GitHub only): the real users, grants, row policies and
// migrations, a fixture of two tenants that share names, client hashes, filter ids and times, and every Scope method asked
// through the real driver as `ctrlz_api` and `ctrlz_preview`. The expected numbers are tallied from the fixture rows in Go and
// never written by hand, so the test follows a change of the generator.

// labDir is the directory of the test: what Postgres would answer.
type labDir struct {
	access    analytics.Access
	clients   map[uuid.UUID]analytics.ClientRef
	byKey     map[analytics.ClientKey]analytics.ClientRef
	endpoints map[uuid.UUID]string
	profiles  map[uuid.UUID]string
}

func (d *labDir) Access(context.Context, uuid.UUID) (analytics.Access, error) { return d.access, nil }

func (d *labDir) ClientsByID(_ context.Context, _ uuid.UUID, ids []uuid.UUID) (map[uuid.UUID]analytics.ClientRef, error) {
	out := map[uuid.UUID]analytics.ClientRef{}
	for _, id := range ids {
		if c, ok := d.clients[id]; ok {
			out[id] = c
		}
	}
	return out, nil
}

func (d *labDir) Names(_ context.Context, _ uuid.UUID, q analytics.NameQuery) (analytics.Names, error) {
	n := analytics.Names{Endpoints: map[uuid.UUID]string{}, Profiles: map[uuid.UUID]string{}, Rules: map[uuid.UUID]string{}, Clients: map[analytics.ClientKey]analytics.ClientRef{}}
	for _, id := range q.Endpoints {
		if v, ok := d.endpoints[id]; ok {
			n.Endpoints[id] = v
		}
	}
	for _, id := range q.Profiles {
		if v, ok := d.profiles[id]; ok {
			n.Profiles[id] = v
		}
	}
	for _, k := range q.Clients {
		if v, ok := d.byKey[k]; ok {
			n.Clients[k] = v
		}
	}
	return n, nil
}

type tally struct {
	rows, block, bypass, redirect, doh, benign, blocked, home uint64
	byName                                                    map[string]uint64
	byRef                                                     map[string]uint64
	byCC                                                      map[string]uint64
}

func tallyRows(rows []analytics.FixtureRow, keep func(analytics.FixtureRow) bool) tally {
	t := tally{byName: map[string]uint64{}, byRef: map[string]uint64{}, byCC: map[string]uint64{}}
	for _, r := range rows {
		if keep != nil && !keep(r) {
			continue
		}
		t.rows++
		switch r.Action {
		case "block":
			t.block++
			t.blocked++
			if r.TrafficCat != analytics.CatMalware && r.TrafficCat != analytics.CatPhishing && r.TrafficCat != analytics.CatNewDomains {
				t.benign++
			}
		case "bypass":
			t.bypass++
		case "redirect":
			t.redirect++
		}
		if r.Protocol == "doh" {
			t.doh++
		}
		if r.AnswerCountry == "IR" {
			t.home++
		}
		t.byName[r.Qname]++
		t.byRef[r.DecisionRef]++
		t.byCC[r.AnswerCountry]++
	}
	return t
}

func TestAnalyticsReaderOnClickHouse(t *testing.T) {
	lab := newClickHouseLab(t)
	files := map[string][]byte{}
	pw := map[string]string{}
	for _, u := range chUserNames {
		pw[u] = "Pw" + uuid.NewString() + "-" + u
		files[u] = []byte(pw[u] + "\n")
	}
	name := lab.runWith(files, false, true)
	for _, u := range chUserNames {
		lab.wantReady(name, "ctrlz_"+u, pw[u])
	}
	addr := lab.nativeAddr(name)
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()

	mdb := migrate.OpenAnalytics(migrate.AnalyticsConfig{Addr: addr, User: "ctrlz_migrator", Password: secret.New(pw["migrator"])})
	defer func() { _ = mdb.Close() }()
	if _, err := migrate.UpAnalytics(ctx, mdb); err != nil {
		t.Fatalf("migrations: %v", err)
	}

	// The fixture: two tenants with the same names, client hashes, filter ids and the same times.
	now := time.Now().UTC().Truncate(time.Second)
	phone, laptop, ghost := uuid.UUID(identity.ClientHash("phone")), uuid.UUID(identity.ClientHash("laptop")), uuid.UUID(identity.ClientHash("ghost"))
	tenA, tenB := uuid.New(), uuid.New()
	epA, epB := uuid.New(), uuid.New()
	profA, profB := uuid.New(), uuid.New()
	// recent is the first row id of a tenant's rows of the last minutes. B's are later in the order of ingest than A's, so the head of a
	// stream tells the two tenants apart.
	mk := func(ten, ep, prof uuid.UUID, n int, recent uint64) analytics.Fixture {
		var f analytics.Fixture
		f.Rows = analytics.GenerateRows(analytics.RowSpec{Tenant: ten, Endpoint: ep, Profile: prof, Clients: []uuid.UUID{phone, laptop, ghost}, Start: now.Add(-3 * time.Hour), N: n})
		// A few rows of the last minutes, for the Real-Time poll.
		f.Rows = append(f.Rows, analytics.GenerateRows(analytics.RowSpec{Tenant: ten, Endpoint: ep, Profile: prof, Clients: []uuid.UUID{phone}, Start: now.Add(-5 * time.Minute), Every: time.Second, N: 20, First: recent})...)
		f.DeriveCounters()
		return f
	}
	fa, fb := mk(tenA, epA, profA, 600, 10000), mk(tenB, epB, profB, 300, 20000)
	ing := chConn(t, addr, "ctrlz_ingest", pw["ingest"])
	for _, f := range []analytics.Fixture{fa, fb} {
		if err := analytics.LoadFixture(ctx, ing, f); err != nil {
			t.Fatalf("load: %v", err)
		}
	}

	apiConn, err := analytics.Connect(analytics.ConnConfig{Addr: addr, User: "ctrlz_api", Password: secret.New(pw["api"])})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = apiConn.Close() })
	prevConn, err := analytics.Connect(analytics.ConnConfig{Addr: addr, User: "ctrlz_preview", Password: secret.New(pw["preview"])})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = prevConn.Close() })

	cPhone, cLaptop := uuid.New(), uuid.New()
	dirFor := func(ep, prof uuid.UUID) *labDir {
		return &labDir{
			access: analytics.Access{RawDays: 30, AggMonths: 12, HomeCountries: []string{"IR"}, Now: now, IngestState: "ok",
				Levels: map[uuid.UUID]string{ep: "full"}, Endpoints: map[uuid.UUID]analytics.FloorTimes{}},
			clients: map[uuid.UUID]analytics.ClientRef{
				cPhone:  {ID: cPhone, EndpointID: ep, Hash: phone, Label: "phone"},
				cLaptop: {ID: cLaptop, EndpointID: ep, Hash: laptop, Label: "laptop"},
			},
			byKey: map[analytics.ClientKey]analytics.ClientRef{
				{EndpointID: ep, Hash: phone}:  {ID: cPhone, EndpointID: ep, Hash: phone, Label: "phone"},
				{EndpointID: ep, Hash: laptop}: {ID: cLaptop, EndpointID: ep, Hash: laptop, Label: "laptop"},
			},
			endpoints: map[uuid.UUID]string{ep: "Home"}, profiles: map[uuid.UUID]string{prof: "Family"},
		}
	}
	dirA, dirB := dirFor(epA, profA), dirFor(epB, profB)
	newReader := func(conn analytics.Conn, dir analytics.Directory, deadline time.Duration) *analytics.Reader {
		r, err := analytics.New(analytics.Config{Conn: conn, Dir: dir, Adm: admission.NewAnalytics(admission.AnalyticsConfig{}), Deadline: deadline,
			Now: func() time.Time { return now }})
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	rA, rB := newReader(apiConn, dirA, 10*time.Second), newReader(apiConn, dirB, 10*time.Second)
	a := rA.Open(ctx, tenA, dirA.access)
	b := rB.Open(ctx, tenB, dirB.access)

	wantA, wantB := tallyRows(fa.Rows, nil), tallyRows(fb.Rows, nil)
	rng := analytics.Range{From: now.Add(-4 * time.Hour), To: now.Add(time.Minute)}
	day := analytics.Range{From: now.Add(-26 * time.Hour), To: now.Add(time.Minute)}

	for _, c := range []struct {
		who  string
		s    *analytics.Scope
		want tally
	}{{"A", a, wantA}, {"B", b, wantB}} {
		for _, r := range []struct {
			name string
			rg   analytics.Range
		}{{"the five minute table", rng}, {"the 30 minute rollup", day}} {
			sum, err := c.s.Summary(ctx, r.rg, analytics.Filters{})
			if err != nil {
				t.Fatalf("%s Summary (%s): %v", c.who, r.name, err)
			}
			got := sum.Current
			if got.Queries != c.want.rows || got.Blocked != c.want.block || got.Bypassed != c.want.bypass || got.Redirected != c.want.redirect || got.Refused != 0 {
				t.Errorf("%s Summary (%s): %+v, want %d queries %d/%d/%d", c.who, r.name, got, c.want.rows, c.want.block, c.want.bypass, c.want.redirect)
			}
			if sum.BenignBlocks.Count != c.want.benign {
				t.Errorf("%s benign blocks %d, want %d", c.who, sum.BenignBlocks.Count, c.want.benign)
			}
			if wantShare := float64(c.want.home) / float64(c.want.rows); sum.HomeCountry.Share < wantShare-1e-9 || sum.HomeCountry.Share > wantShare+1e-9 {
				t.Errorf("%s home country share %v, want %v", c.who, sum.HomeCountry.Share, wantShare)
			}
			if sum.Encrypted.ByProtocol["doh"] != c.want.doh {
				t.Errorf("%s doh %d, want %d", c.who, sum.Encrypted.ByProtocol["doh"], c.want.doh)
			}
			if sum.HomeCountry.Coverage.Share != 1 || len(sum.Coverage.Reasons) != 0 {
				t.Errorf("%s coverage of a complete fixture: %+v / %+v", c.who, sum.Coverage, sum.HomeCountry.Coverage)
			}
			// The KPI totals are the sum of the series.
			ser, err := c.s.Series(ctx, r.rg, analytics.Filters{})
			if err != nil {
				t.Fatalf("%s Series: %v", c.who, err)
			}
			var blk, byp, red uint64
			for _, p := range ser.Points {
				blk += p.Block
				byp += p.Bypass
				red += p.Redirect
			}
			if blk != got.Blocked {
				t.Errorf("%s (%s): the series sums to %d blocked, the summary says %d", c.who, r.name, blk, got.Blocked)
			}
			// A Redirect whose location is down is stored with the action redirect (p4b-proxy 6.5): every statistic counts by
			// that column, so it is a Redirect in the series as in the totals and never a Bypass. Fails if a statement counts a
			// redirect row, or part of them, as Bypass.
			if byp != c.want.bypass || red != c.want.redirect {
				t.Errorf("%s (%s): the series sums to %d bypassed and %d redirected, want %d and %d", c.who, r.name, byp, red, c.want.bypass, c.want.redirect)
			}
		}

		// Top: the items and the rest add up to the total, for each dimension, and match the tally.
		for _, by := range []analytics.By{analytics.ByEndpoint, analytics.ByClient, analytics.ByCategory, analytics.ByFilter, analytics.ByDomain, analytics.ByDestinationCountry, analytics.BySourceCountry, analytics.ByDestNetwork} {
			top, err := c.s.Top(ctx, analytics.TopRequest{By: by, Sort: analytics.SortDesc, Limit: 3, Range: rng})
			if err != nil {
				t.Fatalf("%s Top %s: %v", c.who, by, err)
			}
			var listed uint64
			for _, it := range top.Items {
				listed += it.Queries
			}
			if listed+top.Rest != top.Total {
				t.Errorf("%s Top %s: items %d + rest %d != total %d", c.who, by, listed, top.Rest, top.Total)
			}
			if by == analytics.ByDomain && (top.Total != c.want.rows || len(top.Items) != 3) {
				t.Errorf("%s Top domains: total %d (want %d), %d items", c.who, top.Total, c.want.rows, len(top.Items))
			}
		}
		fl, err := c.s.Top(ctx, analytics.TopRequest{By: analytics.ByFilter, Sort: analytics.SortDesc, Limit: 10, Range: rng})
		if err != nil {
			t.Fatal(err)
		}
		gotRef := map[string]uint64{}
		for _, it := range fl.Items {
			gotRef[it.Key] = it.Queries
		}
		for _, k := range []string{"filter:7", "filter:14"} {
			if gotRef[k] != c.want.byRef[k] {
				t.Errorf("%s Top filters: %s %d, want %d", c.who, k, gotRef[k], c.want.byRef[k])
			}
		}
	}

	// A Refine outside every rollup's key reads the raw log, says so, and still answers exactly.
	for _, c := range []struct {
		s    *analytics.Scope
		rows []analytics.FixtureRow
	}{{a, fa.Rows}, {b, fb.Rows}} {
		want := tallyRows(c.rows, func(r analytics.FixtureRow) bool { return r.Qname == "ads.example" && r.Protocol == "doh" })
		sum, err := c.s.Summary(ctx, rng, analytics.Filters{Domain: "ads.example", Protocol: "doh"})
		if err != nil {
			t.Fatal(err)
		}
		if sum.Current.Queries != want.rows {
			t.Errorf("Summary of a domain and a protocol: %d, want %d", sum.Current.Queries, want.rows)
		}
		if !strings.Contains(strings.Join(sum.Coverage.Reasons, ","), analytics.ReasonRawOnly) {
			t.Errorf("reasons %v lack raw_only", sum.Coverage.Reasons)
		}
	}

	// Clients: the list folds a hash with no client into "Other clients", and the filter finds a client's rows.
	cl, err := a.Top(ctx, analytics.TopRequest{By: analytics.ByClient, Sort: analytics.SortDesc, Limit: 10, Range: rng})
	if err != nil {
		t.Fatal(err)
	}
	var others, labelled int
	for _, it := range cl.Items {
		if it.Other {
			others++
		} else if it.Label == "phone" || it.Label == "laptop" {
			labelled++
		}
	}
	if others != 1 || labelled != 2 {
		t.Errorf("clients list %+v", cl.Items)
	}
	wantPhone := tallyRows(fa.Rows, func(r analytics.FixtureRow) bool { return r.ClientID == phone })
	sp, err := a.Summary(ctx, rng, analytics.Filters{EndpointID: epA, ClientID: cPhone})
	if err != nil {
		t.Fatal(err)
	}
	if sp.Current.Queries != wantPhone.rows {
		t.Errorf("client filter: %d queries, want %d", sp.Current.Queries, wantPhone.rows)
	}

	// The log: every page, in order, none of the other tenant's, and the three forms of the search.
	collect := func(s *analytics.Scope, q analytics.LogQuery) []analytics.LogRow {
		var all []analytics.LogRow
		for {
			p, err := s.Logs(ctx, q)
			if err != nil {
				t.Fatalf("Logs: %v", err)
			}
			all = append(all, p.Rows...)
			if p.Next == "" {
				return all
			}
			q.Cursor = p.Next
		}
	}
	base := analytics.LogQuery{From: now.Add(-4 * time.Hour), To: now.Add(time.Minute), Limit: 100}
	for _, c := range []struct {
		s    *analytics.Scope
		ep   uuid.UUID
		want tally
	}{{a, epA, wantA}, {b, epB, wantB}} {
		rows := collect(c.s, base)
		if uint64(len(rows)) != c.want.rows {
			t.Errorf("the log has %d rows, want %d", len(rows), c.want.rows)
		}
		seen := map[uint64]bool{}
		for i, r := range rows {
			if r.EndpointID != c.ep || r.EndpointName != "Home" {
				t.Fatalf("a row of another tenant: %+v", r)
			}
			if seen[r.RowID] {
				t.Fatalf("row %d twice", r.RowID)
			}
			seen[r.RowID] = true
			if i > 0 && (r.TS.After(rows[i-1].TS) || (r.TS.Equal(rows[i-1].TS) && r.RowID > rows[i-1].RowID)) {
				t.Fatalf("the log is not newest first at %d", i)
			}
		}
		for q, want := range map[string]uint64{`"ads.example"`: c.want.byName["ads.example"], ".example": c.want.rows, "cdn": c.want.byName["cdn.example"]} {
			qq := base
			qq.Q = q
			if got := uint64(len(collect(c.s, qq))); got != want {
				t.Errorf("search %q: %d rows, want %d", q, got, want)
			}
		}
	}
	// The export gives the same rows in blocks.
	var exported int
	exportedAs := map[string]uint64{}
	cut, err := a.Export(ctx, base, func(r analytics.LogRow) error { exported++; exportedAs[r.Action]++; return nil })
	if err != nil || cut || uint64(exported) != wantA.rows {
		t.Errorf("export: %d rows cut %v %v, want %d", exported, cut, err, wantA.rows)
	}
	// The export says of each row the action it was stored with, so the redirect rows of the file are Redirect there too.
	if exportedAs["redirect"] != wantA.redirect || exportedAs["bypass"] != wantA.bypass {
		t.Errorf("export by action %v, want %d redirect and %d bypass", exportedAs, wantA.redirect, wantA.bypass)
	}
	// A poll after nothing sees the rows of the last 15 minutes in order of ingest.
	tail, pos, err := a.Tail(ctx, analytics.LogQuery{}, analytics.StreamPos{}, 200)
	if err != nil || len(tail) != 20 || pos.IngestSeq == 0 {
		t.Fatalf("tail: %d rows pos %+v %v", len(tail), pos, err)
	}
	more, _, err := a.Tail(ctx, analytics.LogQuery{}, pos, 200)
	if err != nil || len(more) != 0 {
		t.Errorf("a second poll: %d rows %v", len(more), err)
	}

	// TailHead, where a new stream starts, is the newest row of the scope's own tenant, and nothing of that tenant is after it.
	for _, c := range []struct {
		who  string
		s    *analytics.Scope
		rows []analytics.FixtureRow
	}{{"A", a, fa.Rows}, {"B", b, fb.Rows}} {
		var want analytics.StreamPos
		for _, r := range c.rows {
			if r.TS.Before(now.Add(-analytics.RealTimeWindow)) {
				continue
			}
			if r.IngestSeq > want.IngestSeq || (r.IngestSeq == want.IngestSeq && r.RowID > want.RowID) {
				want = analytics.StreamPos{IngestSeq: r.IngestSeq, RowID: r.RowID}
			}
		}
		head, err := c.s.TailHead(ctx)
		if err != nil || head != want || want.IngestSeq == 0 {
			t.Errorf("%s TailHead: %+v %v, want %+v", c.who, head, err, want)
		}
		after, _, err := c.s.Tail(ctx, analytics.LogQuery{}, head, 200)
		if err != nil || len(after) != 0 {
			t.Errorf("%s: %d rows after its own head %v", c.who, len(after), err)
		}
	}

	// Two tenants: B asking for A's ids is told they are not found (8.1), which a quiet account's zeros never are.
	zero, err := b.Summary(ctx, rng, analytics.Filters{EndpointID: epA, ProfileID: profA})
	if !errors.Is(err, analytics.ErrNotFound) {
		t.Errorf("B with A's Endpoint: %+v %v, want ErrNotFound", zero.Current, err)
	}
	if _, err := b.Summary(ctx, rng, analytics.Filters{EndpointID: epA, ClientID: cPhone}); err == nil {
		t.Error("B asked about A's client and got an answer")
	}

	// A Clear: the account's floor hides what is before it, in the table the widget reads.
	floor := now.Add(-time.Hour)
	dirA.access.Tenant = analytics.FloorTimes{All: floor}
	hidden := rA.Open(ctx, tenA, dirA.access)
	keep5 := analytics.Floor(analytics.TableCounts5m, floor)
	wantAfter := tallyRows(fa.Rows, func(r analytics.FixtureRow) bool { return !r.TS.UTC().Truncate(5 * time.Minute).Before(keep5) })
	got, err := hidden.Summary(ctx, rng, analytics.Filters{})
	if err != nil {
		t.Fatal(err)
	}
	if got.Current.Queries != wantAfter.rows {
		t.Errorf("after a clear: %d queries, want %d", got.Current.Queries, wantAfter.rows)
	}
	if !strings.Contains(strings.Join(got.Coverage.Reasons, ","), analytics.ReasonCleared) {
		t.Errorf("reasons %v lack cleared", got.Coverage.Reasons)
	}
	keepRaw := analytics.Floor(analytics.TableRaw, floor)
	rows := collect(hidden, base)
	for _, r := range rows {
		if r.TS.Before(keepRaw) {
			t.Fatalf("a row before the floor is shown: %v", r.TS)
		}
	}
	if want := tallyRows(fa.Rows, func(r analytics.FixtureRow) bool { return !r.TS.Before(keepRaw) }).rows; uint64(len(rows)) != want {
		t.Errorf("after a clear the log has %d rows, want %d", len(rows), want)
	}

	// The preview user reads the raw log and the two rollups of its coverage.
	dirP := dirFor(epA, profA)
	pr := newReader(prevConn, dirP, 60*time.Second).Open(ctx, tenA, dirP.access)
	var groups, queries uint64
	var names []string
	if _, err := pr.PreviewNames(ctx, profA, now.Add(-4*time.Hour), now.Add(time.Minute), false, func(n analytics.PreviewName) error {
		groups++
		queries += n.Queries
		names = append(names, n.Name)
		return nil
	}); err != nil {
		t.Fatalf("PreviewNames: %v", err)
	}
	if queries != wantA.rows || groups == 0 {
		t.Errorf("preview: %d groups of %d queries, want %d queries", groups, queries, wantA.rows)
	}
	sort.Strings(names)
	series, err := pr.PreviewSeries(ctx, profA, names[:1], now.Add(-4*time.Hour), now.Add(time.Minute))
	if err != nil || len(series) == 0 {
		t.Errorf("preview series: %v %v", series, err)
	}
	cov, err := pr.PreviewCoverage(ctx, profA, now.Add(-4*time.Hour), now.Add(time.Minute))
	if err != nil || cov.Share != 1 {
		t.Errorf("preview coverage %+v %v", cov, err)
	}
}
