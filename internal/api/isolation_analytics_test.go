package api

import (
	"fmt"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/analytics"
	"github.com/Kup1ng/CtrlZ-Panel/internal/authtest/isolation"
)

// The isolation fixtures of the statistics routes (P5 8.2, rule isolation-success-coverage): status, summary, series, top, the log, its
// CSV and the Real-Time stream. They run on the scripted reader of flow_analytics_test.go (installIsolationAnalytics), which resolves an
// id the way the real reader does: an id of another tenant is not found. What the real reader does with ClickHouse is the test of
// internal/analytics; what is held here is that every route takes its tenant from the session and every id of a request is judged.
//
// The ids a request can name are the four row references of the document: client_id, endpoint_id, profile_id and, for the statistics
// routes, rule. The locations the harness derives from the document (Op.Locations) decide which Cross calls a fixture needs, so each
// fixture builds its calls from them and a parameter added later is a Cross call of its own, or the test says which one is missing.

// installIsolationAnalytics puts the scripted reader behind the routes of an isolation frig, with the short clocks of a stream.
func (e *isoEnv) installIsolationAnalytics() {
	f := e.f
	e.an = newFakeAnalytics()
	f.deps.Analytics = e.an
	f.setLimiter(f.deps.Limiter)
	f.srv.streamT = streamTimings{poll: 20 * time.Millisecond, tick: 400 * time.Millisecond, judge: 100 * time.Millisecond, life: 600 * time.Millisecond, write: 5 * time.Second}
}

type analyticsState struct {
	client, rule uuid.UUID
}

func (e *isoEnv) analyticsFixtures() map[string]isolation.Fixture {
	f := e.f
	an := e.an
	takes := opsThatTakeAnID(f.t)
	var st [2]analyticsState
	seed := func(w isolation.Who) (tenant, profile, endpoint uuid.UUID) {
		if w == isolation.A {
			return f.env.A.Tenant, f.env.A.Profile, f.env.A.Endpoint
		}
		return f.env.B.Tenant, f.env.B.Profile, f.env.B.Endpoint
	}
	qname := func(w isolation.Who) string { return "iso-" + strings.ToLower(w.String()) + ".example.com" }
	hex := func(id uuid.UUID) string { return strings.ReplaceAll(id.String(), "-", "") }
	b := func() *tn { return e.n[isolation.B] }
	sess := func() *client { return b().sess }

	// base opens a session, and gives the tenant a client, a rule, an Endpoint and a profile that the reader knows as its own, a row of
	// its log and a floor of its Endpoint, all with names only this tenant holds.
	base := func(w isolation.Who) {
		tenant, profile, endpoint := seed(w)
		n := e.n[w]
		n.sess = e.session(n, false)
		st[w] = analyticsState{client: uuid.New(), rule: uuid.New()}
		an.mu.Lock()
		for _, id := range []uuid.UUID{profile, endpoint, st[w].client, st[w].rule} {
			an.clients[id] = tenant
		}
		an.rows[tenant] = []analytics.LogRow{logRow(tenant, qname(w), 10, 1)}
		an.access[tenant] = analytics.Access{RawDays: 7, AggMonths: 12, MaxRealtime: 2, IngestState: "ok", Levels: map[uuid.UUID]string{endpoint: "full"},
			Endpoints: map[uuid.UUID]analytics.FloorTimes{endpoint: {All: time.Unix(1700000000, 0)}}}
		an.mu.Unlock()
		n.note(qname(w))
		n.note(st[w].client.String())
		n.note(hex(st[w].rule))
	}
	// own is the request of B with every id B's own; over names the id parameters that are another tenant's (A's) in this call.
	idOf := func(w isolation.Who, param string) string {
		_, profile, endpoint := seed(w)
		switch param {
		case "client_id":
			return st[w].client.String()
		case "endpoint_id":
			return endpoint.String()
		case "profile_id":
			return profile.String()
		case "rule":
			return hex(st[w].rule)
		}
		f.t.Fatalf("a parameter %q of the statistics routes is not one the isolation fixtures know: give it an id of each tenant", param)
		return ""
	}
	// request builds the path of an operation with the ids of B, except for the parameters in over, which carry A's.
	request := func(path, op string, over map[string]bool) string {
		v := url.Values{}
		v.Set("from", "1700000000")
		v.Set("to", "1700003600")
		if op == "getAnalyticsTop" {
			v.Set("by", "domain")
		}
		params := map[string]bool{"client_id": true, "endpoint_id": true, "profile_id": true}
		if strings.HasPrefix(op, "get") && op != "getAnalyticsStatus" {
			params["rule"] = true
		}
		for p := range params {
			w := isolation.B
			if over[p] {
				w = isolation.A
			}
			v.Set(p, idOf(w, p))
		}
		return path + "?" + v.Encode()
	}
	// crossCalls turns the locations of the operation into the harness's Cross call (the first) and one CrossAt call for each other.
	crossCalls := func(op, path string, call func(string) isolation.Result) (func() isolation.Result, map[string]func() isolation.Result) {
		locs := append([]string(nil), takes[op]...)
		sort.Strings(locs)
		if len(locs) == 0 {
			f.t.Fatalf("%s takes no id in the document any more: the fixture's calls on A's ids have no place", op)
		}
		one := func(loc string) func() isolation.Result {
			param := strings.TrimSuffix(strings.TrimPrefix(loc, "query:"), "[]")
			return func() isolation.Result { return call(request(path, op, map[string]bool{param: true})) }
		}
		at := map[string]func() isolation.Result{}
		for _, loc := range locs[1:] {
			at[loc] = one(loc)
		}
		return one(locs[0]), at
	}
	fixture := func(op, path string, sees func() []string, call func(string) isolation.Result, ownCall func(string) isolation.Result) isolation.Fixture {
		cross, at := crossCalls(op, path, call)
		return isolation.Fixture{Effect: isolation.Shows, Status: 200, Arrange: base, Sees: sees, CrossStatus: 404, Cross: cross, CrossAt: at,
			Call: func() isolation.Result { return ownCall(request(path, op, nil)) }}
	}
	get := func(p string) isolation.Result { return result(sess().get(p)) }
	countB := func() uint64 { return countOf(f.env.B.Tenant) }

	// The stream starts after the rows the tenant already has, so the call lets one arrive once the stream holds its place.
	stream := func(p string) isolation.Result {
		done := make(chan struct{})
		go func() {
			defer close(done)
			deadline := time.Now().Add(5 * time.Second)
			for time.Now().Before(deadline) {
				if an.Streams(f.env.B.Tenant.String()) == 1 {
					// The handler takes the place before it reads the head of the log, so a row that arrives at once could be part of the head.
					time.Sleep(100 * time.Millisecond)
					an.mu.Lock()
					an.rows[f.env.B.Tenant] = append(an.rows[f.env.B.Tenant], logRow(f.env.B.Tenant, "iso-stream-b.example.com", 99, 5))
					an.mu.Unlock()
					return
				}
				time.Sleep(5 * time.Millisecond)
			}
		}()
		r := get(p)
		<-done
		return r
	}
	// The refused calls of the stream are not held open: they end before the first byte.
	refused := get

	out := map[string]isolation.Fixture{
		"getAnalyticsStatus": {Effect: isolation.Shows, Status: 200, Arrange: base,
			Sees: func() []string { return []string{f.env.B.Endpoint.String()} },
			Call: func() isolation.Result { return get("/analytics/status") }},
		"getAnalyticsSummary": fixture("getAnalyticsSummary", "/analytics/summary",
			func() []string { return []string{fmt.Sprintf(`"queries":%d`, countB())} }, get, get),
		"getAnalyticsSeries": fixture("getAnalyticsSeries", "/analytics/series",
			func() []string { return []string{fmt.Sprintf(`"block":%d`, countB())} }, get, get),
		"getAnalyticsTop": fixture("getAnalyticsTop", "/analytics/top",
			func() []string { return []string{"name-of-" + f.env.B.Tenant.String()} }, get, get),
		"listAnalyticsLogs": fixture("listAnalyticsLogs", "/analytics/logs",
			func() []string { return []string{qname(isolation.B)} }, get, get),
		"exportAnalyticsLogs": fixture("exportAnalyticsLogs", "/analytics/logs/export",
			func() []string { return []string{qname(isolation.B)} }, get, get),
		"streamAnalyticsLogs": fixture("streamAnalyticsLogs", "/analytics/logs/stream",
			func() []string { return []string{"iso-stream-b.example.com"} }, refused, stream),
	}
	return out
}
