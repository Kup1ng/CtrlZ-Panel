package analytics

import (
	"context"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"
	"github.com/google/uuid"
)

// defaultClientHash is identity.ClientHash("default"): the client that takes every query with no label (4.2). It is written
// out so that this package does not import the identity package and, through it, a primitive the import lint guards; a test
// holds the value to identity.ClientHash.
func defaultClientHash() uuid.UUID { return uuid.MustParse("0078ab18-3f35-12de-57f9-760f78ca14db") }

// Counts are the five counters of a period.
type Counts struct {
	Queries, Blocked, Bypassed, Redirected, Refused uint64
}

// Summary is the answer of GET /analytics/summary (8.2). Coverage is that of the counters; the home country share is fed by raw
// rows and carries its own.
type Summary struct {
	Range   Effective
	Current Counts
	// Previous is the equal period before, nil when that period is not all there to compare with (6.5).
	Previous *Counts
	// Encrypted is the share of the queries that came over DoH, DoT, DoQ or DoH3, and the count of each protocol.
	Encrypted    Encrypted
	BenignBlocks BenignBlocks
	HomeCountry  HomeCountry
	Coverage     Coverage
}

// Encrypted is the encrypted DNS share of Security Overview.
type Encrypted struct {
	Share      float64
	ByProtocol map[string]uint64
}

// BenignBlocks is the blocked count outside Security (6.6) and its share of all blocked.
type BenignBlocks struct {
	Count uint64
	Share float64
}

// HomeCountry is the share of the queries whose answer points to one of the tenant's home countries.
type HomeCountry struct {
	Share     float64
	Countries []CountryCount
	Coverage  Coverage
}

// CountryCount is the queries of one country.
type CountryCount struct {
	Code    string
	Queries uint64
}

// resolve checks the filters and turns the client into what the tables hold.
func (s *Scope) resolve(c *call, f Filters) (resolved, error) {
	if err := f.Validate(); err != nil {
		return resolved{}, err
	}
	out := resolved{Filters: f}
	var rules []uuid.UUID
	if id, ok := ruleID(f.Rule); ok {
		rules = append(rules, id)
	}
	if err := s.known(c, []uuid.UUID{f.EndpointID}, []uuid.UUID{f.ProfileID}, rules); err != nil {
		return resolved{}, err
	}
	if f.ClientID == uuid.Nil {
		return out, nil
	}
	ref, ok, err := s.clientRef(c, f.ClientID)
	if err != nil {
		return resolved{}, err
	}
	if !ok || ref.EndpointID != f.EndpointID {
		return resolved{}, ErrNotFound
	}
	out.clientVals = []uuid.UUID{ref.Hash}
	if ref.Label == defaultLabel {
		// The client `default` also owns the rows that carry no label.
		out.clientVals = append(out.clientVals, uuid.Nil)
	}
	return out, nil
}

// known is the 404 of 8.1 for an Endpoint, profile or custom rule id of a filter that is not the tenant's. A filter on an id of another
// tenant would match nothing under the tenant predicate and answer 200 with zeros, which a client cannot tell from a quiet
// account. An Endpoint is the tenant's when it exists or has a floor of its own (a Clear of a deleted Endpoint is kept, so its
// history stays reachable), both read in the Access of the request; a profile is checked in Postgres under row level security
// (up to 20 ids in one statement, under the call's slot), and so is a rule, in the same statement. The nil id is no filter.
func (s *Scope) known(c *call, endpoints, profiles, rules []uuid.UUID) error {
	for _, id := range endpoints {
		if id == uuid.Nil {
			continue
		}
		_, lives := s.acc.Levels[id]
		_, floored := s.acc.Endpoints[id]
		if !lives && !floored {
			return ErrNotFound
		}
	}
	profiles, rules = distinctIDs(profiles), distinctIDs(rules)
	if len(profiles)+len(rules) == 0 {
		return nil
	}
	n, err := s.names(c, NameQuery{Profiles: profiles, Rules: rules})
	if err != nil {
		return err
	}
	for _, id := range profiles {
		if _, ok := n.Profiles[id]; !ok {
			return ErrNotFound
		}
	}
	for _, id := range rules {
		if _, ok := n.Rules[id]; !ok {
			return ErrNotFound
		}
	}
	return nil
}

// clientRef reads one client row under a Postgres slot.
func (s *Scope) clientRef(c *call, id uuid.UUID) (ClientRef, bool, error) {
	pctx, release, err := c.pg()
	if err != nil {
		return ClientRef{}, false, err
	}
	defer release()
	m, err := s.r.dir.ClientsByID(pctx, s.tenant, []uuid.UUID{id})
	if err != nil {
		return ClientRef{}, false, c.ctxError(err)
	}
	ref, ok := m[id]
	return ref, ok, nil
}

// windowOf makes the times a statement over src sends for an effective range. A widget that had to read the raw log has its
// range cut to the raw retention, which is the reason raw_only; the cut is returned in the effective range.
func (s *Scope) windowOf(e Effective, src source) (Effective, time.Time, time.Time, time.Time) {
	if src.rawOnly {
		// The cut is moved up to an edge of the step, not only of 30 minutes: the SQL keys of a 3 hour or a day point begin at
		// the step's own edges, and a series built from a From that is not one of them would look every key up and miss it.
		if start := ceilToStep(ceilTo(s.acc.retentionStart(TableRaw), 30*time.Minute), e); e.From.Before(start) {
			e.From = start
			if !e.To.After(e.From) {
				e.To = nextStep(e.From, e)
			}
		}
	}
	prevFrom, _ := e.previous()
	from, to := bucketBounds(e.From, e.To, e.Step, src.table)
	prevFrom, _ = bucketBounds(prevFrom, prevFrom, e.Step, src.table)
	return e, prevFrom, from, to
}

// ceilToStep moves an instant up to the next edge of the step of e (the instant itself when it is one).
func ceilToStep(t time.Time, e Effective) time.Time {
	if e.Step == StepDay {
		d := startOfDay(t, e.TZ)
		if d.Equal(t.UTC()) {
			return d
		}
		return nextDay(d, e.TZ)
	}
	return ceilTo(t, e.Step.Duration())
}

// nextStep is the edge one step after an edge.
func nextStep(t time.Time, e Effective) time.Time {
	if e.Step == StepDay {
		return nextDay(t, e.TZ)
	}
	return t.Add(e.Step.Duration())
}

// countsTable is the table of the counters for a step.
func countsTable(step Step) Table {
	if step == Step5m {
		return TableCounts5m
	}
	return TableCounts
}

// Summary is the four counters with the equal period before, the encrypted share, Benign Blocks and Home Country Traffic.
// Five statements at most: the counters of both periods in one, Benign Blocks, the home countries, and the two of the share
// of raw rows (6.1).
func (s *Scope) Summary(ctx context.Context, rng Range, f Filters) (Summary, error) {
	c, err := s.begin(ctx, maxStatements)
	if err != nil {
		return Summary{}, err
	}
	defer c.end()
	e, err := plan(rng, s.acc.Now)
	if err != nil {
		return Summary{}, err
	}
	rf, err := s.resolve(c, f)
	if err != nil {
		return Summary{}, err
	}
	b := s.builder()
	out := Summary{Encrypted: Encrypted{ByProtocol: map[string]uint64{}}}

	// The counters.
	ksrc := choose(countsTable(e.Step), "", f)
	base := e
	ke, prevFrom, from, to := s.windowOf(base, ksrc)
	out.Range = ke
	byProto := map[string][2]Counts{}
	var previous Counts
	err = c.query(b.kpis(ksrc, prevFrom, from, to, rf), func(r driver.Rows) error {
		var proto string
		var v [10]uint64
		if err := r.Scan(&proto, &v[0], &v[1], &v[2], &v[3], &v[4], &v[5], &v[6], &v[7], &v[8], &v[9]); err != nil {
			return err
		}
		byProto[proto] = [2]Counts{{v[0], v[1], v[2], v[3], v[4]}, {v[5], v[6], v[7], v[8], v[9]}}
		return nil
	})
	if err != nil {
		return Summary{}, err
	}
	var enc uint64
	for proto, pc := range byProto {
		add := func(dst *Counts, src Counts) {
			dst.Queries += src.Queries
			dst.Blocked += src.Blocked
			dst.Bypassed += src.Bypassed
			dst.Redirected += src.Redirected
			dst.Refused += src.Refused
		}
		add(&out.Current, pc[0])
		add(&previous, pc[1])
		out.Encrypted.ByProtocol[proto] = pc[0].Queries
		if proto == "doh" || proto == "dot" || proto == "doq" || proto == "doh3" {
			enc += pc[0].Queries
		}
	}
	if out.Current.Queries > 0 {
		out.Encrypted.Share = float64(enc) / float64(out.Current.Queries)
	}
	if s.previousWhole(ksrc.table, prevFrom, from, rf.EndpointID) {
		out.Previous = &previous
	}
	if out.Coverage, err = s.coverage(c, ksrc.table, from, to, rf, ksrc.rawOnly); err != nil {
		return Summary{}, err
	}

	// Benign Blocks.
	bsrc := choose(TableCategory, "", f)
	_, _, bfrom, bto := s.windowOf(base, bsrc)
	var blocked, benign uint64
	if err := c.query(b.benign(bsrc, bfrom, bto, rf), func(r driver.Rows) error { return r.Scan(&blocked, &benign) }); err != nil {
		return Summary{}, err
	}
	out.BenignBlocks.Count = benign
	if blocked > 0 {
		out.BenignBlocks.Share = float64(benign) / float64(blocked)
	}

	// Home Country Traffic: the queries whose answer points to a home country, over the queries whose answer has a country.
	hsrc := choose(TableGeo, "dst", f)
	_, _, hfrom, hto := s.windowOf(base, hsrc)
	if ksrc.rawOnly && !hsrc.rawOnly {
		// A destination filter sends the counters to the raw log, cut to its retention, while the geography rollup answers it
		// over the whole range. The share of raw rows is the same ingest fact for both, so the home widget takes the share the
		// counters asked for rather than asking a second window: that would be seven statements, and the bound is five (6.1).
		_, _, kkey := shareWindow(from, to)
		_, _, hkey := shareWindow(hfrom, hto)
		if v, ok := c.shares[kkey]; ok {
			c.shares[hkey] = v
		}
	}
	if len(s.acc.HomeCountries) > 0 {
		home := map[string]bool{}
		for _, cc := range s.acc.HomeCountries {
			home[strings.ToUpper(cc)] = true
		}
		var total, in uint64
		counts := map[string]uint64{}
		err := c.query(b.home(hsrc, hfrom, hto, rf), func(r driver.Rows) error {
			var cc string
			var n uint64
			if err := r.Scan(&cc, &n); err != nil {
				return err
			}
			total += n
			if home[cc] {
				in += n
				counts[cc] += n
			}
			return nil
		})
		if err != nil {
			return Summary{}, err
		}
		if total > 0 {
			out.HomeCountry.Share = float64(in) / float64(total)
		}
		for cc, n := range counts {
			out.HomeCountry.Countries = append(out.HomeCountry.Countries, CountryCount{Code: cc, Queries: n})
		}
		sort.Slice(out.HomeCountry.Countries, func(i, j int) bool { return out.HomeCountry.Countries[i].Code < out.HomeCountry.Countries[j].Code })
	}
	if out.HomeCountry.Coverage, err = s.coverage(c, hsrc.table, hfrom, hto, rf, hsrc.rawOnly); err != nil {
		return Summary{}, err
	}
	return out, nil
}

// Point is one step of a series.
type Point struct {
	T                       time.Time
	Block, Bypass, Redirect uint64
}

// Series is the answer of GET /analytics/series.
type Series struct {
	Range    Effective
	Points   []Point
	Coverage Coverage
}

// Series is the chart: blocked, bypassed and redirected for each step of the range, zero where a step has no row.
func (s *Scope) Series(ctx context.Context, rng Range, f Filters) (Series, error) {
	c, err := s.begin(ctx, maxStatements)
	if err != nil {
		return Series{}, err
	}
	defer c.end()
	e, err := plan(rng, s.acc.Now)
	if err != nil {
		return Series{}, err
	}
	rf, err := s.resolve(c, f)
	if err != nil {
		return Series{}, err
	}
	src := choose(countsTable(e.Step), "", f)
	e, _, from, to := s.windowOf(e, src)
	got := map[uint32][3]uint64{}
	err = c.query(s.builder().series(src, e, from, to, rf), func(r driver.Rows) error {
		var t uint32
		var v [3]uint64
		if err := r.Scan(&t, &v[0], &v[1], &v[2]); err != nil {
			return err
		}
		got[t] = v
		return nil
	})
	if err != nil {
		return Series{}, err
	}
	out := Series{Range: e}
	for _, t := range e.points() {
		v := got[uint32(t.Unix())]
		out.Points = append(out.Points, Point{T: t, Block: v[0], Bypass: v[1], Redirect: v[2]})
	}
	if out.Coverage, err = s.coverage(c, src.table, from, to, rf, src.rawOnly); err != nil {
		return Series{}, err
	}
	return out, nil
}

// TopRequest is a request for a list (8.2).
type TopRequest struct {
	By      By
	Sort    SortOrder
	Limit   int // 1 to 100
	Range   Range
	Filters Filters
}

// TopItem is a row of a list. A row with no Key is an "other" row: Other domains, Other clients.
type TopItem struct {
	Key     string
	Label   string
	Deleted bool
	Other   bool
	// Endpoint is the Endpoint of a client.
	Endpoint uuid.UUID
	Queries  uint64
	Previous *uint64 // with the sort `trending` only
	Share    float64
	Group    Group // for a category
}

// Top is the answer of GET /analytics/top: the items, and what the items leave out.
type Top struct {
	Range    Effective
	Items    []TopItem
	Rest     uint64
	Total    uint64
	Coverage Coverage
	// Comparable is false only for the sort trending when the period before is not all there (6.5): the list is then empty, since it
	// is ordered by the change against that period.
	Comparable bool
}

// topClientPairs is how many (Endpoint, hash) pairs a clients list reads before it resolves their labels (6.1).
const topClientPairs = 1000

// Top is one list. The names come from Postgres under row level security, or from the catalog in memory; an id that has no
// name is shown as deleted.
func (s *Scope) Top(ctx context.Context, req TopRequest) (Top, error) {
	shape, ok := shapeOf(req.By)
	if !ok || req.Limit < 1 || req.Limit > 100 {
		return Top{}, ErrBadRequest
	}
	switch req.Sort {
	case SortDesc, SortAsc:
	case SortTrending:
		if req.By != ByEndpoint && req.By != ByClient {
			return Top{}, ErrBadRequest
		}
	default:
		return Top{}, ErrBadRequest
	}
	c, err := s.begin(ctx, maxStatements)
	if err != nil {
		return Top{}, err
	}
	defer c.end()
	e, err := plan(req.Range, s.acc.Now)
	if err != nil {
		return Top{}, err
	}
	rf, err := s.resolve(c, req.Filters)
	if err != nil {
		return Top{}, err
	}
	var src source
	switch {
	case req.By == ByDomain && !e.From.Before(s.acc.retentionStart(TableRaw)) && req.Filters.supports(TableRaw, ""):
		// Top domains read the raw log while the range is inside its retention (3.6), and then answer exact names.
		src = source{table: TableRaw}
	case shape.primary == TableCounts:
		src = choose(countsTable(e.Step), "", req.Filters)
	default:
		src = choose(shape.primary, shape.dir, req.Filters)
	}
	e, prevFrom, from, to := s.windowOf(e, src)
	b := s.builder()
	limit := req.Limit
	if req.By == ByClient {
		limit = topClientPairs
	}
	type row struct {
		k1, k2    string
		cur, prev uint64
	}
	var rows []row
	comparable := req.Sort != SortTrending || s.previousWhole(src.table, prevFrom, from, rf.EndpointID)
	if comparable {
		err = c.query(b.top(req.By, shape, src, prevFrom, from, to, rf, req.Sort, limit, defaultClientHash()), func(r driver.Rows) error {
			var x row
			dst := []any{&x.k1}
			if shape.k2 != nil {
				dst = append(dst, &x.k2)
			}
			dst = append(dst, &x.cur)
			if req.Sort == SortTrending {
				dst = append(dst, &x.prev)
			}
			if err := r.Scan(dst...); err != nil {
				return err
			}
			rows = append(rows, x)
			return nil
		})
		if err != nil {
			return Top{}, err
		}
	}
	var total uint64
	if err := c.query(b.topTotal(shape, src, from, to, rf), func(r driver.Rows) error { return r.Scan(&total) }); err != nil {
		return Top{}, err
	}
	out := Top{Range: e, Total: total, Comparable: comparable}
	if out.Coverage, err = s.coverage(c, src.table, from, to, rf, src.rawOnly); err != nil {
		return Top{}, err
	}

	// Names.
	var nq NameQuery
	for _, x := range rows {
		switch req.By {
		case ByEndpoint:
			if id, err := uuid.Parse(x.k1); err == nil {
				nq.Endpoints = append(nq.Endpoints, id)
			}
		case ByClient:
			ep, err1 := uuid.Parse(x.k1)
			h, err2 := uuid.Parse(x.k2)
			if err1 == nil && err2 == nil {
				nq.Clients = append(nq.Clients, ClientKey{EndpointID: ep, Hash: h})
			}
		case ByRule:
			if id, ok := ruleID(strings.TrimPrefix(x.k1, "rule:")); ok {
				nq.Rules = append(nq.Rules, id)
			}
		}
	}
	names, err := s.names(c, nq)
	if err != nil {
		return Top{}, err
	}

	var other TopItem
	for _, x := range rows {
		it := TopItem{Key: x.k1, Queries: x.cur}
		if req.Sort == SortTrending {
			p := x.prev
			it.Previous = &p
		}
		switch req.By {
		case ByEndpoint:
			id, _ := uuid.Parse(x.k1)
			it.Endpoint = id
			it.Label, it.Deleted = lookup(names.Endpoints, id)
		case ByClient:
			ep, _ := uuid.Parse(x.k1)
			h, _ := uuid.Parse(x.k2)
			ref, ok := names.Clients[ClientKey{EndpointID: ep, Hash: h}]
			if !ok {
				// A hash that matches no client is one item, "Other clients" (6.1).
				other.Other, other.Queries = true, other.Queries+x.cur
				continue
			}
			it.Key, it.Endpoint, it.Label = ref.ID.String(), ep, ref.Label
			if ref.Alias != "" {
				it.Label = ref.Alias
			}
		case ByCategory:
			if n, err := strconv.ParseUint(x.k1, 10, 16); err == nil {
				it.Group = CategoryGroup(uint16(n))
			}
		case ByFilter:
			if n, err := strconv.ParseUint(strings.TrimPrefix(x.k1, "filter:"), 10, 16); err == nil && s.r.cat != nil {
				it.Label = labelOf(s.r.cat.FilterName(uint16(n)))
				it.Deleted = it.Label == ""
			}
		case ByService:
			if n, err := strconv.ParseUint(strings.TrimPrefix(x.k1, "service:"), 10, 32); err == nil && s.r.cat != nil {
				it.Label = labelOf(s.r.cat.ServiceName(uint32(n)))
				it.Deleted = it.Label == ""
			}
		case ByRule:
			if id, ok := ruleID(strings.TrimPrefix(x.k1, "rule:")); ok {
				it.Label, it.Deleted = lookup(names.Rules, id)
			}
		case BySourceNetwork, ByDestNetwork:
			// The key stays the number (it is what Refine sends back); the name is only the label. A number the names file lacks has no
			// label and is not `deleted`: the network exists, we just do not know its organisation (p6-catalog 10.2).
			if n, err := strconv.ParseUint(x.k1, 10, 32); err == nil && s.r.nets != nil {
				it.Label, _ = s.r.nets.NetworkLookup(uint32(n))
			}
		case ByDomain:
			if x.k1 == "" {
				it.Other, it.Key = true, ""
			}
		}
		out.Items = append(out.Items, it)
	}
	if len(out.Items) > req.Limit {
		out.Items = out.Items[:req.Limit]
	}
	if other.Other {
		out.Items = append(out.Items, other)
	}
	var listed uint64
	for i := range out.Items {
		listed += out.Items[i].Queries
		if total > 0 {
			out.Items[i].Share = float64(out.Items[i].Queries) / float64(total)
		}
	}
	if total > listed {
		out.Rest = total - listed
	}
	return out, nil
}

func labelOf(name string, ok bool) string {
	if !ok {
		return ""
	}
	return name
}

func lookup(m map[uuid.UUID]string, id uuid.UUID) (label string, deleted bool) {
	l, ok := m[id]
	return l, !ok
}

// names resolves the ids of an answer in one transaction of its own, under a Postgres slot, with at most 1,000 of each kind.
func (s *Scope) names(c *call, q NameQuery) (Names, error) {
	q.Endpoints = distinctIDs(q.Endpoints)
	q.Profiles = distinctIDs(q.Profiles)
	q.Rules = distinctIDs(q.Rules)
	q.Clients = distinctKeys(q.Clients)
	if len(q.Endpoints)+len(q.Profiles)+len(q.Rules)+len(q.Clients) == 0 {
		return Names{Clients: map[ClientKey]ClientRef{}}, nil
	}
	pctx, release, err := c.pg()
	if err != nil {
		return Names{}, err
	}
	defer release()
	n, err := s.r.dir.Names(pctx, s.tenant, q)
	if err != nil {
		return Names{}, c.ctxError(err)
	}
	return n, nil
}

func distinctIDs(in []uuid.UUID) []uuid.UUID {
	seen := map[uuid.UUID]bool{}
	var out []uuid.UUID
	for _, id := range in {
		if id != uuid.Nil && !seen[id] && len(out) < maxNames {
			seen[id] = true
			out = append(out, id)
		}
	}
	return out
}

func distinctKeys(in []ClientKey) []ClientKey {
	seen := map[ClientKey]bool{}
	var out []ClientKey
	for _, k := range in {
		if !seen[k] && len(out) < maxNames {
			seen[k] = true
			out = append(out, k)
		}
	}
	return out
}
