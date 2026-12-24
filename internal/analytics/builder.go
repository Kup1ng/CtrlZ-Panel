package analytics

import (
	"strconv"
	"strings"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2"
	"github.com/google/uuid"
)

// builder.go makes all the SQL of the reader, and nothing else makes any. It is the only file that holds the text of a
// ctrlz table after FROM (a lint says so), and its one `from` is the place where the tenant, the retention, the floors of a
// Clear and the floors of an Endpoint are written. Values are server-side parameters ({name:Type}); a sort key, a table and a
// column are Go constants, and an enum value is written only after it was found in a fixed set. The outer FROM of every
// statement is a ctrlz table, which the quota of 6.2 needs: the server exempts a query that reads only system.one, and
// decides it for the whole query.

// qb is one statement under construction.
type qb struct {
	acc  Access
	args []any
	n    int
	sb   strings.Builder
}

func newQB(tenant uuid.UUID, acc Access) *qb {
	q := &qb{acc: acc}
	q.args = append(q.args, clickhouse.Named("tenant", tenant.String()))
	return q
}

// p adds a parameter and returns its placeholder.
func (q *qb) p(typ string, v any) string {
	q.n++
	name := "p" + strconv.Itoa(q.n)
	q.args = append(q.args, clickhouse.Named(name, v))
	return "{" + name + ":" + typ + "}"
}

func (q *qb) w(s string) { q.sb.WriteString(s) }

func (q *qb) stmt() stmt { return stmt{sql: q.sb.String(), args: q.args} }

func u32(t time.Time) uint32 { return uint32(t.Unix()) }

func strs(ids []uuid.UUID) []string {
	out := make([]string, len(ids))
	for i, id := range ids {
		out[i] = id.String()
	}
	return out
}

// tsOf is a time expression of a table's own column type for an instant given as a UInt32 expression. agg_domain's bucket is
// a Date of the Asia/Tehran day (3.5), and the floor of it is the next Tehran day.
func tsOf(t Table, e string) string {
	if t == TableDomain {
		return "toDate(toDateTime(" + e + ", 'UTC'), 'Asia/Tehran')"
	}
	return "toDateTime(" + e + ", 'UTC')"
}

// from writes `FROM ctrlz.<table> WHERE tenant_id = {tenant:UUID} AND <floor> AND <endpoint floors>` (6.1). The floor is the
// later of the retention and the account's floors, rounded to the table's bucket; an Endpoint whose own floor is later goes in
// two array parameters and hides its rows before it, whether the Endpoint still exists or not.
func (q *qb) from(t Table) {
	base, ids, times := q.acc.floors(t)
	col := tsCol(t)
	q.w("FROM ctrlz." + string(t) + " WHERE tenant_id = {tenant:UUID} AND " + col + " >= " + tsOf(t, q.p("UInt32", u32(base))))
	if len(ids) > 0 {
		ts := make([]uint32, len(times))
		for i, x := range times {
			ts[i] = u32(x)
		}
		idsP := q.p("Array(UUID)", strs(ids))
		tsP := q.p("Array(UInt32)", ts)
		idx := "indexOf(" + idsP + ", endpoint_id)"
		q.w(" AND (" + idx + " = 0 OR " + col + " >= " + tsOf(t, "arrayElement("+tsP+", "+idx+")") + ")")
	}
}

// rng limits the rows to [lo, hi). agg_domain has days, so it takes the Tehran days that hold the range.
func (q *qb) rng(t Table, lo, hi time.Time) {
	col := tsCol(t)
	if t == TableDomain {
		q.w(" AND " + col + " >= " + tsOf(t, q.p("UInt32", u32(lo))) + " AND " + col + " <= " + tsOf(t, q.p("UInt32", u32(hi.Add(-time.Second)))))
		return
	}
	q.w(" AND " + col + " >= " + tsOf(t, q.p("UInt32", u32(lo))) + " AND " + col + " < " + tsOf(t, q.p("UInt32", u32(hi))))
}

// source is the table a widget reads and why. rawOnly says the widget's rollup could not answer the filters, so the raw log was
// read with the range cut to the raw retention (6.4).
type source struct {
	table   Table
	dir     string // "src" or "dst" for agg_geo
	rawOnly bool
}

// choose is the one place of the rule of 6.4: the widget's rollup when every filter is in its key, else the raw log.
func choose(primary Table, dir string, f Filters) source {
	if f.supports(primary, dir) {
		return source{table: primary, dir: dir}
	}
	return source{table: TableRaw, dir: dir, rawOnly: true}
}

// qty and qtyIf are the measures of a table: its rows when it is the raw log, the sum of `queries` when it is a rollup.
func qty(t Table) string {
	if t == TableRaw {
		return "count()"
	}
	return "sum(queries)"
}

func qtyIf(t Table, cond string) string {
	if t == TableRaw {
		return "countIf(" + cond + ")"
	}
	return "sumIf(queries, " + cond + ")"
}

// enumLit writes a value of a fixed set as an SQL literal. ok is the set's test, so a value that is not in it is a bug in the
// caller and the empty literal never matches.
func enumLit(ok func(string) bool, v string) string {
	if !ok(v) {
		return "''"
	}
	return "'" + v + "'"
}

// where writes the filters of the widget after the range. The table is known to hold every one of them (supports).
func (q *qb) where(src source, f resolved) {
	t := src.table
	if t == TableGeo {
		q.w(" AND dir = " + map[string]string{"src": "'src'", "dst": "'dst'"}[src.dir])
	}
	if f.ProfileID != uuid.Nil {
		p := q.p("UUID", f.ProfileID.String())
		q.w(" AND (profile_id = " + p + " OR profile2_id = " + p + ")")
	}
	if f.EndpointID != uuid.Nil {
		q.w(" AND endpoint_id = " + q.p("UUID", f.EndpointID.String()))
	}
	if len(f.clientVals) > 0 {
		q.w(" AND client_id IN " + q.p("Array(UUID)", strs(f.clientVals)))
	}
	if f.Protocol != "" {
		q.w(" AND protocol = " + enumLit(isProtocol, f.Protocol))
	}
	if f.Action != "" {
		q.w(" AND action = " + enumLit(isAction, f.Action))
	}
	if f.Category != nil {
		q.w(" AND traffic_cat = " + q.p("UInt16", *f.Category))
	}
	ref := func(kind, text string) {
		q.w(" AND ref_kind = '" + kind + "' AND decision_ref = " + q.p("String", text))
	}
	if f.Filter != nil {
		ref("filter", "filter:"+strconv.FormatUint(uint64(*f.Filter), 10))
	}
	if f.Service != nil {
		ref("service", "service:"+strconv.FormatUint(uint64(*f.Service), 10))
	}
	if f.Rule != "" {
		ref("rule", "rule:"+f.Rule)
	}
	if f.Domain != "" {
		col := "name"
		if t == TableRaw {
			col = "qname_norm"
		}
		q.w(" AND " + col + " = " + q.p("String", f.Domain))
	}
	geo := func(rawCC, rawASN string, cc string, asn uint32) {
		if cc != "" {
			col := "country"
			if t == TableRaw {
				col = rawCC
			}
			q.w(" AND " + col + " = " + q.p("String", cc))
		}
		if asn != 0 {
			col := "asn"
			if t == TableRaw {
				col = rawASN
			}
			q.w(" AND " + col + " = " + q.p("UInt32", asn))
		}
	}
	geo("source_country", "source_asn", f.SourceCountry, f.SourceASN)
	geo("answer_country", "asn", f.DestinationCountry, f.DestinationASN)
}

// scoped starts a statement over a source and a range: the select list, the FROM of 6.1, the range and the filters.
func (b builder) scoped(sel string, src source, lo, hi time.Time, f resolved, extra string) *qb {
	q := newQB(b.tenant, b.acc)
	q.w("SELECT " + sel + " ")
	q.from(src.table)
	q.rng(src.table, lo, hi)
	q.where(src, f)
	q.w(extra)
	return q
}

// builder makes the statements of one Scope.
type builder struct {
	tenant uuid.UUID
	acc    Access
}

func (s *Scope) builder() builder { return builder{tenant: s.tenant, acc: s.acc} }

// kpis is the statement of the four counters, the refused line and the protocol split, for the range and the equal range
// before it. The two periods share one statement, which is why a Summary fits five.
func (b builder) kpis(src source, prevFrom, from, to time.Time, f resolved) stmt {
	t := src.table
	col := tsCol(t)
	// The same instant as a parameter of this statement; the first use of a parameter makes it, so it is added after `scoped`
	// has taken its own, in the order the text is written.
	q := newQB(b.tenant, b.acc)
	cur := col + " >= " + tsOf(t, q.p("UInt32", u32(from)))
	prev := col + " < " + tsOf(t, q.p("UInt32", u32(from)))
	m := func(c string, extra string) string { return qtyIf(t, c+extra) }
	refused := func(c string) string {
		if t == TableRaw {
			return "toUInt64(0)"
		}
		return qtyIf(t, c+" AND refusal != 'none'")
	}
	sel := "toString(protocol) AS proto, " +
		m(cur, " AND action != 'none'") + ", " + m(cur, " AND action = 'block'") + ", " + m(cur, " AND action = 'bypass'") + ", " + m(cur, " AND action = 'redirect'") + ", " + refused(cur) + ", " +
		m(prev, " AND action != 'none'") + ", " + m(prev, " AND action = 'block'") + ", " + m(prev, " AND action = 'bypass'") + ", " + m(prev, " AND action = 'redirect'") + ", " + refused(prev)
	q.w("SELECT " + sel + " ")
	q.from(t)
	q.rng(t, prevFrom, to)
	q.where(src, f)
	q.w(" GROUP BY proto")
	return q.stmt()
}

// securityCats are the traffic categories of the group Security (6.6): Malware, Phishing and New Domains. A test holds them
// against the seed of the catalog.
const securityCats = "14, 15, 16"

// benign is Benign Blocks: the blocked count and the part of it outside Security (6.6).
func (b builder) benign(src source, from, to time.Time, f resolved) stmt {
	t := src.table
	sel := qtyIf(t, "action = 'block'") + " AS blocked, " + qtyIf(t, "action = 'block' AND traffic_cat NOT IN ("+securityCats+")") + " AS benign"
	return b.scoped(sel, src, from, to, f, "").stmt()
}

// home is the count of queries to each country of the answers, the direction `dst` of the geography table.
func (b builder) home(src source, from, to time.Time, f resolved) stmt {
	t := src.table
	country := "country"
	extra := " AND country != ''"
	if t == TableRaw {
		country = "answer_country"
		extra = " AND answer_country != ''"
	}
	return b.scoped(country+" AS country, "+qty(t)+" AS n", src, from, to, f, extra+" GROUP BY country").stmt()
}

// shareFilters keeps the filters that the raw rollup and the counter table both hold, so the share of 6.5 compares like with
// like: a domain or a country cannot be asked of the counters.
func shareFilters(f resolved) resolved {
	return resolved{Filters: Filters{ProfileID: f.ProfileID, EndpointID: f.EndpointID, ClientID: f.ClientID, Protocol: f.Protocol, Action: f.Action}, clientVals: f.clientVals}
}

// rawCount is the number of raw rows in the scope, from the reason rollup (every raw row is in it once).
func (b builder) rawCount(from, to time.Time, f resolved) stmt {
	return b.scoped("sum(queries) AS n", source{table: TableReason}, from, to, shareFilters(f), "").stmt()
}

// countedQueries is the number of queries the counters saw in the scope, refusals not counted (6.5).
func (b builder) countedQueries(from, to time.Time, f resolved) stmt {
	return b.scoped("sumIf(queries, action != 'none') AS n", source{table: TableCounts}, from, to, shareFilters(f), "").stmt()
}

// stepKey is the SQL of the point of a row: the start of its step, as a UInt32 instant. A day is the day of the zone that
// holds the end of the row's 30 minute bucket, minus a second, so that a zone with a 15 minute offset takes the bucket that
// holds its midnight (TZSnapped in 6.4).
func (q *qb) stepKey(t Table, step Step, tz string) string {
	col := tsCol(t)
	bucket := col
	if t == TableRaw || t == TableCounts5m {
		if step == Step5m {
			return "toUInt32(toStartOfInterval(" + col + ", INTERVAL 5 MINUTE))"
		}
		bucket = "toStartOfInterval(" + col + ", INTERVAL 30 MINUTE)"
	}
	switch step {
	case Step5m, Step30m:
		return "toUInt32(" + bucket + ")"
	case Step3h:
		return "toUInt32(toStartOfInterval(" + bucket + ", INTERVAL 3 HOUR, 'UTC'))"
	default:
		return "toUInt32(toStartOfDay(addSeconds(" + bucket + ", 1799), " + tz + "))"
	}
}

// series is the points of the chart: blocked, bypassed and redirected for each step.
func (b builder) series(src source, e Effective, lo, hi time.Time, f resolved) stmt {
	t := src.table
	q := newQB(b.tenant, b.acc)
	tz := ""
	if e.Step == StepDay {
		tz = q.p("String", e.TZ.String())
	}
	q.w("SELECT " + q.stepKey(t, e.Step, tz) + " AS t, " + qtyIf(t, "action = 'block'") + ", " + qtyIf(t, "action = 'bypass'") + ", " + qtyIf(t, "action = 'redirect'") + " ")
	q.from(t)
	q.rng(t, lo, hi)
	q.where(src, f)
	q.w(" GROUP BY t ORDER BY t")
	return q.stmt()
}

// By is the dimension of a Top list (8.2).
type By string

const (
	ByEndpoint           By = "endpoint"
	ByClient             By = "client"
	ByCategory           By = "category"
	ByFilter             By = "filter"
	ByService            By = "service"
	ByRule               By = "rule"
	ByDomain             By = "domain"
	BySourceCountry      By = "source_country"
	ByDestinationCountry By = "destination_country"
	BySourceNetwork      By = "source_network"
	ByDestNetwork        By = "destination_network"
)

// topShape is where a dimension lives: the rollup that holds it and the key expressions, for the rollup and for the raw log.
type topShape struct {
	primary Table
	dir     string
	// k1 and k2 are SQL expressions of strings. k2 is empty for a single key.
	k1, k2 func(t Table) string
	// extra is the condition that selects the dimension's rows.
	extra func(t Table) string
}

func str(col string) func(Table) string { return func(Table) string { return col } }

const zeroUUID = "toUUID('00000000-0000-0000-0000-000000000000')"

func shapeOf(by By) (topShape, bool) {
	notRefused := func(Table) string { return " AND action != 'none'" }
	switch by {
	case ByEndpoint:
		return topShape{primary: TableCounts, k1: str("toString(endpoint_id)"), extra: notRefused}, true
	case ByClient:
		// A row with no client is the client `default` (4.2); the hash of its label is a parameter, so the key is one.
		return topShape{primary: TableCounts, k1: str("toString(endpoint_id)"), k2: str("toString(if(client_id = " + zeroUUID + ", {defhash:UUID}, client_id))"), extra: notRefused}, true
	case ByCategory:
		return topShape{primary: TableCategory, k1: str("toString(traffic_cat)"), extra: notRefused}, true
	case ByFilter, ByService, ByRule:
		kind := map[By]string{ByFilter: "filter", ByService: "service", ByRule: "rule"}[by]
		cond := " AND ref_kind = '" + kind + "'"
		if by == ByRule {
			// Past an account's split budget the hub has the rollups keep a rule's decision without the rule (5.6): there is no rule to
			// list it under.
			cond += " AND decision_ref != ''"
		}
		return topShape{primary: TableReason, k1: str("decision_ref"), extra: func(Table) string { return cond }}, true
	case ByDomain:
		return topShape{primary: TableDomain,
			k1:    func(t Table) string { return map[bool]string{true: "qname_norm", false: "name"}[t == TableRaw] },
			extra: func(Table) string { return "" }}, true
	case BySourceCountry, ByDestinationCountry:
		dir, raw := "src", "source_country"
		if by == ByDestinationCountry {
			dir, raw = "dst", "answer_country"
		}
		return topShape{primary: TableGeo, dir: dir,
			k1: func(t Table) string { return map[bool]string{true: raw, false: "country"}[t == TableRaw] },
			extra: func(t Table) string {
				return " AND " + map[bool]string{true: raw, false: "country"}[t == TableRaw] + " != ''"
			}}, true
	case BySourceNetwork, ByDestNetwork:
		dir, raw := "src", "source_asn"
		if by == ByDestNetwork {
			dir, raw = "dst", "asn"
		}
		return topShape{primary: TableGeo, dir: dir,
			k1: func(t Table) string {
				return "toString(" + map[bool]string{true: raw, false: "asn"}[t == TableRaw] + ")"
			},
			extra: func(t Table) string {
				return " AND " + map[bool]string{true: raw, false: "asn"}[t == TableRaw] + " != 0"
			}}, true
	}
	return topShape{}, false
}

// SortOrder is the order of a Top list.
type SortOrder string

const (
	SortDesc     SortOrder = "desc"
	SortAsc      SortOrder = "asc"
	SortTrending SortOrder = "trending"
)

// trendingMin is the number of queries one of the two periods must have for an item to be a candidate of the trending list.
const trendingMin = 20

// top is the list: the groups of one dimension with their counts, ordered, at most limit of them. With trending the
// statement reads the equal period before the range too and orders by growth.
func (b builder) top(by By, shape topShape, src source, prevFrom, from, to time.Time, f resolved, order SortOrder, limit int, defaultHash uuid.UUID) stmt {
	t := src.table
	col := tsCol(t)
	q := newQB(b.tenant, b.acc)
	lo := from
	trending := order == SortTrending
	if trending {
		lo = prevFrom
	}
	k := shape.k1(t) + " AS k1"
	group := "k1"
	if shape.k2 != nil {
		k += ", " + shape.k2(t) + " AS k2"
		group += ", k2"
	}
	cur, prev := qty(t)+" AS cur", ""
	if trending {
		curCond := col + " >= " + tsOf(t, q.p("UInt32", u32(from)))
		prevCond := col + " < " + tsOf(t, q.p("UInt32", u32(from)))
		cur, prev = qtyIf(t, curCond)+" AS cur", ", "+qtyIf(t, prevCond)+" AS prev"
	}
	q.w("SELECT " + k + ", " + cur + prev + " ")
	q.from(t)
	q.rng(t, lo, to)
	q.where(src, f)
	q.w(shape.extra(t))
	q.w(" GROUP BY " + group)
	ord := "cur DESC"
	switch order {
	case SortAsc:
		ord = "cur ASC"
	case SortTrending:
		q.w(" HAVING cur >= " + strconv.Itoa(trendingMin) + " OR prev >= " + strconv.Itoa(trendingMin))
		ord = "toInt64(cur) - toInt64(prev) DESC"
	}
	q.w(" ORDER BY " + ord + ", " + group + " LIMIT " + q.p("UInt32", uint32(limit)))
	if shape.k2 != nil {
		// The parameter is declared by name in the text above, so it is given here by name too.
		q.args = append(q.args, clickhouse.Named("defhash", defaultHash.String()))
	}
	return q.stmt()
}

// topTotal is the total of the dimension over the range, which `rest` and `share` are made from.
func (b builder) topTotal(shape topShape, src source, from, to time.Time, f resolved) stmt {
	return b.scoped(qty(src.table)+" AS total", src, from, to, f, shape.extra(src.table)).stmt()
}
