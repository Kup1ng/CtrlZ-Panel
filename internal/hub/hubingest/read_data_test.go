package hubingest

import (
	"context"
	"encoding/binary"
	"os"
	"testing"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2"
	"github.com/google/uuid"
)

// The data the readers, the streams and the janitor are measured over (P5 11.6, T-375). The hub's own load harness sends rows through
// the intake, which is the honest way to load but too slow for tens of millions of rows of one account over 30 days of history. Here
// the server makes the rows itself (INSERT SELECT from numbers), with the shape the hub would store: the views fill the rollups that
// are fed by raw rows, counts_5m and agg_category are what the node counters of the same rows would be, and the months before the raw
// retention are copies of the last 30 days, so a 12 month page reads rollups of realistic size.

// readShape is the size of one run: small on a CI runner, the sizes of 11.6 on the server run (CTRLZ_READ_FULL=1).
type readShape struct {
	full               bool
	tenants, endpoints int
	// heavyPerDay is the log rows a day of the first tenant, otherPerDay of every other one.
	heavyPerDay, otherPerDay int
	names, days              int
	pages                    int
	streams                  []int
	streamFor, idleFor       time.Duration
	purges                   int
	turns                    int
	// lean loads the data a day at a time and on one thread. The loader writes as the migrator, who has no limit of its own, so on a
	// server with little memory its statements can reach the server's total and one of them is stopped (run 51678379700, code 241).
	lean bool
}

func readShapeFromEnv() readShape {
	s := readShape{tenants: 10, endpoints: 12, heavyPerDay: 40_000, otherPerDay: 2_000, names: 5_000, days: 30, pages: 10,
		streams: []int{20}, streamFor: 10 * time.Second, idleFor: 5 * time.Second, purges: 105}
	if os.Getenv("CTRLZ_READ_FULL") == "1" {
		// The target of 11.6: an account of 1,000,000 rows a day among others, 50 pages at once, 100 and 200 live streams, a night of
		// 1,000 purges (20 tenants of 50 Endpoints).
		s = readShape{full: true, tenants: 20, endpoints: 50, heavyPerDay: 1_000_000, otherPerDay: 10_000, names: 200_000, days: 30,
			pages: 50, streams: []int{100, 200}, streamFor: time.Minute, idleFor: 30 * time.Second, purges: 1000}
	}
	s.heavyPerDay = envInt("CTRLZ_READ_HEAVY_PER_DAY", s.heavyPerDay)
	// The process's analytics turns of the profile under test (admission): the small profile by default, which is the server's.
	s.turns = envInt("CTRLZ_READ_TURNS", 6)
	return s
}

// readTenant is the ids of one account of the loaded data.
type readTenant struct {
	id                  uuid.UUID
	eps, clients, profs []uuid.UUID
	perDay              int
}

func (rt readTenant) hasEndpoint(e uuid.UUID) bool {
	for _, x := range rt.eps {
		if x == e {
			return true
		}
	}
	return false
}

func readUUID(kind byte, tenant, n int) uuid.UUID {
	var u uuid.UUID
	u[0], u[6], u[8] = kind, 0x40, 0x80
	binary.BigEndian.PutUint16(u[10:], uint16(tenant+1))
	binary.BigEndian.PutUint32(u[12:], uint32(n+1))
	return u
}

func readTenants(s readShape) []readTenant {
	out := make([]readTenant, s.tenants)
	for i := range out {
		t := readTenant{id: readUUID(0xa0, i, 0), perDay: s.otherPerDay}
		if i == 0 {
			t.perDay = s.heavyPerDay
		}
		for k := range s.endpoints {
			t.eps = append(t.eps, readUUID(0xe0, i, k))
		}
		for k := range 4 * s.endpoints {
			t.clients = append(t.clients, readUUID(0xc1, i, k))
		}
		for k := range 3 {
			t.profs = append(t.profs, readUUID(0xf0, i, k))
		}
		out[i] = t
	}
	return out
}

// needleName is in exactly needleRows rows of the heavy account, five days back, so a search for it has a small answer: what the
// server reads to find it is the plan's cost (11.6). Two of them hold the characters LIKE reads as its own, stored as the hub writes
// them.
const (
	needleName      = "needle-q7f3.example"
	needleRows      = 5
	needleUnder     = "x_dmarc." + needleName
	needleNotUnder  = "xadmarc." + needleName
	needleBackslash = `a\032b.` + needleName
)

// qRawRows makes rows of dns_raw. Names follow a Zipf-like distribution (the rank is exp of a uniform number), 30 percent are blocked.
// A client is a device of one Endpoint with one profile and one transport, as devices are, so the rollups' keys are as many as such
// traffic makes and not every combination. ts runs from {from} over {span} seconds, row_id and ingest_seq from {base}; the first
// {named} rows keep their name in the domain rollup, the rest are its "other" row (5.4, D31).
const qRawRows = `INSERT INTO ctrlz.dns_raw (tenant_id, ts, row_id, endpoint_id, client_id, profile_id, qname_norm, qtype, rcode, action,
  decision_stage, ref_kind, decision_ref, protocol, source_ip, source_country, source_asn, answer_country, asn, cname_chain,
  traffic_cat, latency_us, ingest_seq, in_domains, ttl_days, ttl_months)
SELECT {tenant:UUID}, toDateTime({from:UInt32}, 'UTC') + intDiv(number * {span:UInt64}, {n:UInt64}), {base:UInt64} + number,
  arrayElement({eps:Array(UUID)}, 1 + c % length({eps:Array(UUID)})),
  arrayElement({clients:Array(UUID)}, 1 + c),
  arrayElement({profs:Array(UUID)}, 1 + (c % length({eps:Array(UUID)})) % length({profs:Array(UUID)})),
  concat('h', lower(hex(k)), '.', arrayElement(['com', 'net', 'org', 'io', 'ir'], 1 + k % 5)),
  arrayElement([1, 1, 1, 28, 28, 65, 5], 1 + cityHash64(number, 4) % 7), 0,
  if(blocked, 'block', 'bypass'),
  if(blocked, kind, 'default'), if(blocked, kind, 'default'),
  multiIf(NOT blocked, 'default', kind = 'filter', concat('filter:', toString(1 + cityHash64(number, 6) % 8)),
    kind = 'service', concat('service:', toString(1 + cityHash64(number, 6) % 20)), 'rule:00112233445566778899aabbccddeeff'),
  arrayElement(['doh', 'doh', 'udp', 'dot', 'tcp'], 1 + c % 5),
  toIPv6(concat('192.0.2.', toString(1 + c % 250))),
  arrayElement(['IR', 'IR', 'IR', 'IR', 'DE', 'US', 'NL'], 1 + c % 7), 64500,
  if(blocked, '', arrayElement(['US', 'DE', 'IR', 'NL'], 1 + k % 4)), if(blocked, 0, 64500 + k % 10),
  if(blocked, emptyArrayString(), [concat('h', lower(hex(k)), '.', arrayElement(['com', 'net', 'org', 'io', 'ir'], 1 + k % 5)), concat('edge-', toString(k % 512), '.example-delivery.net')]),
  if(blocked, 5, k % 4), 200 + cityHash64(number, 10) % 4000, {base:UInt64} + number, if(number < {named:UInt64}, 1, 0), 30, 12
FROM (SELECT number, cityHash64(number, 11) % 100 < 30 AS blocked,
    arrayElement(['filter', 'filter', 'filter', 'service', 'rule'], 1 + cityHash64(number, 5) % 5) AS kind,
    cityHash64(number, 2) % length({clients:Array(UUID)}) AS c,
    toUInt32(floor(exp(log({names:UInt32}) * (cityHash64(number, 12) % 1000000) / 1000000.0))) AS k
  FROM numbers({n:UInt64}))`

// qNeedles puts the planted names into the heavy account.
const qNeedles = `INSERT INTO ctrlz.dns_raw (tenant_id, ts, row_id, endpoint_id, client_id, profile_id, qname_norm, qtype, action,
  decision_stage, ref_kind, decision_ref, protocol, source_country, answer_country, asn, ingest_seq, in_domains, ttl_days, ttl_months)
SELECT {tenant:UUID}, toDateTime({from:UInt32}, 'UTC') + number, {base:UInt64} + number, {ep:UUID}, {client:UUID}, {prof:UUID},
  arrayElement([{q0:String}, {q1:String}, {q2:String}, {q3:String}, {q4:String}], number + 1), 1, 'bypass', 'default', 'default', 'default', 'doh', 'IR', 'US', 64500,
  {base:UInt64} + number, 1, 30, 12
FROM numbers(5)`

// The tables the hub writes from node counters, made from the same rows: counts_5m for the three days it keeps (its view feeds
// agg_counts for them), agg_counts directly for the older days, and agg_category for all of them. Each runs a day at a time: a
// month of the heavy account in one GROUP BY is past the server's memory.
const (
	qCounts5m = `INSERT INTO ctrlz.counts_5m (tenant_id, ts, endpoint_id, client_id, profile_id, profile2_id, protocol, action, refusal, ttl_months, queries)
SELECT tenant_id, toStartOfFiveMinutes(ts), endpoint_id, client_id, profile_id, profile2_id, protocol, action, 'none', ttl_months, count()
FROM ctrlz.dns_raw WHERE ts >= toDateTime({lo:UInt32}, 'UTC') AND ts < toDateTime({hi:UInt32}, 'UTC') GROUP BY ALL`
	qOlderCounts = `INSERT INTO ctrlz.agg_counts (tenant_id, bucket, endpoint_id, client_id, profile_id, profile2_id, protocol, action, refusal, ttl_months, queries)
SELECT tenant_id, toStartOfInterval(ts, toIntervalMinute(30)), endpoint_id, client_id, profile_id, profile2_id, protocol, action, 'none', ttl_months, count()
FROM ctrlz.dns_raw WHERE ts >= toDateTime({lo:UInt32}, 'UTC') AND ts < toDateTime({hi:UInt32}, 'UTC') GROUP BY ALL`
	qCategories = `INSERT INTO ctrlz.agg_category (tenant_id, bucket, endpoint_id, profile_id, profile2_id, action, traffic_cat, ttl_months, queries)
SELECT tenant_id, toStartOfInterval(ts, toIntervalMinute(30)), endpoint_id, profile_id, profile2_id, action, traffic_cat, ttl_months, count()
FROM ctrlz.dns_raw WHERE ts >= toDateTime({lo:UInt32}, 'UTC') AND ts < toDateTime({hi:UInt32}, 'UTC') GROUP BY ALL`
)

// earlierCopies are the rollups' months before the raw retention: each a copy of the last 30 days moved back by a multiple of 30
// days. The counters go back 12 months, the rollups of raw rows 90 days (3.5).
var earlierCopies = []struct {
	table, shift, cols string
	copies             int
}{
	{"agg_counts", "bucket - toIntervalDay({shift:UInt32})", "endpoint_id, client_id, profile_id, profile2_id, protocol, action, refusal, ttl_months, queries", 11},
	{"agg_category", "bucket - toIntervalDay({shift:UInt32})", "endpoint_id, profile_id, profile2_id, action, traffic_cat, ttl_months, queries", 11},
	{"agg_reason", "bucket - toIntervalDay({shift:UInt32})", "ref_kind, endpoint_id, client_id, profile_id, profile2_id, protocol, action, decision_stage, decision_ref, ttl_full_days, queries", 2},
	{"agg_geo", "bucket - toIntervalDay({shift:UInt32})", "dir, endpoint_id, client_id, profile_id, profile2_id, protocol, action, country, asn, ttl_full_days, queries", 2},
	{"agg_domain", "bucket - {shift:UInt32}", "endpoint_id, client_id, profile_id, profile2_id, action, name, ttl_full_days, queries", 2},
}

var readTables = []string{"dns_raw", "counts_5m", "agg_category", "agg_counts", "agg_reason", "agg_geo", "agg_domain"}

// loadReadData fills the lab and merges every table, so that the measures are not of merges still running.
func loadReadData(t *testing.T, lab *chLab, s readShape, tenants []readTenant, now time.Time) {
	t.Helper()
	conn := lab.connAs("migrator")
	exec := func(what, q string, args ...any) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Minute)
		defer cancel()
		if s.lean {
			ctx = clickhouse.Context(ctx, clickhouse.WithSettings(clickhouse.Settings{"max_threads": 1, "max_insert_threads": 1, "max_block_size": 16384}))
		}
		if err := conn.Exec(ctx, q, args...); err != nil {
			t.Fatalf("%s: %v", what, err)
		}
	}
	started := time.Now()
	// The history ends an hour ago, so the last 15 minutes hold only what a stream is given live.
	end := now.Add(-time.Hour)
	span := end.Sub(now.AddDate(0, 0, -s.days).Add(time.Hour))
	start := end.Add(-span)
	base := uint64(1)
	for i, tn := range tenants {
		// The heavy account in slices of a day, so that one statement never holds the whole month in memory.
		slices := 1
		if i == 0 || s.lean {
			slices = s.days
		}
		rows := uint64(tn.perDay) * uint64(s.days) / uint64(slices)
		width := span / time.Duration(slices)
		for d := range slices {
			// The hub keeps the names of the first 300,000 of cost a (node, account, day) (D31), and two nodes serve an account.
			named := rows
			if i == 0 {
				named = min(rows, 600_000)
			}
			exec("rows", qRawRows,
				clickhouse.Named("tenant", tn.id.String()), clickhouse.Named("from", u32Time(start.Add(time.Duration(d)*width))),
				clickhouse.Named("span", uint64(width/time.Second)), clickhouse.Named("n", rows), clickhouse.Named("base", base),
				clickhouse.Named("eps", uuidTexts(tn.eps)), clickhouse.Named("clients", uuidTexts(tn.clients)),
				clickhouse.Named("profs", uuidTexts(tn.profs)), clickhouse.Named("names", uint32(s.names)), clickhouse.Named("named", named))
			base += rows
		}
	}
	heavy := tenants[0]
	exec("needles", qNeedles,
		clickhouse.Named("tenant", heavy.id.String()), clickhouse.Named("from", u32Time(now.AddDate(0, 0, -5))), clickhouse.Named("base", base),
		clickhouse.Named("ep", heavy.eps[0].String()), clickhouse.Named("client", heavy.clients[0].String()), clickhouse.Named("prof", heavy.profs[0].String()),
		// One String parameter a name: the way the reader itself sends a name.
		clickhouse.Named("q0", needleName), clickhouse.Named("q1", needleName), clickhouse.Named("q2", needleUnder),
		clickhouse.Named("q3", needleNotUnder), clickhouse.Named("q4", needleBackslash))

	// counts_5m takes the rows from cut on, which are still within its three days.
	cut := now.AddDate(0, 0, -3).Truncate(30 * time.Minute).Add(30 * time.Minute)
	for lo := start.Truncate(time.Hour); lo.Before(now); lo = lo.Add(24 * time.Hour) {
		hi := lo.Add(24 * time.Hour)
		day := func(a, b time.Time) []any {
			return []any{clickhouse.Named("lo", u32Time(a)), clickhouse.Named("hi", u32Time(b))}
		}
		if hi.After(cut) {
			exec("counts_5m", qCounts5m, day(maxTime(lo, cut), hi)...)
		}
		if lo.Before(cut) {
			exec("older agg_counts", qOlderCounts, day(lo, minTime(hi, cut))...)
		}
		exec("agg_category", qCategories, day(lo, hi)...)
	}
	// The start of the raw retention: a copy moved back 30 days or more ends before it, so no copy is copied again.
	lo := now.AddDate(0, 0, -s.days)
	for _, c := range earlierCopies {
		for k := 1; k <= c.copies; k++ {
			exec("earlier "+c.table, "INSERT INTO ctrlz."+c.table+" (tenant_id, bucket, "+c.cols+") SELECT tenant_id, "+c.shift+", "+c.cols+
				" FROM ctrlz."+c.table+" WHERE bucket >= {lo:DateTime}",
				clickhouse.Named("shift", uint32(30*k)), clickhouse.Named("lo", lo.Format("2006-01-02 15:04:05")))
		}
	}
	for _, table := range readTables {
		exec("optimize "+table, "OPTIMIZE TABLE ctrlz."+table+" FINAL")
	}
	var rows uint64
	if err := conn.QueryRow(context.Background(), "SELECT count() FROM ctrlz.dns_raw").Scan(&rows); err != nil {
		t.Fatal(err)
	}
	t.Logf("LOAD readers-data rows=%d tenants=%d endpoints=%d heavy_rows_per_day=%d days=%d names=%d load_s=%.1f", rows, s.tenants,
		s.tenants*s.endpoints, s.heavyPerDay, s.days, s.names, time.Since(started).Seconds())
}

func u32Time(t time.Time) uint32 { return uint32(t.Unix()) }

func maxTime(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}

func minTime(a, b time.Time) time.Time {
	if b.Before(a) {
		return b
	}
	return a
}

func uuidTexts(ids []uuid.UUID) []string {
	out := make([]string, len(ids))
	for i, id := range ids {
		out[i] = id.String()
	}
	return out
}
