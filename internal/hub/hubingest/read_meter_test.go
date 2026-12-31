package hubingest

import (
	"context"
	"errors"
	"regexp"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2"
	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"
	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/analytics"
)

// The meter of the reader's statements: what the server read for each of them (its own progress counts, the number that says
// whether a plan reads far more than its answer needs), by the request it belongs to and the table it reads.

type readKey struct{ request, table string }

// requestOf marks a context with the request a statement belongs to and, for the pages of the run, the quota key it counts on.
type requestOf struct{ request, quota string }

type requestKey struct{}

func asRequest(ctx context.Context, request, quota string) context.Context {
	return context.WithValue(ctx, requestKey{}, requestOf{request, quota})
}

var fromTable = regexp.MustCompile(`FROM ctrlz\.([a-z0-9_]+)`)

type readMeter struct {
	conn analytics.Conn
	mu   sync.Mutex
	// read is the rows the server read for every statement of a key, one entry a statement.
	read map[readKey][]uint64
}

func newReadMeter(conn analytics.Conn) *readMeter {
	return &readMeter{conn: conn, read: map[readKey][]uint64{}}
}

// Query implements analytics.Conn. A page of the run stands for an account of its own, so it counts on a quota of its own (the
// server's quota is per account, and the 50 pages of the measure read one account's data).
func (m *readMeter) Query(ctx context.Context, query string, args ...any) (driver.Rows, error) {
	of, _ := ctx.Value(requestKey{}).(requestOf)
	table := ""
	if f := fromTable.FindStringSubmatch(query); f != nil {
		table = f[1]
	}
	var read atomic.Uint64
	opts := []clickhouse.QueryOption{clickhouse.WithProgress(func(p *clickhouse.Progress) { read.Add(p.Rows) })}
	if of.quota != "" {
		opts = append(opts, clickhouse.WithQuotaKey(of.quota))
	}
	rows, err := m.conn.Query(clickhouse.Context(ctx, opts...), query, args...)
	if err != nil {
		return nil, err
	}
	return &meteredRows{Rows: rows, done: sync.OnceFunc(func() {
		m.mu.Lock()
		defer m.mu.Unlock()
		k := readKey{of.request, table}
		m.read[k] = append(m.read[k], read.Load())
	})}, nil
}

type meteredRows struct {
	driver.Rows
	done func()
}

// Close records the statement: the driver has seen the server's last progress by then.
func (r *meteredRows) Close() error {
	err := r.Rows.Close()
	r.done()
	return err
}

// rowsRead is the rows read by the statements of a request on a table: the largest of one statement, and how many statements.
func (m *readMeter) rowsRead(request, table string) (most uint64, statements int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, n := range m.read[readKey{request, table}] {
		most = max(most, n)
	}
	return most, len(m.read[readKey{request, table}])
}

func (m *readMeter) reset() {
	m.mu.Lock()
	defer m.mu.Unlock()
	clear(m.read)
}

// tables lists the tables a request read, for the LOAD line: table=rows of its largest statement.
func (m *readMeter) tables(request string) string {
	m.mu.Lock()
	var names []string
	for k := range m.read {
		if k.request == request {
			names = append(names, k.table)
		}
	}
	m.mu.Unlock()
	slices.Sort(names)
	out := ""
	for _, t := range names {
		most, _ := m.rowsRead(request, t)
		out += " read_" + t + "=" + strconv.FormatUint(most, 10)
	}
	return out
}

// readDirectory is the reader's Postgres for the loaded accounts: what Postgres holds of them, which the measure is not about (the
// Postgres reads of the reader are the store's tests). Each account sees its own Endpoints and nothing of another.
type readDirectory struct{ tenants []readTenant }

func (d readDirectory) of(tenant uuid.UUID) (readTenant, bool) {
	for _, t := range d.tenants {
		if t.id == tenant {
			return t, true
		}
	}
	return readTenant{}, false
}

func (d readDirectory) Access(_ context.Context, tenant uuid.UUID) (analytics.Access, error) {
	t, ok := d.of(tenant)
	if !ok {
		return analytics.Access{}, errors.New("no such account")
	}
	levels := map[uuid.UUID]string{}
	for _, e := range t.eps {
		levels[e] = "full"
	}
	return analytics.Access{RawDays: 30, AggMonths: 12, HomeCountries: []string{"IR"}, Endpoints: map[uuid.UUID]analytics.FloorTimes{},
		Levels: levels, IngestState: "ok", MaxRealtime: 100}, nil
}

func (d readDirectory) ClientsByID(context.Context, uuid.UUID, []uuid.UUID) (map[uuid.UUID]analytics.ClientRef, error) {
	return map[uuid.UUID]analytics.ClientRef{}, nil
}

func (d readDirectory) Names(_ context.Context, tenant uuid.UUID, q analytics.NameQuery) (analytics.Names, error) {
	t, ok := d.of(tenant)
	if !ok {
		return analytics.Names{}, errors.New("no such account")
	}
	out := analytics.Names{Endpoints: map[uuid.UUID]string{}, Clients: map[analytics.ClientKey]analytics.ClientRef{}}
	for _, e := range q.Endpoints {
		if t.hasEndpoint(e) {
			out.Endpoints[e] = "endpoint"
		}
	}
	return out, nil
}

// latencies collects durations of one measure.
type latencies struct {
	mu sync.Mutex
	d  []time.Duration
}

func (l *latencies) add(d time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.d = append(l.d, d)
}

// percentile is the nearest-rank percentile in milliseconds; 100 is the largest.
func (l *latencies) percentile(p int) float64 {
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.d) == 0 {
		return 0
	}
	s := slices.Clone(l.d)
	slices.Sort(s)
	i := (p*len(s) + 99) / 100
	i = max(1, min(i, len(s)))
	return float64(s[i-1].Microseconds()) / 1000
}

func (l *latencies) line() string {
	return "p50_ms=" + ms(l.percentile(50)) + " p95_ms=" + ms(l.percentile(95)) + " max_ms=" + ms(l.percentile(100))
}

func ms(v float64) string { return strconv.FormatFloat(v, 'f', 1, 64) }
