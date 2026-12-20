package analytics

import (
	"context"
	"fmt"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	chdriver "github.com/ClickHouse/clickhouse-go/v2/lib/driver"
	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/admission"
)

// A recording ClickHouse connection: it keeps every statement and its parameters and answers from a script, so the tests of
// the builder and of the assembly of an answer need no server. What the server does with the text is the container tests'.

type recorded struct {
	sql  string
	args []chdriver.NamedValue
}

func (r recorded) param(name string) (any, bool) {
	for _, a := range r.args {
		if a.Name == name {
			return a.Value, true
		}
	}
	return nil, false
}

type fakeConn struct {
	mu   sync.Mutex
	seen []recorded
	// answer returns the rows of a statement; nil is no row.
	answer func(r recorded) [][]any
	err    error
}

func (f *fakeConn) Query(_ context.Context, query string, args ...any) (chdriver.Rows, error) {
	rec := recorded{sql: query}
	for _, a := range args {
		nv, ok := a.(chdriver.NamedValue)
		if !ok {
			return nil, fmt.Errorf("a statement argument is not a named parameter: %T", a)
		}
		rec.args = append(rec.args, nv)
	}
	f.mu.Lock()
	f.seen = append(f.seen, rec)
	f.mu.Unlock()
	if f.err != nil {
		return nil, f.err
	}
	var rows [][]any
	if f.answer != nil {
		rows = f.answer(rec)
	}
	return &fakeRows{rows: rows}, nil
}

func (f *fakeConn) reset() {
	f.mu.Lock()
	f.seen = nil
	f.mu.Unlock()
}

type fakeRows struct {
	rows [][]any
	i    int
}

func (r *fakeRows) Next() bool                         { r.i++; return r.i <= len(r.rows) }
func (r *fakeRows) ScanStruct(any) error               { return nil }
func (r *fakeRows) ColumnTypes() []chdriver.ColumnType { return nil }
func (r *fakeRows) Totals(...any) error                { return nil }
func (r *fakeRows) Columns() []string                  { return nil }
func (r *fakeRows) Close() error                       { return nil }
func (r *fakeRows) Err() error                         { return nil }
func (r *fakeRows) HasData() bool                      { return len(r.rows) > 0 }

func (r *fakeRows) Scan(dest ...any) error {
	row := r.rows[r.i-1]
	if len(row) != len(dest) {
		return fmt.Errorf("scripted row has %d values, the scan wants %d", len(row), len(dest))
	}
	for i, d := range dest {
		switch p := d.(type) {
		case *string:
			*p = row[i].(string)
		case *uint64:
			*p = toU64(row[i])
		case *uint32:
			*p = uint32(toU64(row[i]))
		case *uint16:
			*p = uint16(toU64(row[i]))
		case *uuid.UUID:
			*p = row[i].(uuid.UUID)
		case *[]string:
			*p = row[i].([]string)
		case *net.IP:
			*p = row[i].(net.IP)
		default:
			return fmt.Errorf("fakeRows cannot scan into %T", d)
		}
	}
	return nil
}

func toU64(v any) uint64 {
	switch x := v.(type) {
	case int:
		return uint64(x)
	case uint64:
		return x
	case uint32:
		return uint64(x)
	case uint16:
		return uint64(x)
	}
	panic(fmt.Sprintf("not a number: %T", v))
}

// fakeDir is the directory of a test.
type fakeDir struct {
	access    Access
	clients   map[uuid.UUID]ClientRef
	endpoints map[uuid.UUID]string
	profiles  map[uuid.UUID]string
	rules     map[uuid.UUID]string
	byKey     map[ClientKey]ClientRef
	tenants   []uuid.UUID // the tenant of each call, in order
	nameCalls []int       // the profile ids of each Names call, in order
}

func (d *fakeDir) Access(_ context.Context, t uuid.UUID) (Access, error) {
	d.tenants = append(d.tenants, t)
	return d.access, nil
}

func (d *fakeDir) ClientsByID(_ context.Context, t uuid.UUID, ids []uuid.UUID) (map[uuid.UUID]ClientRef, error) {
	d.tenants = append(d.tenants, t)
	out := map[uuid.UUID]ClientRef{}
	for _, id := range ids {
		if c, ok := d.clients[id]; ok {
			out[id] = c
		}
	}
	return out, nil
}

func (d *fakeDir) Names(_ context.Context, t uuid.UUID, q NameQuery) (Names, error) {
	d.tenants = append(d.tenants, t)
	d.nameCalls = append(d.nameCalls, len(q.Profiles))
	n := Names{Endpoints: map[uuid.UUID]string{}, Profiles: map[uuid.UUID]string{}, Rules: map[uuid.UUID]string{}, Clients: map[ClientKey]ClientRef{}}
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
	for _, id := range q.Rules {
		if v, ok := d.rules[id]; ok {
			n.Rules[id] = v
		}
	}
	for _, k := range q.Clients {
		if v, ok := d.byKey[k]; ok {
			n.Clients[k] = v
		}
	}
	return n, nil
}

var testNow = time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)

func testAccess() Access {
	return Access{RawDays: 7, AggMonths: 12, HomeCountries: []string{"IR"}, Now: testNow, IngestState: "ok",
		// The two Endpoints of the tests exist, so a filter on them is not the unknown id of 8.1 (known).
		Levels: map[uuid.UUID]string{epA: "full", epB: "full"}, Endpoints: map[uuid.UUID]FloorTimes{}}
}

// newTestReader makes a Reader over the fakes.
func newTestReader(t *testing.T, conn *fakeConn, dir *fakeDir, adm *admission.Analytics) *Reader {
	t.Helper()
	if adm == nil {
		adm = admission.NewAnalytics(admission.AnalyticsConfig{})
	}
	r, err := New(Config{Conn: conn, Dir: dir, Adm: adm, Now: func() time.Time { return testNow }})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func hasTable(sql string) bool {
	for _, tb := range []Table{TableRaw, TableCounts5m, TableCounts, TableCategory, TableReason, TableGeo, TableDomain} {
		if strings.Contains(sql, "FROM ctrlz."+string(tb)+" WHERE tenant_id = {tenant:UUID}") {
			return true
		}
	}
	return false
}
