// Package analytics is the one reader of ClickHouse (docs/specs/p5-analytics.md 6): every SELECT of every tenant's statistics,
// log, preview and Real-Time query is made here, and nowhere else. internal/ingest (INSERT), internal/worker/analytics
// (DELETE) and internal/migrate are the only other packages that import the driver, and a lint holds the four.
//
// The boundary of a tenant is this package, in three layers, and the row policy of the server is the third (R6):
//
//  1. Open takes the tenant of the session or token principal and nothing else; a Scope has no way to name another one.
//  2. builder.go writes `FROM ctrlz.<table> WHERE tenant_id = {tenant:UUID}` in one place, and no other file holds that text.
//  3. Every statement sends the tenant as the setting SQL_tenant_id and as the quota key, so the server's row policy filters
//     the rows again and its quota counts the tenant whatever number of sessions, tokens or streams it holds.
//
// A Scope method is one analytics turn (internal/admission): it takes the tenant's turn, runs at most five statements (an
// export runs more, one for each block of rows), and gives the turn back with the wall time it held, which is the budget of
// the tenant (6.2). Postgres is read before ClickHouse is asked and on connections of its own, so a request never holds a
// connection while it waits for the other database.
package analytics

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"time"

	// Named on purpose: the lints type-check a third-party package as an empty stub whose name is the last path element ("v2"),
	// so only an explicit name lets them see that clickhouse.Open is a package function and not a method of the keyring.
	clickhouse "github.com/ClickHouse/clickhouse-go/v2"
	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"
	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/admission"
	"github.com/Kup1ng/CtrlZ-Panel/internal/appclock"
	"github.com/Kup1ng/CtrlZ-Panel/internal/secret"

	_ "time/tzdata" // the zone of a range resolves the same here as on the api, with no system zoneinfo
)

// The errors a handler maps. The three of the admission point (internal/admission) pass through unchanged: ErrAnalyticsBusy is
// no turn (503 server_busy), ErrAnalyticsBudget a tenant that spent its wall time of the window or a unit of the server's quota
// (429 rate_limited; a stream skips its tick) and ErrStreams no stream place (409 realtime_limit). Each is a fixed value that carries no query text, no name and no address, because a name in a
// query is user data (11.2 A6).
var (
	// ErrUnavailable is ClickHouse unreachable or failing for a reason that is not the query's: 503 analytics_unavailable.
	ErrUnavailable = errors.New("analytics: ClickHouse is unavailable")
	// ErrTooHeavy is a query that met a limit of 6.3 (time, memory, rows): 503 analytics_too_heavy. The page asks for a
	// shorter range.
	ErrTooHeavy = errors.New("analytics: the query is too heavy")
	// ErrRangeOutsideRetention is a log range that starts before the raw retention: 422 range_outside_retention.
	ErrRangeOutsideRetention = errors.New("analytics: the range starts before the retention")
	// ErrBadRequest is a request outside the grammar of 6.4 and 8.2 (a range over 366 days, an unknown value, a client filter
	// with no Endpoint): 400.
	ErrBadRequest = errors.New("analytics: invalid request")
	// ErrBadCursor is a cursor that does not decode: 400.
	ErrBadCursor = errors.New("analytics: invalid cursor")
	// ErrNotFound is an id that is not the tenant's (a client filter): the answer of an unknown id, 404.
	ErrNotFound = errors.New("analytics: not found")
)

// The server's codes that decide which error a failed statement is. A quota refusal (201) and a client that holds too many
// queries (202) are the tenant's own rate; the others are limits of 6.3.
const (
	chTooManySimultaneous = 202
	chQuotaExceeded       = 201
)

// isLimitCode says a server code is a limit of 6.3. 394 QUERY_WAS_CANCELLED is the server cancelling a query whose client left,
// and ctx says so before this is read.
func isLimitCode(code int32) bool {
	switch code {
	case 158, // TOO_MANY_ROWS
		159, // TIMEOUT_EXCEEDED
		160, // TOO_SLOW
		241, // MEMORY_LIMIT_EXCEEDED
		307, // TOO_MANY_BYTES
		396: // TOO_MANY_ROWS_OR_BYTES
		return true
	}
	return false
}

// Conn is what the reader needs of the driver: one method. clickhouse.Conn is one, and a test puts a recording one here.
type Conn interface {
	Query(ctx context.Context, query string, args ...any) (driver.Rows, error)
}

// Unconfigured is the Conn of an api that has no ClickHouse address (a test, or a deployment before P5 is switched on): every statement
// fails with an error that is not the server's, which the reader answers as ErrUnavailable. Postgres reads and every other route work.
type Unconfigured struct{}

// Query implements Conn.
func (Unconfigured) Query(context.Context, string, ...any) (driver.Rows, error) {
	return nil, errors.New("analytics: no ClickHouse is configured")
}

// ConnConfig says how to reach ClickHouse as the reader user (`ctrlz_api`) or the preview user (`ctrlz_preview`).
type ConnConfig struct {
	Addr     string // host:port of the native protocol
	User     string
	Password secret.String
	// TLS is nil inside the Compose network, whose `backend` network has no route out.
	TLS *tls.Config
}

// poolConns is the pool of one reader user. Every turn the admission point grants may hold a connection at once, and a connection
// that is not free within DialTimeout is an error the page would show as maintenance for a request that was admitted, so the
// pool is never smaller than the process turns; a few more cover a statement that outlives its turn by a moment.
const poolConns = admission.AnalyticsProcessTurns + 4

// Connect opens the connection pool of one reader user. Nothing is dialled until the first statement, so a ClickHouse that
// is down at start stops nothing (3.4): the first request is analytics_unavailable.
func Connect(c ConnConfig) (clickhouse.Conn, error) {
	conn, err := clickhouse.Open(&clickhouse.Options{
		Addr: []string{c.Addr},
		Auth: clickhouse.Auth{Database: "default", Username: c.User, Password: c.Password.Reveal()},
		TLS:  c.TLS,
		// No setting of the connection's own: the user's profile holds the limits as constants (6.3), and a setting the
		// connection sent would be refused for a readonly user.
		DialTimeout:     5 * time.Second,
		MaxOpenConns:    poolConns,
		MaxIdleConns:    4,
		ConnMaxLifetime: 30 * time.Minute,
	})
	if err != nil {
		return nil, errors.New("analytics: open ClickHouse: " + classOf(err))
	}
	return conn, nil
}

// Config is what a Reader is made of.
type Config struct {
	Conn Conn
	Dir  Directory
	Adm  *admission.Analytics
	// Catalog names filters and services for the lists; nil leaves the labels empty.
	Catalog Catalog
	// Networks names the AS numbers of the two network lists (p6-catalog 10.2); nil, or a number it does not know, leaves the label empty
	// and the page words the number itself.
	Networks Networks
	// Now is the application clock; nil is the real one.
	Now appclock.Func
	// Deadline is the longest a statement may run: 10 s for the api's reader (6.3), 60 s for the preview's.
	Deadline time.Duration
}

// Catalog names the filters and services of the catalog, for the labels of a list. It is the catalog in memory, never a
// query.
type Catalog interface {
	FilterName(id uint16) (string, bool)
	ServiceName(id uint32) (string, bool)
}

// Networks is the names file of the ASN database in memory (internal/geoip.Service), never a query. A number the file does not name is
// not found, so the label stays empty.
type Networks interface {
	NetworkLookup(asn uint32) (string, bool)
}

// Reader is the reader of one ClickHouse user. A process makes one for `ctrlz_api` and the worker one for `ctrlz_preview`.
type Reader struct {
	conn     Conn
	dir      Directory
	adm      *admission.Analytics
	cat      Catalog
	nets     Networks
	now      appclock.Func
	deadline time.Duration
}

// New makes a Reader.
func New(c Config) (*Reader, error) {
	if c.Conn == nil || c.Dir == nil || c.Adm == nil {
		return nil, errors.New("analytics: a reader needs a connection, a directory and an admission point")
	}
	d := c.Deadline
	if d <= 0 {
		d = 10 * time.Second
	}
	return &Reader{conn: c.Conn, dir: c.Dir, adm: c.Adm, cat: c.Catalog, nets: c.Networks, now: appclock.Or(c.Now), deadline: d}, nil
}

// Now is the reader's clock.
func (r *Reader) Now() time.Time { return r.now() }

// LoadAccess reads what Open needs, in one short transaction that ends before ClickHouse is asked. It is the first step of
// every request, and it takes a Postgres slot of the admission point for as long as it reads. It holds no analytics turn, so
// what keeps it from being a way round the turns is the slot: one of a tenant, a bounded line and a bounded wait there
// (internal/admission), and the reader's deadline here, so that a read that hangs ends and frees the slot. An end of either
// is ErrAnalyticsBusy, the page's "try again", and a client that leaves leaves with its own error.
func (r *Reader) LoadAccess(ctx context.Context, tenant uuid.UUID) (Access, error) {
	if tenant == uuid.Nil {
		return Access{}, ErrBadRequest
	}
	ctx, cancel := context.WithTimeout(ctx, r.deadline)
	defer cancel()
	busy := func(err error) error {
		if errors.Is(err, context.DeadlineExceeded) {
			return admission.ErrAnalyticsBusy
		}
		return err
	}
	release, err := r.adm.Postgres(ctx, tenant.String())
	if err != nil {
		return Access{}, busy(err)
	}
	defer release()
	acc, err := r.dir.Access(ctx, tenant)
	if err != nil {
		return Access{}, busy(err)
	}
	acc.Now = r.now()
	return acc, nil
}

// Scope is the way to one tenant's data. It holds the tenant it was opened with, and every statement it makes carries it.
type Scope struct {
	r      *Reader
	tenant uuid.UUID
	acc    Access
}

// Open is the only way to a query. The handler passes the tenant of the session or token principal and the Access it read
// with LoadAccess.
func (r *Reader) Open(_ context.Context, tenant uuid.UUID, access Access) *Scope {
	return &Scope{r: r, tenant: tenant, acc: access}
}

// Tenant is the tenant of the Scope.
func (s *Scope) Tenant() uuid.UUID { return s.tenant }

// maxStatements is the bound of 6.1 on the statements of one request: the size of the `queries` unit of the quota in 6.2
// assumes it. An export is the one operation that runs more, one for each block of its rows, and says so.
const maxStatements = 5

// call is one request: it holds the turn, counts the statements and carries the tenant's settings.
type call struct {
	s *Scope
	// parent is the context the caller passed, and ctx the one the statements use: the parent with one deadline for the whole
	// call (6.3), so that five statements of 10 s cannot hold a turn for 50 s and make the next free turn later than 10 s,
	// which the fairness of 6.2 rests on. A call that holds no turn (an export, a preview) has the parent in both.
	parent  context.Context
	ctx     context.Context
	release func()
	// metered is true for a call that holds a turn: its ctx already carries the one deadline.
	metered bool
	left    int
	// shares remembers the share of raw rows of a range, so two widgets of one request over the same range ask for it once.
	shares map[shareKey]float64
}

// begin takes the tenant's analytics turn. The caller defers end, which gives the turn back with its wall time on an error,
// a timeout and a cancel too. The call has one deadline, the reader's.
func (s *Scope) begin(ctx context.Context, statements int) (*call, error) {
	if s.tenant == uuid.Nil {
		return nil, ErrBadRequest
	}
	rel, err := s.r.adm.Turn(ctx, s.tenant.String())
	if err != nil {
		return nil, err
	}
	cctx, cancel := context.WithTimeout(ctx, s.r.deadline)
	return &call{s: s, parent: ctx, ctx: cctx, release: func() { cancel(); rel() }, metered: true, left: statements, shares: map[shareKey]float64{}}, nil
}

// beginUnmetered starts a call that holds no analytics turn and charges no wall time: the CSV export, which is a heavy
// operation of the `place` pool (8.2) bounded by its own place and work limit, and the preview of the worker, whose user has
// no quota (9.2). Each ClickHouse statement and each Postgres step (see pg) has the reader's deadline of its own.
func (s *Scope) beginUnmetered(ctx context.Context, statements int) (*call, error) {
	if s.tenant == uuid.Nil {
		return nil, ErrBadRequest
	}
	return &call{s: s, parent: ctx, ctx: ctx, release: func() {}, left: statements, shares: map[shareKey]float64{}}, nil
}

func (c *call) end() { c.release() }

// pg takes the tenant's Postgres slot for a read of this call and returns the context of that read. A call that holds a turn
// waits and reads under its one deadline (6.3), so a turn held here is held for 10 s at most, which the fairness of 6.2 rests
// on. A call with no turn has no such deadline on c.ctx (its ClickHouse statements get theirs one by one, and an export runs
// for many blocks), so each Postgres step gets the reader's deadline of its own, covering the wait and the read: a stalled
// names read then cannot hold a process slot longer than 10 s. The caller defers the release it returns, which also ends the
// step's timer, and passes the returned context to the read.
func (c *call) pg() (context.Context, func(), error) {
	ctx, stop := c.ctx, func() {}
	if !c.metered {
		ctx, stop = context.WithTimeout(c.ctx, c.s.r.deadline)
	}
	rel, err := c.s.r.adm.Postgres(ctx, c.s.tenant.String())
	if err != nil {
		stop()
		return nil, nil, c.ctxError(err)
	}
	return ctx, func() { rel(); stop() }, nil
}

// ctxError says what the end of a Postgres step is, as classify says it for a statement: a deadline, the call's or the
// caller's, is a call that ran out of the time it was given (ErrTooHeavy), and a caller that left is its own error. Anything
// else, the busy error of the admission point and a failure of the database, passes unchanged.
func (c *call) ctxError(err error) error {
	if perr := c.parent.Err(); perr != nil {
		if errors.Is(perr, context.DeadlineExceeded) {
			return ErrTooHeavy
		}
		return perr
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(c.ctx.Err(), context.DeadlineExceeded) {
		return ErrTooHeavy
	}
	return err
}

// stmt is one statement and its named parameters. Its text is made by builder.go only.
type stmt struct {
	sql  string
	args []any
}

// query runs one statement and calls scan for each row. The tenant goes as the setting SQL_tenant_id and as the quota key
// of the statement; the deadline is the reader's and never longer than the request's.
func (c *call) query(q stmt, scan func(driver.Rows) error) error {
	if c.left <= 0 {
		return errors.New("analytics: a request ran more statements than it may")
	}
	c.left--
	dctx, cancel := context.WithTimeout(c.ctx, c.s.r.deadline)
	defer cancel()
	cctx := clickhouse.Context(dctx,
		clickhouse.WithSettings(clickhouse.Settings{"SQL_tenant_id": clickhouse.CustomSetting{Value: c.s.tenant.String()}}),
		clickhouse.WithQuotaKey(c.s.tenant.String()),
	)
	rows, err := c.s.r.conn.Query(cctx, q.sql, q.args...)
	if err != nil {
		return c.classify(dctx, err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		if err := scan(rows); err != nil {
			return err
		}
	}
	if err := rows.Err(); err != nil {
		return c.classify(dctx, err)
	}
	return nil
}

// classify says what a failed statement is without repeating its text.
func (c *call) classify(dctx context.Context, err error) error {
	if perr := c.parent.Err(); perr != nil {
		// A deadline of the caller is a query that ran out of the time it was given, which the page answers by asking for a
		// shorter range; anything else is a client that left.
		if errors.Is(perr, context.DeadlineExceeded) {
			return ErrTooHeavy
		}
		return perr
	}
	var ex *clickhouse.Exception
	if errors.As(err, &ex) {
		switch {
		case ex.Code == chQuotaExceeded || ex.Code == chTooManySimultaneous:
			return admission.ErrAnalyticsBudget
		case isLimitCode(ex.Code):
			return ErrTooHeavy
		}
		return ErrUnavailable
	}
	if errors.Is(dctx.Err(), context.DeadlineExceeded) || errors.Is(err, context.DeadlineExceeded) {
		return ErrTooHeavy
	}
	return ErrUnavailable
}

// classOf is the kind of a driver error without its text, for the errors of Connect.
func classOf(err error) string {
	var ex *clickhouse.Exception
	if errors.As(err, &ex) {
		return fmt.Sprintf("server code %d", ex.Code)
	}
	return "driver error"
}
