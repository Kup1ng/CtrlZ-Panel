package api

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/admission"
	"github.com/Kup1ng/CtrlZ-Panel/internal/analytics"
	"github.com/Kup1ng/CtrlZ-Panel/internal/httpx"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// AnalyticsPort is the reader of ClickHouse as the routes of P5 8.2 use it. The api never holds a query, a connection or a table
// name: every read of statistics and logs goes through a Scope that the reader opened for one tenant (p5-analytics 6.1), and the
// tenant a route passes is always the one of the principal (session or token), never a value of the request. The interface is here
// so that a test of the routes can stand a scripted reader in its place; the production one is NewAnalyticsPort.
type AnalyticsPort interface {
	// LoadAccess is the first step of every request: the tenant's retention, floors and levels, read in one short transaction
	// under a Postgres slot of the admission point.
	LoadAccess(ctx context.Context, tenant uuid.UUID) (analytics.Access, error)
	// Open returns the scope of one tenant. Every Scope method takes its own analytics turn.
	Open(ctx context.Context, tenant uuid.UUID, acc analytics.Access) AnalyticsScope
	// Stream takes one of the tenant's Real-Time places (max of its plan) without waiting: admission.ErrStreams when there is none.
	Stream(tenant string, max int) (release func(), err error)
	// Streams is how many places the tenant holds.
	Streams(tenant string) int
	// Postgres takes a slot for a read of Postgres that a stream makes between two polls (the judgement of its session).
	Postgres(ctx context.Context, tenant string) (release func(), err error)
}

// AnalyticsScope is the part of analytics.Scope the routes call.
type AnalyticsScope interface {
	Summary(ctx context.Context, rng analytics.Range, f analytics.Filters) (analytics.Summary, error)
	Series(ctx context.Context, rng analytics.Range, f analytics.Filters) (analytics.Series, error)
	Top(ctx context.Context, req analytics.TopRequest) (analytics.Top, error)
	Logs(ctx context.Context, q analytics.LogQuery) (analytics.LogPage, error)
	Tail(ctx context.Context, q analytics.LogQuery, pos analytics.StreamPos, limit int) ([]analytics.LogRow, analytics.StreamPos, error)
	TailHead(ctx context.Context) (analytics.StreamPos, error)
	Export(ctx context.Context, q analytics.LogQuery, emit func(analytics.LogRow) error) (truncated bool, err error)
}

// NewAnalyticsPort makes the production port from the reader and the admission point the reader was made with. They must be the
// same pair: the stream places and the Postgres slots are counted by the point, and a second one would count them again.
func NewAnalyticsPort(r *analytics.Reader, adm *admission.Analytics) AnalyticsPort {
	return reader{r: r, adm: adm}
}

type reader struct {
	r   *analytics.Reader
	adm *admission.Analytics
}

func (p reader) LoadAccess(ctx context.Context, tenant uuid.UUID) (analytics.Access, error) {
	return p.r.LoadAccess(ctx, tenant)
}

func (p reader) Open(ctx context.Context, tenant uuid.UUID, acc analytics.Access) AnalyticsScope {
	return p.r.Open(ctx, tenant, acc)
}

func (p reader) Stream(tenant string, max int) (func(), error) { return p.adm.Stream(tenant, max) }
func (p reader) Streams(tenant string) int                     { return p.adm.Streams(tenant) }
func (p reader) Postgres(ctx context.Context, tenant string) (func(), error) {
	return p.adm.Postgres(ctx, tenant)
}

// defaultAnalytics is the port of an api built without one (a test, or a deployment that has not set CTRLZ_CH_ADDR): Postgres
// reads work and every statement is analytics_unavailable.
func defaultAnalytics(st *store.Store, now func() time.Time) (AnalyticsPort, error) {
	adm := admission.NewAnalytics(admission.AnalyticsConfig{})
	r, err := analytics.New(analytics.Config{Conn: analytics.Unconfigured{}, Dir: analytics.StoreDirectory{Store: st}, Adm: adm, Now: now})
	if err != nil {
		return nil, err
	}
	return NewAnalyticsPort(r, adm), nil
}

// analyticsError maps what the reader and its admission point return to the API error of p5-analytics 6.2, 6.3 and 8.2. The values are
// fixed and carry no query text, name or address, so nothing here can put user data in a response or a log. Anything else (a client
// that left, a store error) passes on and httpx.FromError judges it.
func analyticsError(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, analytics.ErrUnavailable):
		return httpx.New(503, httpx.CodeAnalyticsUnavailable).WithRetry(15 * time.Second)
	case errors.Is(err, analytics.ErrTooHeavy):
		return httpx.New(503, httpx.CodeAnalyticsTooHeavy)
	case errors.Is(err, analytics.ErrRangeOutsideRetention):
		return httpx.New(422, httpx.CodeRangeOutsideRetention)
	case errors.Is(err, analytics.ErrBadRequest), errors.Is(err, analytics.ErrBadCursor):
		return httpx.BadRequest()
	case errors.Is(err, analytics.ErrNotFound):
		return httpx.NotFound()
	case errors.Is(err, admission.ErrAnalyticsBusy):
		return httpx.New(503, httpx.CodeServerBusy).WithRetry(5 * time.Second)
	case errors.Is(err, admission.ErrAnalyticsBudget):
		return httpx.RateLimited(10 * time.Second)
	case errors.Is(err, admission.ErrStreams):
		return httpx.New(409, httpx.CodeRealtimeLimit)
	}
	return err
}
