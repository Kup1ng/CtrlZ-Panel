package preview

import (
	"context"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/analytics"
)

// Reader is the part of the analytics reader a preview uses (9.2): the tenant's Access, the stream of names, the series of the kept
// names and the coverage. It is an interface so the work is tested with no ClickHouse; the real one is Adapter over the Reader of
// `ctrlz_preview`, the only way to its rows (6.1).
type Reader interface {
	// Access reads the retention, the floors and the levels of the tenant in a transaction that ends before ClickHouse is asked.
	Access(ctx context.Context, tenant uuid.UUID) (analytics.Access, error)
	// Names streams the top groups of the profile's names, most asked first, to emit. It stops at the bounds of 9.2 and says so with
	// truncated.
	Names(ctx context.Context, tenant uuid.UUID, acc analytics.Access, profile uuid.UUID, from, to time.Time, withSourceCountry bool, emit func(analytics.PreviewName) error) (truncated bool, err error)
	Series(ctx context.Context, tenant uuid.UUID, acc analytics.Access, profile uuid.UUID, names []string, from, to time.Time) ([]analytics.SeriesPoint, error)
	Coverage(ctx context.Context, tenant uuid.UUID, acc analytics.Access, profile uuid.UUID, from, to time.Time) (analytics.Coverage, error)
}

// Adapter makes a Reader of the analytics reader of the preview user.
type Adapter struct{ R *analytics.Reader }

// Access implements Reader.
func (a Adapter) Access(ctx context.Context, tenant uuid.UUID) (analytics.Access, error) {
	return a.R.LoadAccess(ctx, tenant)
}

// Names implements Reader.
func (a Adapter) Names(ctx context.Context, tenant uuid.UUID, acc analytics.Access, profile uuid.UUID, from, to time.Time, withSource bool, emit func(analytics.PreviewName) error) (bool, error) {
	return a.R.Open(ctx, tenant, acc).PreviewNames(ctx, profile, from, to, withSource, emit)
}

// Series implements Reader.
func (a Adapter) Series(ctx context.Context, tenant uuid.UUID, acc analytics.Access, profile uuid.UUID, names []string, from, to time.Time) ([]analytics.SeriesPoint, error) {
	return a.R.Open(ctx, tenant, acc).PreviewSeries(ctx, profile, names, from, to)
}

// Coverage implements Reader.
func (a Adapter) Coverage(ctx context.Context, tenant uuid.UUID, acc analytics.Access, profile uuid.UUID, from, to time.Time) (analytics.Coverage, error) {
	return a.R.Open(ctx, tenant, acc).PreviewCoverage(ctx, profile, from, to)
}
