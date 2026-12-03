package analytics

import (
	"context"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"
	"github.com/google/uuid"
)

// The filter mode preview (9.2) reads the raw log as `ctrlz_preview`, with a 60 second deadline and no quota, from the worker.
// Its reader is made with the preview connection; the methods below are the same statements under the same tenant line.

// PreviewName is a group of the preview: a name that the profile's devices asked, with what the policy needs to decide it again.
type PreviewName struct {
	Name          string
	ProfileID     uuid.UUID
	Profile2ID    uuid.UUID
	QType         uint16
	AnswerCountry string
	CNAMEChain    []string // the first 8 names
	SourceCountry string   // only when the profile has a source geo rule
	Queries       uint64
}

// The bounds of 9.2: the groups read, and the bytes they may hold in all.
const (
	PreviewMaxNames = 50000
	PreviewMaxBytes = 32 << 20
)

// PreviewNames streams the top 50,000 groups of the profile's names by count, most asked first, to emit, which judges each
// one as it comes, so the worker holds one block of groups and what it keeps. It stops at 32 MiB of names, or when emit
// returns ErrStop, and says so with truncated.
func (s *Scope) PreviewNames(ctx context.Context, profile uuid.UUID, from, to time.Time, withSourceCountry bool, emit func(PreviewName) error) (truncated bool, err error) {
	if profile == uuid.Nil || !to.After(from) || to.Sub(from) > 7*24*time.Hour {
		return false, ErrBadRequest
	}
	c, err := s.beginUnmetered(ctx, 1)
	if err != nil {
		return false, err
	}
	defer c.end()
	var bytes int
	stopped := false
	err = c.query(s.builder().previewNames(profile, from, to, PreviewMaxNames, withSourceCountry), func(r driver.Rows) error {
		if stopped {
			return nil
		}
		var x PreviewName
		dst := []any{&x.Name, &x.ProfileID, &x.Profile2ID, &x.QType, &x.AnswerCountry, &x.CNAMEChain}
		if withSourceCountry {
			dst = append(dst, &x.SourceCountry)
		}
		dst = append(dst, &x.Queries)
		if err := r.Scan(dst...); err != nil {
			return err
		}
		bytes += 64 + len(x.Name) + len(x.AnswerCountry) + len(x.SourceCountry)
		for _, n := range x.CNAMEChain {
			bytes += 16 + len(n)
		}
		if bytes > PreviewMaxBytes {
			stopped, truncated = true, true
			return nil
		}
		if err := emit(x); err != nil {
			stopped, truncated = true, true
			if err == ErrStop {
				return nil
			}
			return err
		}
		return nil
	})
	return truncated, err
}

// SeriesPoint is one 30 minute step of a preview's series.
type SeriesPoint struct {
	T       time.Time
	Queries uint64
}

// PreviewSeries is the 30 minute series of the names a preview kept (at most 2,000), for the profile.
func (s *Scope) PreviewSeries(ctx context.Context, profile uuid.UUID, names []string, from, to time.Time) ([]SeriesPoint, error) {
	if profile == uuid.Nil || !to.After(from) || len(names) == 0 || len(names) > 2000 {
		return nil, ErrBadRequest
	}
	c, err := s.beginUnmetered(ctx, 1)
	if err != nil {
		return nil, err
	}
	defer c.end()
	var out []SeriesPoint
	err = c.query(s.builder().previewSeries(profile, names, from, to), func(r driver.Rows) error {
		var t uint32
		var n uint64
		if err := r.Scan(&t, &n); err != nil {
			return err
		}
		out = append(out, SeriesPoint{T: time.Unix(int64(t), 0).UTC(), Queries: n})
		return nil
	})
	return out, err
}

// PreviewCoverage is the `covered_share` of a preview (6.5): the raw rows of the profile over the queries the counters saw
// for it, with the reasons that explain the rest.
func (s *Scope) PreviewCoverage(ctx context.Context, profile uuid.UUID, from, to time.Time) (Coverage, error) {
	if profile == uuid.Nil || !to.After(from) {
		return Coverage{}, ErrBadRequest
	}
	c, err := s.beginUnmetered(ctx, maxStatements)
	if err != nil {
		return Coverage{}, err
	}
	defer c.end()
	return s.coverage(c, TableRaw, from, to, resolved{Filters: Filters{ProfileID: profile}}, false)
}
