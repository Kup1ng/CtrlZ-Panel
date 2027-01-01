package analytics

import (
	"time"
)

// Range is the range of a statistics request (6.4): Unix instants, widened to the edges of the step the answer uses, in the
// zone TZ (a name of GET /catalog/timezones, which the handler resolves; nil is Asia/Tehran).
type Range struct {
	From, To time.Time
	TZ       *time.Location
}

// Step is the width of a point of a series.
type Step int

const (
	Step5m Step = iota + 1
	Step30m
	Step3h
	StepDay
)

// Duration is the width of a step. A day is 24 hours only in a zone with no daylight saving; the day step is walked by the
// calendar, and this value only names its size to a caller.
func (s Step) Duration() time.Duration {
	switch s {
	case Step5m:
		return 5 * time.Minute
	case Step30m:
		return 30 * time.Minute
	case Step3h:
		return 3 * time.Hour
	default:
		return 24 * time.Hour
	}
}

func (s Step) String() string {
	switch s {
	case Step5m:
		return "5m"
	case Step30m:
		return "30m"
	case Step3h:
		return "3h"
	default:
		return "1d"
	}
}

// Effective is the range the answer is about: the request's range widened to the edges of its step, and cut to the retention
// when the widget had to read the raw log (6.4). TZSnapped says that a day of the zone begins 15 minutes early, because the
// zone's offset is not a multiple of 30 minutes and the rollups have buckets of 30.
type Effective struct {
	From, To  time.Time
	Step      Step
	TZ        *time.Location
	TZSnapped bool
}

const maxRange = 366 * 24 * time.Hour

// plan makes the effective range of a request. The step follows the length (6.4):
//
//	up to 6 h, with the previous equal period also younger than 3 days   5 min   (counts_5m keeps 3 days)
//	up to 3 days                                                          30 min
//	up to 31 days                                                         3 h
//	longer                                                                1 day of tz
//
// The previous period is part of the rule on purpose: a Summary reads the range and the equal range before it from one table,
// so that its totals equal the sum of the series, and the five minute table cannot answer a period that left it.
func plan(r Range, now time.Time) (Effective, error) {
	if r.From.IsZero() || r.To.IsZero() || !r.To.After(r.From) || r.To.Sub(r.From) > maxRange {
		return Effective{}, ErrBadRequest
	}
	loc := r.TZ
	if loc == nil {
		loc = tehran()
	}
	span := r.To.Sub(r.From)
	e := Effective{TZ: loc}
	switch {
	case span <= 6*time.Hour && !r.From.Add(-span).Before(now.AddDate(0, 0, -3)):
		e.Step = Step5m
	case span <= 72*time.Hour:
		e.Step = Step30m
	case span <= 31*24*time.Hour:
		e.Step = Step3h
	default:
		e.Step = StepDay
	}
	switch e.Step {
	case StepDay:
		e.From = startOfDay(r.From, loc)
		e.To = startOfDay(r.To, loc)
		if e.To.Before(r.To) {
			e.To = nextDay(e.To, loc)
		}
		// A zone whose offset is not a multiple of 30 minutes has midnights that no 30 minute bucket starts at.
		_, off := e.From.In(loc).Zone()
		e.TZSnapped = off%1800 != 0
	default:
		d := e.Step.Duration()
		e.From = r.From.UTC().Truncate(d)
		e.To = ceilTo(r.To, d)
	}
	return e, nil
}

func startOfDay(t time.Time, loc *time.Location) time.Time {
	l := t.In(loc)
	return time.Date(l.Year(), l.Month(), l.Day(), 0, 0, 0, 0, loc).UTC()
}

func nextDay(t time.Time, loc *time.Location) time.Time {
	l := t.In(loc)
	return time.Date(l.Year(), l.Month(), l.Day()+1, 0, 0, 0, 0, loc).UTC()
}

// previous is the period of equal length that ends where the effective range begins.
func (e Effective) previous() (from, to time.Time) {
	if e.Step == StepDay {
		// Equal in days of the zone, so a range of 40 days is compared with the 40 days before it.
		days := 0
		for d := e.From; d.Before(e.To); d = nextDay(d, e.TZ) {
			days++
		}
		from = e.From.In(e.TZ).AddDate(0, 0, -days).UTC()
		return startOfDay(from, e.TZ), e.From
	}
	return e.From.Add(-(e.To.Sub(e.From))), e.From
}

// bucketBounds are the instants a query over table t sends for the range. The raw log and the five minute table take the
// edges as they are at a five minute step. Every other table has 30 minute buckets: at a five minute step the range is widened
// to the buckets that hold it (the one that holds From is read whole, as is the one that holds To), so that a list over a short
// range is not a bucket short of the counters. At any other step the edges are rounded down to the bucket, so a day of a zone
// that is not a multiple of 30 minutes takes the bucket that holds its midnight (TZSnapped); an upper edge is exclusive and a
// bucket that begins at it belongs to the next day.
func bucketBounds(from, to time.Time, step Step, t Table) (time.Time, time.Time) {
	if step == Step5m {
		if t == TableRaw || t == TableCounts5m {
			return from, to
		}
		return from.UTC().Truncate(30 * time.Minute), ceilTo(to, 30*time.Minute)
	}
	return from.UTC().Truncate(30 * time.Minute), to.UTC().Truncate(30 * time.Minute)
}

// points are the times of the points of a series over the effective range, in order.
func (e Effective) points() []time.Time {
	var out []time.Time
	if e.Step == StepDay {
		for d := e.From; d.Before(e.To); d = nextDay(d, e.TZ) {
			out = append(out, d)
		}
		return out
	}
	d := e.Step.Duration()
	for t := e.From; t.Before(e.To); t = t.Add(d) {
		out = append(out, t)
	}
	return out
}
