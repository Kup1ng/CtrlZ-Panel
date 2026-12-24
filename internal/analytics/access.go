package analytics

import (
	"sort"
	"time"

	"github.com/google/uuid"
)

// Table is a table of the ctrlz database (3.5). The names are Go constants, never request data.
type Table string

const (
	TableRaw      Table = "dns_raw"
	TableCounts5m Table = "counts_5m"
	TableCounts   Table = "agg_counts"
	TableCategory Table = "agg_category"
	TableReason   Table = "agg_reason"
	TableGeo      Table = "agg_geo"
	TableDomain   Table = "agg_domain"
)

// tsCol is the time column of a table. Only the raw log and the five minute table call it ts; agg_domain's is a Date in the
// Asia/Tehran day (3.5).
func tsCol(t Table) string {
	if t == TableRaw || t == TableCounts5m {
		return "ts"
	}
	return "bucket"
}

// fedByRaw says whether the rows of a table come from the raw log, so that they exist only at the Full level and live as long
// as the raw log's rollups do (3.6).
func fedByRaw(t Table) bool {
	return t == TableRaw || t == TableReason || t == TableGeo || t == TableDomain
}

// Floor is a clear's or a retention decrease's time, rounded up to what the table can hide: the second on the raw log, the
// bucket on a rollup, and the next Tehran day on agg_domain. It is the one rounding, and the nightly removal (7.3) uses it
// too, so what the reader hides and what is removed are the same rows. It never moves a floor back.
func Floor(t Table, floor time.Time) time.Time {
	switch t {
	case TableRaw:
		return ceilTo(floor, time.Second)
	case TableCounts5m:
		return ceilTo(floor, 5*time.Minute)
	case TableDomain:
		loc := tehran()
		l := floor.In(loc)
		day := time.Date(l.Year(), l.Month(), l.Day(), 0, 0, 0, 0, loc)
		if day.Equal(l) {
			return day.UTC()
		}
		return day.AddDate(0, 0, 1).UTC()
	default:
		return ceilTo(floor, 30*time.Minute)
	}
}

func ceilTo(t time.Time, d time.Duration) time.Time {
	u := t.UTC()
	f := u.Truncate(d)
	if f.Equal(u) {
		return f
	}
	return f.Add(d)
}

func tehran() *time.Location {
	loc, err := time.LoadLocation("Asia/Tehran")
	if err != nil {
		// time/tzdata is imported, so this cannot happen; the fixed zone is the one Iran has had since 2022.
		return time.FixedZone("Asia/Tehran", 3*3600+1800)
	}
	return loc
}

// FloorTimes are the two floors of one Endpoint or of the account: what a Clear or a retention decrease of scope raw hides
// (the raw log only) and of scope all (every table). A zero time is no floor.
type FloorTimes struct{ Raw, All time.Time }

func laterOf(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}

// Access is what the reader reads from Postgres first, in one short transaction (6.1): the tenant's retention, its floors,
// its home countries, the levels of its Endpoints and the state the coverage of 6.5 needs.
type Access struct {
	RawDays       int
	AggMonths     int
	HomeCountries []string
	Tenant        FloorTimes
	Endpoints     map[uuid.UUID]FloorTimes
	// Levels is the analytics level ("none", "some", "full") of each Endpoint that exists.
	Levels map[uuid.UUID]string
	// Gaps are the 5-minute buckets whose counters are lost for good, within the last 35 days.
	Gaps []time.Time
	// OwnGaps are those of Gaps that a comparison with an earlier period counts (6.5): marks of nodes of pairs that serve none of
	// the tenant's Endpoints are left out.
	OwnGaps []time.Time
	// IngestState is "ok", "delayed" or "stopped".
	IngestState string
	// IngestSilent is true when the hub has written no state or has stopped writing it (older than 90 s). Only the status route reads it.
	IngestSilent bool
	// NewestTS is the newest time the hub has inserted (zero when none), and MaxRealtime the tenant's Real-Time places. Both are for the
	// status and stream routes and no query reads them.
	NewestTS    time.Time
	MaxRealtime int
	// LogRowsPerDay is the plan's daily ceiling of log rows for each node, for the status route, and LogCuts the days of the last 90
	// on which the hub refused rows of the tenant (5.6): the coverage of a widget fed by raw rows names them.
	LogRowsPerDay int
	LogCuts       []LogCut
	// Now is the time the Access was read; every range and every floor of a request is judged against it.
	Now time.Time
}

// LogCut is one UTC day (its midnight) on which log rows of the tenant were refused: Reason is CutPlan or CutDisk.
type LogCut struct {
	Day    time.Time
	Reason string
}

// The reasons of a cut, as analytics_log_cuts holds them.
const (
	CutPlan = "plan"
	CutDisk = "disk"
)

// cutIn says whether a day of [from, to) was cut by the plan, and whether one was cut by the disk.
func (a Access) cutIn(from, to time.Time) (plan, disk bool) {
	for _, c := range a.LogCuts {
		if c.Day.Add(24*time.Hour).After(from) && c.Day.Before(to) {
			plan = plan || c.Reason == CutPlan
			disk = disk || c.Reason == CutDisk
		}
	}
	return plan, disk
}

// retentionStart is the first time the table still holds for this tenant. The raw log keeps the tenant's raw retention, the
// counter tables the aggregate retention (the five minute table 3 days at most), and the rollups of raw rows 90 days at most
// (3.5: everything fed by raw rows ends at 90 days).
func (a Access) retentionStart(t Table) time.Time {
	days := func(n int) time.Time { return a.Now.AddDate(0, 0, -n) }
	months := a.AggMonths
	if months <= 0 {
		months = 12
	}
	switch t {
	case TableRaw:
		raw := a.RawDays
		if raw <= 0 {
			raw = 7
		}
		return days(raw)
	case TableCounts5m:
		return laterOf(days(3), a.Now.AddDate(0, -months, 0))
	case TableCounts, TableCategory:
		return a.Now.AddDate(0, -months, 0)
	default:
		return laterOf(days(90), days(30*months))
	}
}

// floors is what a query of the table sends: the earliest time of the account and one time for each Endpoint whose own floor
// is later. The raw log honours both scopes, a rollup only scope all, because a raw-only clear leaves the counters (7.1).
func (a Access) floors(t Table) (base time.Time, ids []uuid.UUID, times []time.Time) {
	pick := func(f FloorTimes) time.Time {
		if t == TableRaw {
			return laterOf(f.Raw, f.All)
		}
		return f.All
	}
	base = a.retentionStart(t)
	if f := pick(a.Tenant); !f.IsZero() {
		base = laterOf(base, f)
	}
	base = Floor(t, base)
	for id, f := range a.Endpoints {
		if p := pick(f); !p.IsZero() {
			if r := Floor(t, p); r.After(base) {
				ids = append(ids, id)
				times = append(times, r)
			}
		}
	}
	// A fixed order, so one request always sends one text.
	idx := make([]int, len(ids))
	for i := range idx {
		idx[i] = i
	}
	sort.Slice(idx, func(i, j int) bool { return ids[idx[i]].String() < ids[idx[j]].String() })
	sortedIDs := make([]uuid.UUID, len(ids))
	sortedTimes := make([]time.Time, len(ids))
	for i, k := range idx {
		sortedIDs[i], sortedTimes[i] = ids[k], times[k]
	}
	return base, sortedIDs, sortedTimes
}

// clearedAfter says whether a floor that applies to the table lies after t, for the reason `cleared` of 6.5. endpoint is the
// Endpoint the request is limited to, or Nil.
func (a Access) clearedAfter(t Table, from time.Time, endpoint uuid.UUID) bool {
	pick := func(f FloorTimes) time.Time {
		if t == TableRaw {
			return laterOf(f.Raw, f.All)
		}
		return f.All
	}
	if f := pick(a.Tenant); f.After(from) {
		return true
	}
	for id, f := range a.Endpoints {
		if endpoint != uuid.Nil && id != endpoint {
			continue
		}
		if pick(f).After(from) {
			return true
		}
	}
	return false
}

// notFull says whether an Endpoint in scope is below the Full level, for the reason `level`. With one Endpoint named it is
// that Endpoint; otherwise any Endpoint of the tenant.
func (a Access) notFull(endpoint uuid.UUID) bool {
	if endpoint != uuid.Nil {
		l, ok := a.Levels[endpoint]
		return ok && l != "full"
	}
	for _, l := range a.Levels {
		if l != "full" {
			return true
		}
	}
	return false
}
