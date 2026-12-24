package analytics

import (
	"time"

	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"
	"github.com/google/uuid"
)

// Coverage is the Partial Data of 6.5: how much of what the scope counted is in the rows a widget reads, and why when it is
// not all. The page shows the badge when there is a reason (T-284).
type Coverage struct {
	From, To time.Time
	// Share is raw rows over counted queries in the scope, at most 1, and 1 for a widget fed by counters.
	Share   float64
	Reasons []string
}

// The reasons of 6.5.
const (
	ReasonRetention = "retention" // asked before the first kept time of the widget's table
	ReasonCleared   = "cleared"   // a Clear or a retention decrease hides part of the range
	ReasonRawOnly   = "raw_only"  // a Refine outside the rollup's key was answered from the raw log, cut to its retention
	ReasonLevel     = "level"     // an Endpoint in scope is not Full
	ReasonShed      = "shed"      // rows were shed at the node or the hub, and nothing else explains it
	ReasonLost      = "lost"      // a counter window is lost for good
	ReasonDelayed   = "delayed"   // the hub's ingest is behind or stopped
	ReasonCapped    = "capped"    // a day of the range reached the plan's daily ceiling of log rows
	ReasonDiskLow   = "disk_low"  // a day of the range was cut because the service was short of storage
)

// shedBelow is the share under which the missing rows are a reason of their own.
const shedBelow = 0.99

// coverage makes the coverage of a widget that read table t over [from, to). The share costs two statements for a widget fed by
// raw rows (the raw count from the reason rollup, and the counted queries) and none for one fed by counters.
func (s *Scope) coverage(c *call, t Table, from, to time.Time, f resolved, rawOnly bool) (Coverage, error) {
	cov := Coverage{From: from, To: to, Share: 1}
	acc := s.acc
	var reasons []string
	if from.Before(acc.retentionStart(t)) {
		reasons = append(reasons, ReasonRetention)
	}
	if acc.clearedAfter(t, from, f.EndpointID) {
		reasons = append(reasons, ReasonCleared)
	}
	if rawOnly {
		reasons = append(reasons, ReasonRawOnly)
	}
	if fedByRaw(t) && acc.notFull(f.EndpointID) {
		reasons = append(reasons, ReasonLevel)
	}
	// A marked day says why raw rows are missing, so `shed` (rows gone and nothing explains it) is not added beside it (5.6).
	if fedByRaw(t) {
		plan, disk := acc.cutIn(from, to)
		if plan {
			reasons = append(reasons, ReasonCapped)
		}
		if disk {
			reasons = append(reasons, ReasonDiskLow)
		}
	}
	for _, g := range acc.Gaps {
		if g.Add(5*time.Minute).After(from) && g.Before(to) {
			reasons = append(reasons, ReasonLost)
			break
		}
	}
	if acc.IngestState != "" && acc.IngestState != "ok" {
		reasons = append(reasons, ReasonDelayed)
	}
	if fedByRaw(t) {
		b := s.builder()
		lo, hi, key := shareWindow(from, to)
		if share, ok := c.shares[key]; ok {
			cov.Share = share
			cov.Reasons = reasonsWithShed(reasons, share)
			return cov, nil
		}
		var raw, counted uint64
		if err := c.query(b.rawCount(lo, hi, f), scanOne(&raw)); err != nil {
			return Coverage{}, err
		}
		if err := c.query(b.countedQueries(lo, hi, f), scanOne(&counted)); err != nil {
			return Coverage{}, err
		}
		if counted > 0 {
			cov.Share = float64(raw) / float64(counted)
			if cov.Share > 1 {
				cov.Share = 1
			}
		}
		c.shares[key] = cov.Share
		reasons = reasonsWithShed(reasons, cov.Share)
	}
	cov.Reasons = reasons
	return cov, nil
}

// lostShare is how much of the period before may be lost, as one part in lostShare of its length, and still be compared with.
const lostShare = 100

// previousWhole says whether the period before a widget's range, [prevFrom, from), is all there in table t (6.5). A change against a
// period that is partly past the retention, hidden by a Clear, cut at a log ceiling or lost is a figure about the hole and not
// about the traffic, so none is made. An account younger than the range is not such a case: nothing of it is missing.
func (s *Scope) previousWhole(t Table, prevFrom, from time.Time, endpoint uuid.UUID) bool {
	acc := s.acc
	if prevFrom.Before(acc.retentionStart(t)) || acc.clearedAfter(t, prevFrom, endpoint) {
		return false
	}
	// A cut day has no measure of how much of it is missing (5.6), so any part of one is enough. The counters are never cut.
	if plan, disk := acc.cutIn(prevFrom, from); fedByRaw(t) && (plan || disk) {
		return false
	}
	var lost time.Duration
	// OwnGaps and not Gaps: a node of another pair must not be able to take the figures from a tenant it never served.
	for _, g := range acc.OwnGaps {
		if g.Add(5*time.Minute).After(prevFrom) && g.Before(from) {
			lost += 5 * time.Minute
		}
	}
	return lost <= from.Sub(prevFrom)/lostShare
}

// reasonsWithShed adds `shed` when the share is low and nothing else explains it.
func reasonsWithShed(reasons []string, share float64) []string {
	if share < shedBelow && len(reasons) == 0 {
		return []string{ReasonShed}
	}
	return reasons
}

// scanOne reads a statement of one UInt64 (a sum over no rows is NULL in some servers and 0 in ClickHouse, which is what the
// aggregate of a table with no matching row gives).
func scanOne(dst *uint64) func(driver.Rows) error {
	return func(r driver.Rows) error { return r.Scan(dst) }
}

// shareWindow is the window a share of raw rows is asked over: the range widened to 30 minute edges, and its cache key.
func shareWindow(from, to time.Time) (lo, hi time.Time, key shareKey) {
	lo, hi = from.UTC().Truncate(30*time.Minute), ceilTo(to, 30*time.Minute)
	return lo, hi, shareKey{lo.Unix(), hi.Unix()}
}

// shareKey names a window of a share in the cache of one call.
type shareKey struct{ lo, hi int64 }
