package restore

import (
	"errors"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/catalog"
)

// The hours a restored ClickHouse set does not hold. Step 9 empties the analytics tables and attaches the set, so everything counted between the set
// and the stop of the services is gone, and without a mark those hours read to every user as hours in which nothing was queried. analytics_gaps is
// where the platform says "these counters are lost", and coverage reads it (p5-analytics 6.5). Only the restore knows both ends, so it writes the marks.
//
// A restore without --clickhouse marks nothing: a live server keeps its ClickHouse, which is newer than the database. A rebuilt server has no analytics
// at all then, which is a matter of the operator's choice and not a period this step can date.

// chGapMargin is how far before the set's line the marks begin: the BACKUP statement runs before its line is written, and the counters of a window reach
// the hub some minutes after it ends. Marking a few whole buckets costs a note on a chart; leaving a hole unmarked shows a quiet hour that was not.
const chGapMargin = time.Hour

// gapBucket is the bucket of analytics_gaps (migrations 0108).
const gapBucket = 5 * time.Minute

// restoreGapNode is the node id under which the restore writes its marks: the nil uuid, which no node has (ids are uuidv7). The marks are the
// platform's own and not a node's word. Written under the ids of the active nodes they were deleted with a node: revoking one removes its marks
// (p5-analytics 11.5 item 5), and after a server theft every old node is revoked, so the lost hours read to every user as hours with no queries.
// A mark of no node is in no pair, so coverage counts it for every tenant (6.5), and every tenant's rows came from the one set.
const restoreGapNode = "00000000-0000-0000-0000-000000000000"

// analyticsGapSQL marks every bucket from the margin before the set to the stop of the services, once for all tenants. Both ends are times the
// host formatted itself, so only digits and punctuation of one layout reach the text. It may run again: a bucket is marked once.
func analyticsGapSQL(set catalog.Line, stoppedAt string) (string, error) {
	written, err := time.Parse(catalog.TimeLayout, set.Time)
	if err != nil {
		return "", errors.New("the ClickHouse line has no time, so the hours the set lacks cannot be marked")
	}
	stopped, err := time.Parse(catalog.TimeLayout, stoppedAt)
	if err != nil {
		return "", errors.New("restore.json holds no time of the stop, so the hours the set lacks cannot be marked")
	}
	lit := func(t time.Time) string {
		return "'" + t.UTC().Truncate(gapBucket).Format("2006-01-02 15:04:05+00") + "'::timestamptz"
	}
	// A series that ends before it starts is empty, so a set written after the stop marks nothing.
	return `INSERT INTO ctrlz.analytics_gaps (node_id, bucket)
  SELECT '` + restoreGapNode + `'::uuid, g.bucket FROM generate_series(` + lit(written.Add(-chGapMargin)) + `, ` + lit(stopped) + `, interval '5 minutes') AS g(bucket)
  ON CONFLICT DO NOTHING;
`, nil
}

// AnalyticsGapSQL is analyticsGapSQL for the database test that runs it against the real schema. The host tool itself calls only the unexported form.
func AnalyticsGapSQL(set catalog.Line, stoppedAt string) (string, error) {
	return analyticsGapSQL(set, stoppedAt)
}
