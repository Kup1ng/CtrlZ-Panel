package analytics

import "time"

// What the nightly removal (internal/worker/analytics, 7.3) needs of the reader's own rules, so that what the reader hides and what is
// removed are the same rows.

// AccountFloor is the first time the reader shows of the table for the whole account: the later of the retention and the account's
// floors, rounded as the reader rounds it. Endpoint floors are not in it; the removal of an Endpoint's clear names its own.
func (a Access) AccountFloor(t Table) time.Time {
	base, _, _ := a.floors(t)
	return base
}

// Tables is every table a purge of scope all runs on, in the order the janitor works them; scope raw runs on TableRaw alone (7.3).
func Tables(scope string) []Table {
	if scope == "raw" {
		return []Table{TableRaw}
	}
	return []Table{TableRaw, TableCounts5m, TableCounts, TableCategory, TableReason, TableGeo, TableDomain}
}

// Aggregates are the tables whose partitions hold months or weeks, and so need the mask pass of 7.3 to leave the disk.
func Aggregates() []Table {
	return []Table{TableCounts, TableCategory, TableReason, TableGeo, TableDomain}
}

// PartitionStart is the start of the partition of the table that holds the instant t, as an instant: the UTC day on the two day
// tables, the UTC month on agg_counts and agg_category, the UTC Monday on agg_reason and agg_geo, and the Tehran Monday on agg_domain
// whose bucket is a Tehran day (3.5). A tenant's rows leave a partition once, when the last of them is past the floor (7.3), so the
// janitor deletes below the start of the floor's partition and not below the floor.
func PartitionStart(t Table, at time.Time) time.Time {
	u := at.UTC()
	switch t {
	case TableRaw, TableCounts5m:
		return time.Date(u.Year(), u.Month(), u.Day(), 0, 0, 0, 0, time.UTC)
	case TableCounts, TableCategory:
		return time.Date(u.Year(), u.Month(), 1, 0, 0, 0, 0, time.UTC)
	case TableReason, TableGeo:
		return mondayOf(time.Date(u.Year(), u.Month(), u.Day(), 0, 0, 0, 0, time.UTC))
	default: // TableDomain
		loc := tehran()
		l := at.In(loc)
		return mondayOf(time.Date(l.Year(), l.Month(), l.Day(), 0, 0, 0, 0, loc)).UTC()
	}
}

func mondayOf(day time.Time) time.Time {
	back := (int(day.Weekday()) + 6) % 7
	return day.AddDate(0, 0, -back)
}

// TimeBound is the ClickHouse expression of an instant held in the named UInt32 parameter, of the type of the table's own time
// column: a DateTime for most, the Asia/Tehran day for agg_domain (the same expression the reader compares with).
func TimeBound(t Table, param string) string { return tsOf(t, param) }

// TimeColumn is the name of the table's time column.
func TimeColumn(t Table) string { return tsCol(t) }
