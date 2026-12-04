package periodic

import (
	"testing"
	"time"
)

// A table of hours: covered(h) says whether the hub vouched for hour h, counted back from the last full hour (0 is that hour).
func pointOf(covered func(back int) bool, n int, span int) (back int, ok bool) {
	last := time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)
	oldest := last.Add(-time.Duration(span) * time.Hour)
	checks := func(h time.Time) int {
		b := int(last.Sub(h) / time.Hour)
		if covered(b) {
			return 12
		}
		if b%2 == 0 {
			return cleanupMinChecks - 1 // one check short of covered
		}
		return 0
	}
	t, ok := cleanupPoint(checks, last, oldest, n)
	if !ok {
		return 0, false
	}
	return int(last.Sub(t) / time.Hour), true
}

func TestCleanupPointOfAFullyCoveredPeriodIsNDaysBack(t *testing.T) {
	// 30 x 24 covered hours: the hour that makes the 720th is 719 hours before the last one.
	back, ok := pointOf(func(int) bool { return true }, 30, 400*24)
	if !ok || back != 30*24-1 {
		t.Fatalf("point %d hours back, ok=%v; want %d", back, ok, 30*24-1)
	}
}

func TestCleanupPointMovesBackByAMissingHourAndStopsNothing(t *testing.T) {
	back, ok := pointOf(func(b int) bool { return b != 100 }, 30, 400*24)
	if !ok || back != 30*24 {
		t.Fatalf("point %d hours back, ok=%v; want %d (one hour later than a whole period)", back, ok, 30*24)
	}
}

func TestCleanupPointNeedsTenChecksAnHour(t *testing.T) {
	// Every hour has nine checks: no hour counts, so the walk meets a gap longer than a day at once.
	if _, ok := pointOf(func(int) bool { return false }, 30, 400*24); ok {
		t.Fatal("hours with nine checks counted as covered")
	}
}

func TestCleanupPointStopsAtAGapOfMoreThan24HoursInARow(t *testing.T) {
	gap := func(from, hours int) func(int) bool {
		return func(b int) bool { return b < from || b >= from+hours }
	}
	if _, ok := pointOf(gap(200, 24), 30, 400*24); !ok {
		t.Error("a gap of 24 hours stopped the job")
	}
	if _, ok := pointOf(gap(200, 25), 30, 400*24); ok {
		t.Error("a gap of 25 hours did not stop the job")
	}
	// The hub off for the last N days and a day: the first hours already hold the gap.
	if _, ok := pointOf(func(b int) bool { return b >= 31*24 }, 30, 400*24); ok {
		t.Error("a hub that was off for 31 days did not stop the job")
	}
}

func TestCleanupPointWithTooFewRowsRemovesNothing(t *testing.T) {
	// Only 20 days of history for a 30-day setting: the walk reaches the oldest row first.
	if _, ok := pointOf(func(int) bool { return true }, 30, 20*24); ok {
		t.Fatal("a 30-day point was found in 20 days of rows")
	}
	// The 365-day point needs 8,760 covered hours and the 400-day history holds them.
	if _, ok := pointOf(func(int) bool { return true }, 365, 400*24); !ok {
		t.Fatal("the 365-day point was not found in a full history")
	}
}

func TestCleanupJobsOf30And365StillRunWithAGapOfOneHourEachMonth(t *testing.T) {
	monthly := func(b int) bool { return b%(30*24) != 17 }
	for _, n := range []int{30, 365} {
		if _, ok := pointOf(monthly, n, 400*24); !ok {
			t.Errorf("the job of %d days stopped for one missing hour a month", n)
		}
	}
}

func TestCleanupBudgetHoldsTheTighterOfTheTwoCaps(t *testing.T) {
	b := cleanupBudget{tenant: cleanupPerTenant - 10}
	if got := b.left(0); got != 10 {
		t.Errorf("left with the tenant nearly full = %d, want 10", got)
	}
	b = cleanupBudget{}
	if got := b.left(cleanupPerEndpoint - 3); got != 3 {
		t.Errorf("left with the endpoint nearly full = %d, want 3", got)
	}
}
